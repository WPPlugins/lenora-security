<?php
/**
 * The Lenora Security screen in wp-admin.
 *
 * @package LenoraSecurity
 */

namespace LenoraSecurity;

defined( 'ABSPATH' ) || exit;

final class Admin {

	const SLUG = 'lenora-security';

	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'assets' ) );
		add_action( 'wp_ajax_lenora_security_scan', array( __CLASS__, 'ajax_scan' ) );
		add_action( 'wp_ajax_lenora_security_fix', array( __CLASS__, 'ajax_fix' ) );
		add_action( 'wp_ajax_lenora_security_auto', array( __CLASS__, 'ajax_auto' ) );
		add_action( 'admin_notices', array( __CLASS__, 'auto_notice' ) );
		add_action( 'admin_post_lenora_security_protection', array( __CLASS__, 'save_protection' ) );
		add_action( 'admin_post_lenora_security_unlock', array( __CLASS__, 'post_unlock' ) );
		add_action( 'admin_post_lenora_security_quarantine', array( __CLASS__, 'post_quarantine' ) );
		add_action( 'admin_post_lenora_security_start', array( __CLASS__, 'post_start' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( LENORA_SECURITY_FILE ), array( __CLASS__, 'action_links' ) );
	}

	public static function menu() {
		add_menu_page(
			__( 'Lenora Security', 'lenora-security' ),
			__( 'Security', 'lenora-security' ),
			'manage_options',
			self::SLUG,
			array( __CLASS__, 'render' ),
			'dashicons-shield-alt',
			81
		);
	}

	/**
	 * @param string[] $links Plugin row links.
	 *
	 * @return string[]
	 */
	public static function action_links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( admin_url( 'admin.php?page=' . self::SLUG ) ) . '">' . esc_html__( 'Scan', 'lenora-security' ) . '</a>' );

		return $links;
	}

	/**
	 * @param string $hook Screen.
	 */
	public static function assets( $hook ) {
		if ( 'toplevel_page_' . self::SLUG !== $hook ) {
			return;
		}

		$url = plugins_url( 'assets/', LENORA_SECURITY_FILE );

		wp_enqueue_style( 'lenora-security-admin', $url . 'admin.css', array(), LENORA_SECURITY_VERSION );
		wp_enqueue_script( 'lenora-security-admin', $url . 'admin.js', array(), LENORA_SECURITY_VERSION, true );
		wp_localize_script(
			'lenora-security-admin',
			'lenoraSecurity',
			array(
				'ajax'   => admin_url( 'admin-ajax.php' ),
				'nonce'  => wp_create_nonce( 'lenora_security' ),
				'checks' => Scanner::checks(),
				'auto'   => Auto::is_running(),
				'text'   => array(
					/* translators: %s: name of the check, for example "Plugins" */
					'scanning' => __( 'Checking: %s…', 'lenora-security' ),
					/* translators: 1: number of the fix, 2: number of fixes, 3: what is fixed */
					'fixing'   => __( 'Fixing %1$d of %2$d: %3$s', 'lenora-security' ),
					'done'     => __( 'Done. Scanning again to confirm…', 'lenora-security' ),
					'confirm'  => __( 'Fix the selected findings? Files are moved to quarantine (they can be restored); accounts and posts are deleted. Make a backup first if you can.', 'lenora-security' ),
					'error'    => __( 'Something went wrong. Reload the page and try again.', 'lenora-security' ),
					'none'     => __( 'Select at least one finding.', 'lenora-security' ),
					'finished' => __( 'Finished. Loading the report…', 'lenora-security' ),
				),
			)
		);
	}

	/**
	 * @return string Current tab.
	 */
	private static function tab() {
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'scan'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Navigation only.

		return in_array( $tab, array( 'scan', 'protection', 'quarantine', 'activity' ), true ) ? $tab : 'scan';
	}

	public static function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$tabs = array(
			'scan'       => __( 'Scan & Clean', 'lenora-security' ),
			'protection' => __( 'Protection', 'lenora-security' ),
			'quarantine' => __( 'Quarantine', 'lenora-security' ),
			'activity'   => __( 'Activity', 'lenora-security' ),
		);
		$tab  = self::tab();

		echo '<div class="wrap lenora-sec">';
		echo '<h1>' . esc_html__( 'Lenora Security', 'lenora-security' ) . '</h1>';
		self::notice();
		echo '<nav class="nav-tab-wrapper">';

		foreach ( $tabs as $key => $label ) {
			printf( '<a href="%1$s" class="nav-tab%2$s">%3$s</a>', esc_url( admin_url( 'admin.php?page=' . self::SLUG . '&tab=' . $key ) ), $key === $tab ? ' nav-tab-active' : '', esc_html( $label ) );
		}

		echo '</nav>';
		call_user_func( array( __CLASS__, 'render_' . $tab ) );
		echo '</div>';
	}

	private static function notice() {
		$messages = array(
			'saved'     => __( 'Settings saved.', 'lenora-security' ),
			'unlocked'  => __( 'Changes are allowed for 15 minutes.', 'lenora-security' ),
			'locked'    => __( 'Locked again.', 'lenora-security' ),
			'password'  => __( 'Wrong password: nothing was unlocked.', 'lenora-security' ),
			'restored'  => __( 'The file was put back.', 'lenora-security' ),
			'purged'    => __( 'The file was deleted for good.', 'lenora-security' ),
			'qfailed'   => __( 'Nothing done (the original place may be taken again).', 'lenora-security' ),
		);
		$key      = isset( $_GET['lenora-msg'] ) ? sanitize_key( wp_unslash( $_GET['lenora-msg'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Message key only.

		if ( isset( $messages[ $key ] ) ) {
			$type = in_array( $key, array( 'password', 'qfailed' ), true ) ? 'error' : 'success';
			printf( '<div class="notice notice-%1$s is-dismissible"><p>%2$s</p></div>', esc_attr( $type ), esc_html( $messages[ $key ] ) );
		}
	}

	private static function render_scan() {
		$last  = Scanner::last();
		$sum   = Scanner::summary( $last['findings'] );
		$state = Auto::state();

		if ( 'running' === $state['status'] ) {
			$progress = Auto::progress( $state );

			echo '<div class="lenora-sec__card lenora-sec__auto" id="lenora-sec-auto">';
			echo '<h2>' . esc_html__( 'Cleaning your site…', 'lenora-security' ) . '</h2>';
			echo '<p>' . esc_html__( 'Lenora Security is checking everything and fixing what it is sure about: attacker accounts, fake plugins, malware files, changed WordPress files and spam posts. It keeps working in the background if you leave this page; this page only makes it faster.', 'lenora-security' ) . '</p>';
			printf( '<div class="lenora-sec__bar"><span style="width:%d%%"></span></div><p class="lenora-sec__status">%s</p>', (int) $progress['percent'], esc_html( $progress['text'] ) );
			echo '</div>';

			return;
		}

		if ( 'done' === $state['status'] && $state['results'] ) {
			self::render_auto_summary( $state );
		}

		if ( ! Auto::agreed() ) {
			echo '<div class="lenora-sec__card lenora-sec__start">';
			echo '<h2>' . esc_html__( 'Clean my site', 'lenora-security' ) . '</h2>';
			echo '<p>' . esc_html__( 'Checks the whole site in the background and removes what it is sure an attacker left: hidden administrator accounts and their posts, application passwords, fake plugins, malware files and settings, changed WordPress files (replaced with the official copy), backdoors in WordPress.org plugins and themes (reinstalled), code in uploads and spam posts (moved to the Trash).', 'lenora-security' ) . '</p>';
			echo '<p>' . esc_html__( 'Then everyone else is logged out and Admin Lock is turned on, and the site is checked again every day. Files are moved to Quarantine, never deleted; your own account is never touched. Anything it is not sure about is listed for you to decide.', 'lenora-security' ) . '</p><p>';
			self::start_button( true );
			echo '</p></div>';
		}

		Auto::mark_seen();

		echo '<div class="lenora-sec__intro"><p>' . esc_html__( 'The scan looks for what attackers leave behind: hidden administrator accounts and API passwords, fake plugins, self-repairing malware, changed WordPress files, backdoors added to plugins and themes, code in uploads, hidden links on the homepage and spam posts. What it is sure about is cleaned automatically (when the plugin is installed and once a day); the rest is listed here for you to decide.', 'lenora-security' ) . '</p>';
		echo '<p><button type="button" class="button button-primary button-hero" id="lenora-sec-scan">' . esc_html__( 'Scan now', 'lenora-security' ) . '</button></p>';
		echo '<div class="lenora-sec__progress" id="lenora-sec-progress" hidden><div class="lenora-sec__bar"><span></span></div><p class="lenora-sec__status"></p></div></div>';
		echo '<div id="lenora-sec-results">';

		if ( $last['time'] ) {
			self::render_results( $last['findings'], $last['time'], $sum );
		}

		echo '</div>';
	}

	/**
	 * @param array[] $findings Findings by ID.
	 * @param int     $time     Scan time.
	 * @param array   $sum      Summary.
	 */
	public static function render_results( array $findings, $time, array $sum ) {
		/* translators: %s: time ago */
		$when = sprintf( __( 'Last scan: %s ago.', 'lenora-security' ), human_time_diff( $time ) );
		$good = 0 === $sum['high'] && 0 === $sum['medium'];

		printf(
			'<div class="lenora-sec__summary %1$s"><strong>%2$s</strong> %3$s <span class="lenora-sec__count is-high">%4$s</span> <span class="lenora-sec__count is-medium">%5$s</span> <span class="lenora-sec__count is-low">%6$s</span></div>',
			$good ? 'is-good' : 'is-bad',
			esc_html( $good ? __( 'No signs of malware.', 'lenora-security' ) : __( 'Problems found.', 'lenora-security' ) ),
			esc_html( $when ),
			/* translators: %d: count */
			esc_html( sprintf( __( '%d high', 'lenora-security' ), $sum['high'] ) ),
			/* translators: %d: count */
			esc_html( sprintf( __( '%d to review', 'lenora-security' ), $sum['medium'] ) ),
			/* translators: %d: count */
			esc_html( sprintf( __( '%d for your information', 'lenora-security' ), $sum['low'] ) )
		);

		if ( ! $findings ) {
			return;
		}

		$groups = array(
			'high'   => __( 'Malware and attacker leftovers', 'lenora-security' ),
			'medium' => __( 'Review these', 'lenora-security' ),
			'low'    => __( 'For your information', 'lenora-security' ),
		);

		echo '<form id="lenora-sec-fix-form">';

		foreach ( $groups as $severity => $label ) {
			$items = array_filter(
				$findings,
				static function ( $finding ) use ( $severity ) {
					return $finding['severity'] === $severity;
				}
			);

			if ( ! $items ) {
				continue;
			}

			printf( '<h2 class="lenora-sec__group is-%1$s">%2$s</h2><ul class="lenora-sec__list">', esc_attr( $severity ), esc_html( $label ) );

			foreach ( $items as $finding ) {
				$fixable = 'none' !== $finding['fix'];

				printf(
					'<li class="lenora-sec__item is-%1$s"><label><input type="checkbox" name="ids[]" value="%2$s"%3$s%4$s> <span class="lenora-sec__title">%5$s</span>%6$s</label><p class="lenora-sec__detail">%7$s</p></li>',
					esc_attr( $finding['severity'] ),
					esc_attr( $finding['id'] ),
					checked( $finding['auto'], true, false ),
					disabled( $fixable, false, false ),
					esc_html( $finding['title'] ),
					$fixable ? '' : ' <em class="lenora-sec__manual">' . esc_html__( 'needs a person', 'lenora-security' ) . '</em>',
					esc_html( $finding['detail'] )
				);
			}

			echo '</ul>';
		}

		echo '<p class="lenora-sec__actions"><label><input type="checkbox" name="logout" value="1"> ' . esc_html__( 'Log everyone out afterwards (you too) — recommended after a hack', 'lenora-security' ) . '</label></p>';
		echo '<p><button type="submit" class="button button-primary button-hero">' . esc_html__( 'Fix selected', 'lenora-security' ) . '</button></p>';
		echo '<ol class="lenora-sec__log" id="lenora-sec-log" hidden></ol>';
		echo '</form>';
	}

	public static function ajax_scan() {
		check_ajax_referer( 'lenora_security', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		$check  = isset( $_POST['check'] ) ? sanitize_key( wp_unslash( $_POST['check'] ) ) : '';
		$user   = get_current_user_id();
		$key    = 'lenora_security_scan_' . $user;
		$sofar  = 'users' === $check ? array() : get_transient( $key );
		$sofar  = is_array( $sofar ) ? $sofar : array();
		$sofar  = array_merge( $sofar, Scanner::run_check( $check ) );
		$checks = array_keys( Scanner::checks() );

		if ( end( $checks ) !== $check ) {
			set_transient( $key, $sofar, HOUR_IN_SECONDS );
			wp_send_json_success( array( 'done' => false ) );
		}

		delete_transient( $key );
		Scanner::save( $sofar );
		Log::add( 'scan', __( 'Scan from wp-admin.', 'lenora-security' ) );

		$last = Scanner::last();

		ob_start();
		self::render_results( $last['findings'], $last['time'], Scanner::summary( $last['findings'] ) );
		wp_send_json_success(
			array(
				'done' => true,
				'html' => ob_get_clean(),
			)
		);
	}

	public static function ajax_fix() {
		check_ajax_referer( 'lenora_security', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		if ( ! empty( $_POST['logout'] ) ) {
			Cleaner::log_everyone_out();
			wp_send_json_success( array( 'ok' => true ) );
		}

		$id      = isset( $_POST['id'] ) ? sanitize_text_field( wp_unslash( $_POST['id'] ) ) : '';
		$last    = Scanner::last();
		$finding = isset( $last['findings'][ $id ] ) ? $last['findings'][ $id ] : null;

		// Only findings from the saved scan can be fixed: the browser sends an ID, never what to delete.
		if ( ! $finding ) {
			wp_send_json_error( array( 'message' => __( 'Scan again first.', 'lenora-security' ) ) );
		}

		wp_send_json_success( Cleaner::fix( $finding ) );
	}

	/**
	 * What the automatic clean did.
	 *
	 * @param array $state Auto state.
	 */
	private static function render_auto_summary( array $state ) {
		$ok     = array_filter( $state['results'], static function ( $result ) { return $result['ok']; } );
		$failed = array_filter( $state['results'], static function ( $result ) { return ! $result['ok']; } );

		echo '<div class="lenora-sec__card lenora-sec__done">';
		/* translators: 1: number of fixes, 2: date */
		echo '<h2>' . esc_html( sprintf( _n( 'Automatic clean: %1$d problem fixed (%2$s)', 'Automatic clean: %1$d problems fixed (%2$s)', count( $ok ), 'lenora-security' ), count( $ok ), wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $state['finished'] ) ) ) . '</h2>';
		echo '<ol class="lenora-sec__log">';

		foreach ( $state['results'] as $result ) {
			printf( '<li class="%1$s">%2$s — %3$s</li>', $result['ok'] ? 'is-ok' : 'is-failed', esc_html( $result['title'] ), esc_html( $result['message'] ) );
		}

		echo '</ol>';

		if ( $ok ) {
			echo '<p>' . esc_html__( 'Everyone else was logged out. Files were moved to Quarantine (they can be put back), posts to the Trash. Change your WordPress, hosting and database passwords now.', 'lenora-security' ) . '</p>';
		}

		if ( $failed ) {
			echo '<p><strong>' . esc_html__( 'Some fixes did not work: see the details below, or ask your host.', 'lenora-security' ) . '</strong></p>';
		}

		echo '</div>';
	}

	/**
	 * Pushes the automatic clean along while the Security screen is open, and reports progress.
	 */
	public static function ajax_auto() {
		check_ajax_referer( 'lenora_security', 'nonce' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_send_json_error( null, 403 );
		}

		wp_send_json_success( Auto::progress( Auto::step( 10 ) ) );
	}

	/**
	 * A notice on every admin screen while the automatic clean runs, and once when it found something.
	 */
	public static function auto_notice() {
		$screen = get_current_screen();

		if ( ! current_user_can( 'manage_options' ) || ( $screen && 'toplevel_page_' . self::SLUG === $screen->id ) ) {
			return;
		}

		$state = Auto::state();
		$url   = esc_url( admin_url( 'admin.php?page=' . self::SLUG ) );

		if ( ! Auto::agreed() && 'idle' === $state['status'] ) {
			echo '<div class="notice notice-warning"><p><strong>Lenora Security</strong> — ' . esc_html__( 'is installed. One click checks the whole site and removes hacker accounts, fake plugins and malware.', 'lenora-security' ) . '</p><p>';
			self::start_button();
			echo ' <a href="' . $url . '">' . esc_html__( 'Learn more', 'lenora-security' ) . '</a></p></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped above.

			return;
		}

		if ( 'running' === $state['status'] ) {
			$progress = Auto::progress( $state );
			/* translators: %d: percent done */
			$text = sprintf( __( 'is checking and cleaning this site (%d%%).', 'lenora-security' ), $progress['percent'] );
			printf( '<div class="notice notice-info"><p><strong>Lenora Security</strong> — %1$s <a href="%2$s">%3$s</a></p></div>', esc_html( $text ), $url, esc_html__( 'See progress', 'lenora-security' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $url is escaped with esc_url() above.
		} elseif ( 'done' === $state['status'] && ! $state['seen'] ) {
			$fixed = count( array_filter( wp_list_pluck( $state['results'], 'ok' ) ) );
			/* translators: %d: number of fixes */
			$text = $fixed ? sprintf( _n( 'cleaned this site: %d problem fixed.', 'cleaned this site: %d problems fixed.', $fixed, 'lenora-security' ), $fixed ) : __( 'checked this site.', 'lenora-security' );
			printf( '<div class="notice notice-success"><p><strong>Lenora Security</strong> — %1$s %2$s</p></div>', esc_html( $text ), '<a href="' . $url . '">' . esc_html__( 'See the report', 'lenora-security' ) . '</a>' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped above.
		}
	}

	/**
	 * The "Clean my site" button.
	 *
	 * @param bool $hero Big button.
	 */
	private static function start_button( $hero = false ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline">';
		wp_nonce_field( 'lenora_security_start' );
		echo '<input type="hidden" name="action" value="lenora_security_start">';
		echo '<button type="submit" class="button button-primary' . ( $hero ? ' button-hero' : '' ) . '">' . esc_html__( 'Clean my site', 'lenora-security' ) . '</button>';
		echo '</form>';
	}

	public static function post_start() {
		check_admin_referer( 'lenora_security_start' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Not allowed.', 'lenora-security' ) );
		}

		Auto::begin( get_current_user_id() );
		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SLUG ) );
		exit;
	}

	private static function render_protection() {
		$settings = Lock::settings();
		$unlocked = Lock::is_unlocked();
		$action   = esc_url( admin_url( 'admin-post.php' ) );

		echo '<form method="post" action="' . $action . '" class="lenora-sec__card">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped above.
		wp_nonce_field( 'lenora_security_protection' );
		echo '<input type="hidden" name="action" value="lenora_security_protection">';
		echo '<h2>' . esc_html__( 'Admin Lock', 'lenora-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'Once a site is clean, these stop an attacker from taking it over again, even with a stolen password or a hole in a plugin.', 'lenora-security' ) . '</p>';

		$switches = array(
			'lock_admins'        => array( __( 'Lock administrator accounts', 'lenora-security' ), __( 'Any account that becomes administrator (from wp-admin, the API, a plugin or straight in the database) is turned back into a Subscriber, and you get an email.', 'lenora-security' ) ),
			'lock_installs'      => array( __( 'Lock plugin and theme installs', 'lenora-security' ), __( 'No installing or uploading plugins and themes, and no editing their files in wp-admin. Updates keep working.', 'lenora-security' ) ),
			'lock_app_passwords' => array( __( 'Lock application passwords', 'lenora-security' ), __( 'New application passwords (logins for apps) are removed straight away. Attackers use them to get back in after a password change.', 'lenora-security' ) ),
			'limit_logins'       => array( __( 'Stop password guessing', 'lenora-security' ), __( 'After 5 wrong passwords for an account from one address, that address cannot log in to it for 15 minutes.', 'lenora-security' ) ),
			'block_xmlrpc'       => array( __( 'Close XML-RPC', 'lenora-security' ), __( 'The old remote login (xmlrpc.php) that attackers use to try thousands of passwords at once. Stays open when Jetpack is installed.', 'lenora-security' ) ),
			'hide_users'         => array( __( 'Hide usernames', 'lenora-security' ), __( 'Visitors can no longer list the site’s usernames (through ?author=1 or the REST API), so attackers do not know which accounts to attack.', 'lenora-security' ) ),
			'auto_clean'         => array( __( 'Clean automatically every day', 'lenora-security' ), __( 'Once a day the site is scanned and certain malware is removed straight away (files go to Quarantine). You get an email when something was fixed.', 'lenora-security' ) ),
			'alerts'             => array( __( 'Email me when something is blocked or cleaned', 'lenora-security' ), '' ),
		);

		foreach ( $switches as $key => $text ) {
			printf(
				'<p class="lenora-sec__switch"><label><input type="checkbox" name="%1$s" value="1"%2$s> <strong>%3$s</strong></label>%4$s</p>',
				esc_attr( $key ),
				checked( $settings[ $key ], true, false ),
				esc_html( $text[0] ),
				$text[1] ? '<br><span class="description">' . esc_html( $text[1] ) . '</span>' : ''
			);
		}

		printf(
			'<p><label for="lenora-sec-email">%1$s</label><br><input type="email" id="lenora-sec-email" name="alert_email" class="regular-text" value="%2$s" placeholder="%3$s"></p>',
			esc_html__( 'Alert email', 'lenora-security' ),
			esc_attr( $settings['alert_email'] ),
			esc_attr( get_option( 'admin_email' ) )
		);
		submit_button( __( 'Save', 'lenora-security' ) );
		echo '</form>';

		echo '<form method="post" action="' . $action . '" class="lenora-sec__card">'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped above.
		wp_nonce_field( 'lenora_security_unlock' );
		echo '<input type="hidden" name="action" value="lenora_security_unlock">';
		echo '<h2>' . esc_html__( 'Make a change', 'lenora-security' ) . '</h2>';

		if ( $unlocked ) {
			/* translators: %s: time left */
			echo '<p class="lenora-sec__unlocked">' . esc_html( sprintf( __( 'Changes are allowed for another %s. New administrators added now are remembered as real ones.', 'lenora-security' ), human_time_diff( time(), $settings['unlock_until'] ) ) ) . '</p>';
			echo '<input type="hidden" name="relock" value="1">';
			submit_button( __( 'Lock again now', 'lenora-security' ), 'secondary' );
		} else {
			echo '<p>' . esc_html__( 'To add an administrator, install a plugin or connect an app, allow changes for 15 minutes. Your password is asked so a stolen login cookie is not enough.', 'lenora-security' ) . '</p>';
			echo '<p><label for="lenora-sec-pass">' . esc_html__( 'Your password', 'lenora-security' ) . '</label><br><input type="password" id="lenora-sec-pass" name="password" class="regular-text" autocomplete="current-password" required></p>';
			submit_button( __( 'Allow changes for 15 minutes', 'lenora-security' ), 'secondary' );
		}

		echo '</form>';
	}

	public static function save_protection() {
		check_admin_referer( 'lenora_security_protection' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Not allowed.', 'lenora-security' ) );
		}

		$was   = Lock::settings();
		$admin = ! empty( $_POST['lock_admins'] );

		Lock::update(
			array(
				'lock_admins'        => $admin,
				'lock_installs'      => ! empty( $_POST['lock_installs'] ),
				'lock_app_passwords' => ! empty( $_POST['lock_app_passwords'] ),
				'auto_clean'         => ! empty( $_POST['auto_clean'] ),
				'limit_logins'       => ! empty( $_POST['limit_logins'] ),
				'block_xmlrpc'       => ! empty( $_POST['block_xmlrpc'] ),
				'hide_users'         => ! empty( $_POST['hide_users'] ),
				'alerts'             => ! empty( $_POST['alerts'] ),
				'alert_email'        => isset( $_POST['alert_email'] ) ? sanitize_email( wp_unslash( $_POST['alert_email'] ) ) : '',
				// Turning the administrator lock on remembers today's administrators as the real ones.
				'known_admins'       => $admin && ! $was['lock_admins'] ? Lock::current_admin_ids() : $was['known_admins'],
			)
		);
		Log::add( 'lock', __( 'Protection settings saved.', 'lenora-security' ) );
		self::back( 'protection', 'saved' );
	}

	public static function post_unlock() {
		check_admin_referer( 'lenora_security_unlock' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Not allowed.', 'lenora-security' ) );
		}

		if ( ! empty( $_POST['relock'] ) ) {
			Lock::relock();
			self::back( 'protection', 'locked' );
		}

		$user     = wp_get_current_user();
		$password = isset( $_POST['password'] ) ? (string) wp_unslash( $_POST['password'] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- A password is compared, never stored or shown.

		if ( ! wp_check_password( $password, $user->user_pass, $user->ID ) ) {
			Log::add( 'lock', __( 'Unlock refused: wrong password.', 'lenora-security' ) );
			self::back( 'protection', 'password' );
		}

		Lock::unlock( 15 );
		self::back( 'protection', 'unlocked' );
	}

	private static function render_quarantine() {
		$items  = Files::manifest();
		$action = esc_url( admin_url( 'admin-post.php' ) );

		echo '<p>' . esc_html__( 'Files moved here cannot run. Put one back if it turns out to be needed; delete them for good once the site works well.', 'lenora-security' ) . '</p>';

		if ( ! $items ) {
			echo '<p><em>' . esc_html__( 'Quarantine is empty.', 'lenora-security' ) . '</em></p>';

			return;
		}

		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'File', 'lenora-security' ) . '</th><th>' . esc_html__( 'Why', 'lenora-security' ) . '</th><th>' . esc_html__( 'When', 'lenora-security' ) . '</th><th></th></tr></thead><tbody>';

		foreach ( array_reverse( $items, true ) as $id => $item ) {
			printf(
				'<tr><td><code>%1$s</code></td><td>%2$s</td><td>%3$s</td><td><form method="post" action="%4$s">',
				esc_html( $item['from'] ),
				esc_html( $item['reason'] ),
				esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $item['time'] ) ),
				$action // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped with esc_url() above.
			);
			wp_nonce_field( 'lenora_security_quarantine' );
			printf(
				'<input type="hidden" name="action" value="lenora_security_quarantine"><input type="hidden" name="id" value="%1$s"><button class="button" name="do" value="restore">%2$s</button> <button class="button button-link-delete" name="do" value="purge">%3$s</button></form></td></tr>',
				esc_attr( $id ),
				esc_html__( 'Put back', 'lenora-security' ),
				esc_html__( 'Delete for good', 'lenora-security' )
			);
		}

		echo '</tbody></table>';
	}

	public static function post_quarantine() {
		check_admin_referer( 'lenora_security_quarantine' );

		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Not allowed.', 'lenora-security' ) );
		}

		$id = isset( $_POST['id'] ) ? sanitize_text_field( wp_unslash( $_POST['id'] ) ) : '';
		$do = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
		$ok = 'restore' === $do ? Files::restore( $id ) : Files::purge( $id );

		Log::add( 'quarantine', ( 'restore' === $do ? 'Restored ' : 'Deleted ' ) . $id );
		self::back( 'quarantine', $ok ? ( 'restore' === $do ? 'restored' : 'purged' ) : 'qfailed' );
	}

	private static function render_activity() {
		$log = Log::all();

		if ( ! $log ) {
			echo '<p><em>' . esc_html__( 'Nothing yet.', 'lenora-security' ) . '</em></p>';

			return;
		}

		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'When', 'lenora-security' ) . '</th><th>' . esc_html__( 'What', 'lenora-security' ) . '</th><th>' . esc_html__( 'Who', 'lenora-security' ) . '</th></tr></thead><tbody>';

		foreach ( $log as $entry ) {
			$user = $entry['user'] ? get_userdata( $entry['user'] ) : null;

			printf(
				'<tr><td>%1$s</td><td><span class="lenora-sec__type is-%2$s">%2$s</span> %3$s</td><td>%4$s</td></tr>',
				esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $entry['time'] ) ),
				esc_html( $entry['type'] ),
				esc_html( $entry['message'] ),
				esc_html( trim( ( $user ? $user->user_login : '' ) . ' ' . $entry['ip'] ) )
			);
		}

		echo '</tbody></table>';
	}

	/**
	 * @param string $tab     Tab.
	 * @param string $message Message key.
	 */
	private static function back( $tab, $message ) {
		wp_safe_redirect( admin_url( 'admin.php?page=' . self::SLUG . '&tab=' . $tab . '&lenora-msg=' . $message ) );
		exit;
	}
}
