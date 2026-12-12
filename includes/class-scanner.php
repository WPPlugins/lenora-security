<?php
/**
 * Finds what an attacker left behind.
 *
 * Every check returns findings: array{
 *     id: string, check: string, severity: string (high|medium|low), title: string, detail: string,
 *     fix: string, target: array, auto: bool
 * }
 * "auto" findings are certain enough to be fixed without a person looking at them; the others are shown for review.
 *
 * @package LenoraSecurity
 */

namespace LenoraSecurity;

defined( 'ABSPATH' ) || exit;

final class Scanner {

	const RESULT_OPTION = 'lenora_security_last_scan';

	/**
	 * Accounts found by the user check, so the application password check can link passwords to them.
	 *
	 * @var array<int, string>
	 */
	private static $attacker_users = array();

	/**
	 * @return array<string, string> Check key => label, in the order they run.
	 */
	public static function checks() {
		return array(
			'users'         => __( 'Administrator accounts', 'lenora-security' ),
			'app_passwords' => __( 'Application passwords', 'lenora-security' ),
			'settings'      => __( 'Registration settings', 'lenora-security' ),
			'options'       => __( 'Hidden malware settings', 'lenora-security' ),
			'cron'          => __( 'Scheduled tasks', 'lenora-security' ),
			'mu_plugins'    => __( 'Must-use plugins', 'lenora-security' ),
			'plugins'       => __( 'Plugins', 'lenora-security' ),
			'core'          => __( 'WordPress files', 'lenora-security' ),
			'themes'        => __( 'Themes', 'lenora-security' ),
			'files'         => __( 'Uploads and other folders', 'lenora-security' ),
			'content'       => __( 'Spam posts', 'lenora-security' ),
			'homepage'      => __( 'Homepage (hidden links and scripts)', 'lenora-security' ),
		);
	}

	/**
	 * Runs every check (or the given ones).
	 *
	 * @param string[] $only Check keys; empty for all.
	 *
	 * @return array[] Findings.
	 */
	public static function run( array $only = array() ) {
		$findings = array();

		foreach ( array_keys( self::checks() ) as $check ) {
			if ( $only && ! in_array( $check, $only, true ) ) {
				continue;
			}

			$findings = array_merge( $findings, self::run_check( $check ) );
		}

		return $findings;
	}

	/**
	 * @param string $check Check key.
	 *
	 * @return array[] Findings of one check.
	 */
	public static function run_check( $check ) {
		$method = 'check_' . $check;

		if ( ! isset( self::checks()[ $check ] ) || ! method_exists( __CLASS__, $method ) ) {
			return array();
		}

		// Only the checks that read thousands of files or download packages from WordPress.org get more time.
		if ( in_array( $check, array( 'plugins', 'core', 'themes', 'files', 'homepage' ), true ) && function_exists( 'set_time_limit' ) ) {
			set_time_limit( 300 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- Reading every file of a large site can take a while.
		}

		return self::$method();
	}

	/**
	 * Saves a finished scan.
	 *
	 * @param array[] $findings Findings.
	 */
	public static function save( array $findings ) {
		$by_id = array();

		foreach ( $findings as $finding ) {
			$by_id[ $finding['id'] ] = $finding;
		}

		update_option(
			self::RESULT_OPTION,
			array(
				'time'     => time(),
				'findings' => $by_id,
			),
			false
		);
	}

	/**
	 * @return array{time: int, findings: array} The last saved scan.
	 */
	public static function last() {
		$last = get_option( self::RESULT_OPTION, array() );

		return array(
			'time'     => isset( $last['time'] ) ? (int) $last['time'] : 0,
			'findings' => isset( $last['findings'] ) && is_array( $last['findings'] ) ? $last['findings'] : array(),
		);
	}

	/**
	 * @param array[] $findings Findings.
	 *
	 * @return array{high: int, medium: int, low: int, auto: int} Counts.
	 */
	public static function summary( array $findings ) {
		$sum = array(
			'high'   => 0,
			'medium' => 0,
			'low'    => 0,
			'auto'   => 0,
		);

		foreach ( $findings as $finding ) {
			++$sum[ $finding['severity'] ];

			if ( $finding['auto'] ) {
				++$sum['auto'];
			}
		}

		return $sum;
	}

	/**
	 * @param string $check    Check key.
	 * @param string $id       Unique ID (stable between scans).
	 * @param string $severity high, medium or low.
	 * @param string $title    What was found.
	 * @param string $detail   Why it matters / what the fix does.
	 * @param string $fix      Fix action (see Cleaner), "none" when it needs a person.
	 * @param array  $target   Data for the fix.
	 * @param bool   $auto     Safe to fix without review.
	 *
	 * @return array
	 */
	private static function finding( $check, $id, $severity, $title, $detail, $fix = 'none', array $target = array(), $auto = false ) {
		return array(
			'id'       => $check . ':' . $id,
			'check'    => $check,
			'severity' => $severity,
			'title'    => $title,
			'detail'   => $detail,
			'fix'      => $fix,
			'target'   => $target,
			'auto'     => $auto && 'none' !== $fix,
		);
	}

	/**
	 * @param string[] $files Paths.
	 * @param int      $max   How many to show.
	 *
	 * @return string "a, b, c and 12 more".
	 */
	private static function list_files( array $files, $max = 6 ) {
		$shown = array_slice( $files, 0, $max );
		$text  = implode( ', ', $shown );

		if ( count( $files ) > $max ) {
			/* translators: %d: number of other files */
			$text .= ' ' . sprintf( _n( 'and %d more', 'and %d more', count( $files ) - $max, 'lenora-security' ), count( $files ) - $max );
		}

		return $text;
	}

	/* Accounts ---------------------------------------------------------------------------------------------------- */

	/**
	 * Accounts that are certainly not real people (read straight from the database, so accounts that malware hides
	 * from the Users screen are found too).
	 *
	 * @return array[]
	 */
	private static function check_users() {
		global $wpdb;

		self::$attacker_users = array();

		// Direct read on purpose: malware hides its accounts from WP_User_Query.
		$users    = $wpdb->get_results( $wpdb->prepare( "SELECT u.ID, u.user_login, u.user_email, u.user_registered, m.meta_value AS caps FROM {$wpdb->users} u LEFT JOIN {$wpdb->usermeta} m ON m.user_id = u.ID AND m.meta_key = %s ORDER BY u.ID", $wpdb->get_blog_prefix() . 'capabilities' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$findings = array();
		$admins   = array();
		$dates    = array();

		foreach ( (array) $users as $user ) {
			$caps     = maybe_unserialize( $user->caps );
			$is_admin = is_array( $caps ) && ! empty( $caps['administrator'] );
			$reasons  = array();

			if ( $is_admin ) {
				$admins[] = $user->user_login;
			}

			foreach ( Signatures::attacker_users() as $rule ) {
				$value = 'email' === $rule[0] ? $user->user_email : $user->user_login;

				if ( preg_match( $rule[1], (string) $value ) ) {
					$reasons[] = $rule[2];
				}
			}

			// A generated name ("juno86973") whose email is that name at the site's own domain: a mailbox that
			// does not exist, made up to look local.
			$host = strtolower( (string) preg_replace( '/^www\./', '', (string) wp_parse_url( home_url(), PHP_URL_HOST ) ) );

			if ( '' !== $host && preg_match( '/^[a-z]{3,12}\d{4,}$/i', $user->user_login ) && strtolower( $user->user_email ) === strtolower( $user->user_login ) . '@' . $host ) {
				$reasons[] = __( 'has a generated name and a made-up address at this site\'s own domain', 'lenora-security' );
			}

			// A registration date copied from an older account to look original.
			if ( isset( $dates[ $user->user_registered ] ) && (int) $user->ID > 1 && '0000-00-00 00:00:00' !== $user->user_registered ) {
				/* translators: %s: login of the older account */
				$forged = sprintf( __( 'has exactly the same registration time as "%s" (a copied date)', 'lenora-security' ), $dates[ $user->user_registered ] );
			} else {
				$forged = '';
			}

			$dates[ $user->user_registered ] = $user->user_login;

			if ( $reasons ) {
				if ( $forged ) {
					$reasons[] = $forged;
				}

				// The first account is normally the owner's: never removed without a person looking.
				$first = 1 === (int) $user->ID;

				if ( ! $first ) {
					self::$attacker_users[ (int) $user->ID ] = $user->user_registered;
				}

				$findings[] = self::finding(
					'users',
					'user-' . $user->ID,
					$first ? 'medium' : 'high',
					/* translators: 1: login, 2: email */
					sprintf( $first ? __( 'Check the first account "%1$s" (%2$s)', 'lenora-security' ) : __( 'Attacker account "%1$s" (%2$s)', 'lenora-security' ), $user->user_login, $user->user_email ),
					/* translators: %s: reasons */
					sprintf( __( 'This account %s. Deleting it also deletes everything it published.', 'lenora-security' ), implode( '; ', $reasons ) ) . ( $is_admin ? ' ' . __( 'It has administrator rights.', 'lenora-security' ) : '' ) . ( $first ? ' ' . __( 'It is the site\'s first account, usually the owner\'s, so it is never deleted automatically.', 'lenora-security' ) : '' ),
					'delete_user',
					array(
						'user_id' => (int) $user->ID,
						'login'   => $user->user_login,
					),
					! $first
				);
			} elseif ( $forged && $is_admin ) {
				$findings[] = self::finding(
					'users',
					'user-' . $user->ID,
					'medium',
					/* translators: 1: login, 2: email */
					sprintf( __( 'Suspicious administrator "%1$s" (%2$s)', 'lenora-security' ), $user->user_login, $user->user_email ),
					/* translators: %s: reason */
					sprintf( __( 'This account %s. If you do not know it, delete it.', 'lenora-security' ), $forged ),
					'delete_user',
					array(
						'user_id' => (int) $user->ID,
						'login'   => $user->user_login,
					)
				);
			}
		}

		$findings[] = self::finding(
			'users',
			'admins',
			'low',
			/* translators: %d: number of administrators */
			sprintf( _n( '%d administrator account', '%d administrator accounts', count( $admins ), 'lenora-security' ), count( $admins ) ),
			/* translators: %s: logins */
			sprintf( __( 'Check that you know every one: %s.', 'lenora-security' ), implode( ', ', $admins ) )
		);

		return $findings;
	}

	/**
	 * Application passwords let a program log in without the account password, and survive password changes.
	 *
	 * @return array[]
	 */
	private static function check_app_passwords() {
		global $wpdb;

		if ( ! class_exists( 'WP_Application_Passwords' ) ) {
			return array();
		}

		$user_ids = $wpdb->get_col( $wpdb->prepare( "SELECT user_id FROM {$wpdb->usermeta} WHERE meta_key = %s", '_application_passwords' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$findings = array();

		if ( ! self::$attacker_users ) {
			self::check_users();
		}

		foreach ( array_map( 'intval', (array) $user_ids ) as $user_id ) {
			$user = get_userdata( $user_id );

			foreach ( \WP_Application_Passwords::get_user_application_passwords( $user_id ) as $item ) {
				$reason = '';

				if ( in_array( $item['name'], Signatures::app_password_names(), true ) ) {
					$reason = __( 'Its name is one a known malware kit gives itself.', 'lenora-security' );
				} else {
					foreach ( self::$attacker_users as $registered ) {
						$made = strtotime( $registered . ' UTC' );

						if ( $made && abs( (int) $item['created'] - $made ) <= 180 ) {
							$reason = __( 'It was made within three minutes of an attacker account.', 'lenora-security' );
							break;
						}
					}
				}

				$used = $item['last_used'] ? gmdate( 'Y-m-d H:i', (int) $item['last_used'] ) . ' UTC' . ( $item['last_ip'] ? ' (' . $item['last_ip'] . ')' : '' ) : __( 'never', 'lenora-security' );
				/* translators: 1: password name, 2: login, 3: creation date, 4: last use */
				$title = sprintf( __( 'Application password "%1$s" on "%2$s"', 'lenora-security' ), $item['name'], $user ? $user->user_login : '#' . $user_id );
				/* translators: 1: creation date, 2: last use */
				$when   = sprintf( __( 'Made %1$s, last used %2$s.', 'lenora-security' ), gmdate( 'Y-m-d H:i', (int) $item['created'] ) . ' UTC', $used );
				$target = array(
					'user_id' => $user_id,
					'uuid'    => $item['uuid'],
					'name'    => $item['name'],
				);

				if ( $reason ) {
					$findings[] = self::finding( 'app_passwords', $item['uuid'], 'high', $title, $reason . ' ' . $when . ' ' . __( 'Attackers use these to get back in after the password is changed.', 'lenora-security' ), 'delete_app_password', $target, true );
				} else {
					$findings[] = self::finding( 'app_passwords', $item['uuid'], 'low', $title, $when . ' ' . __( 'If you did not connect an app with this name, remove it.', 'lenora-security' ), 'delete_app_password', $target );
				}
			}
		}

		return $findings;
	}

	/**
	 * @return array[]
	 */
	private static function check_settings() {
		$role     = (string) get_option( 'default_role' );
		$open     = (bool) get_option( 'users_can_register' );
		$powerful = in_array( $role, array( 'administrator', 'editor', 'shop_manager' ), true );

		if ( ! $powerful ) {
			return array();
		}

		return array(
			self::finding(
				'settings',
				'default-role',
				'high',
				/* translators: %s: role */
				sprintf( __( 'New accounts get the "%s" role', 'lenora-security' ), $role ),
				$open
					? __( 'Anyone can register and immediately get high rights. The fix turns registration off and sets the role to Subscriber.', 'lenora-security' )
					: __( 'A trick attackers use to keep control. The fix sets the role to Subscriber.', 'lenora-security' ),
				'reset_settings',
				array(),
				true
			),
		);
	}

	/* Database ---------------------------------------------------------------------------------------------------- */

	/**
	 * @return array[]
	 */
	private static function check_options() {
		global $wpdb;

		// Malware settings are not loaded through the options API (they may not be autoloaded).
		$rows     = $wpdb->get_results( "SELECT option_name, LENGTH(option_value) AS bytes FROM {$wpdb->options} WHERE option_name LIKE 'wp\\_%' OR option_name LIKE 'wlh\\_%' OR option_name LIKE 'easypost\\_%' OR option_name LIKE '\\_transient\\_%wlh\\_%' OR option_name LIKE '\\_transient\\_%easypost\\_%'" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$matches  = array();
		$disguise = 0;

		foreach ( (array) $rows as $row ) {
			foreach ( Signatures::options() as $pattern ) {
				if ( preg_match( $pattern, $row->option_name ) ) {
					$matches[ $row->option_name ] = (int) $row->bytes;

					if ( '/^wp_[0-9a-f]{24}$/' === $pattern ) {
						++$disguise;
					}

					break;
				}
			}
		}

		// One "wp_<24 hex>" option alone could be a coincidence; the kit always writes several.
		if ( 1 === $disguise && count( $matches ) === 1 ) {
			$matches = array();
		}

		if ( ! $matches ) {
			return array();
		}

		return array(
			self::finding(
				'options',
				'malware',
				'high',
				/* translators: %d: number of settings */
				sprintf( _n( '%d hidden malware setting', '%d hidden malware settings', count( $matches ), 'lenora-security' ), count( $matches ) ),
				/* translators: %s: option names */
				sprintf( __( 'Settings a malware kit stores in the database (its control-panel address, hidden links and the data it needs to reinstall itself): %s.', 'lenora-security' ), self::list_files( array_keys( $matches ) ) ),
				'delete_options',
				array( 'names' => array_keys( $matches ) ),
				true
			),
		);
	}

	/**
	 * @return array[]
	 */
	private static function check_cron() {
		$crons    = _get_cron_array();
		$hooks    = array();
		$findings = array();

		foreach ( (array) $crons as $events ) {
			foreach ( array_keys( (array) $events ) as $hook ) {
				foreach ( Signatures::cron_hooks() as $pattern ) {
					if ( preg_match( $pattern, (string) $hook ) ) {
						$hooks[ $hook ] = true;
					}
				}
			}
		}

		foreach ( array_keys( $hooks ) as $hook ) {
			$findings[] = self::finding(
				'cron',
				$hook,
				'high',
				/* translators: %s: task name */
				sprintf( __( 'Malware scheduled task "%s"', 'lenora-security' ), $hook ),
				__( 'Runs the malware again on a timer (self-repair, reporting back to its control panel).', 'lenora-security' ),
				'unschedule',
				array( 'hook' => $hook ),
				true
			);
		}

		return $findings;
	}

	/**
	 * Posts whose titles are gambling, adult or pharma spam.
	 *
	 * @return array[]
	 */
	private static function check_content() {
		global $wpdb;

		$rows = $wpdb->get_results( "SELECT ID, post_title, post_author, post_type FROM {$wpdb->posts} WHERE post_status IN ('publish','future','draft','pending','private') AND post_type NOT IN ('revision','attachment','nav_menu_item','wp_global_styles','wp_template','wp_template_part','wp_navigation','customize_changeset','oembed_cache','user_request','wp_block','wp_font_family','wp_font_face') ORDER BY ID DESC LIMIT 50000" ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$spam   = array();
		$titles = array();

		foreach ( (array) $rows as $row ) {
			if ( preg_match( Signatures::spam_title_regex(), (string) $row->post_title ) ) {
				$spam[ (int) $row->ID ] = $row->post_title;
			} elseif ( 'post' === $row->post_type && '' !== trim( (string) $row->post_title ) ) {
				$titles[ strtolower( trim( wp_strip_all_tags( (string) $row->post_title ) ) ) ][] = (int) $row->ID;
			}
		}

		// Posts written by an attacker account this plugin deleted, published again (whatever their title).
		$marked = $wpdb->get_col( $wpdb->prepare( "SELECT p.ID FROM {$wpdb->posts} p INNER JOIN {$wpdb->postmeta} m ON m.post_id = p.ID AND m.meta_key = %s WHERE p.post_status IN ('publish','future','draft','pending','private')", Cleaner::ATTACKER_META ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		foreach ( (array) $marked as $post_id ) {
			$spam[ (int) $post_id ] = get_the_title( (int) $post_id );
		}

		// The same title published again and again: attackers pad a site with copies of a harmless-looking post
		// ("Whales: Giants of the Ocean" six times) to hide links in them. The oldest copy stays.
		$copies = array();
		$named  = array();

		foreach ( $titles as $ids ) {
			if ( count( $ids ) >= 3 ) {
				sort( $ids );
				$named[] = get_the_title( $ids[0] );
				$copies  = array_merge( $copies, array_slice( $ids, 1 ) );
			}
		}

		$findings = array();
		$hidden   = array_diff( self::hidden_posts(), array_keys( $spam ), $copies );

		if ( $hidden ) {
			$findings[] = self::finding(
				'content',
				'hidden',
				'medium',
				/* translators: %d: number of posts */
				sprintf( _n( '%d published post is hidden from visitors', '%d published posts are hidden from visitors', count( $hidden ), 'lenora-security' ), count( $hidden ) ),
				/* translators: %s: example titles */
				sprintf( __( 'They show as published in wp-admin, but the site hides them from its own visitors: %s. Hackers do this so the owner does not notice their spam while search engines are fed it some other way. The fix moves them to the Trash.', 'lenora-security' ), '"' . implode( '", "', array_map( 'wp_html_excerpt', array_map( 'get_the_title', array_slice( $hidden, 0, 3 ) ), array( 60, 60, 60 ) ) ) . '"' ),
				'trash_posts',
				array( 'ids' => array_values( $hidden ) )
			);
		}

		if ( $copies ) {
			$findings[] = self::finding(
				'content',
				'copies',
				'medium',
				/* translators: %d: number of posts */
				sprintf( _n( '%d copy of the same post', '%d copies of the same posts', count( $copies ), 'lenora-security' ), count( $copies ) ),
				/* translators: %s: titles */
				sprintf( __( 'Published three times or more under the same title: %s. Attackers fill hacked sites with copies of a harmless-looking post to hide links in them. The fix moves the copies to the Trash and keeps the oldest one.', 'lenora-security' ), '"' . implode( '", "', array_map( 'wp_html_excerpt', array_slice( $named, 0, 3 ), array( 60, 60, 60 ) ) ) . '"' ),
				'trash_posts',
				array( 'ids' => $copies )
			);
		}

		if ( ! $spam ) {
			return $findings;
		}

		$findings[] = self::finding(
			'content',
			'spam',
			'medium',
			/* translators: %d: number of posts */
			sprintf( _n( '%d spam post (gambling, adult or pharma)', '%d spam posts (gambling, adult or pharma)', count( $spam ), 'lenora-security' ), count( $spam ) ),
			/* translators: %s: example titles */
			sprintf( __( 'For example: %s. The fix moves them to the Trash (WordPress empties it after 30 days). Check them first if your site is about these topics.', 'lenora-security' ), '"' . implode( '", "', array_map( 'wp_html_excerpt', array_slice( $spam, 0, 3 ), array( 60, 60, 60 ) ) ) . '"' ),
			'trash_posts',
			array( 'ids' => array_keys( $spam ) )
		);

		return $findings;
	}

	/**
	 * Published posts the site hides from its own visitors. Asks the site's REST API, like an anonymous visitor (no
	 * login cookie), for the published posts and returns the ones it leaves out. Skipped when the answer cannot be
	 * trusted: REST API switched off or blocked, nothing visible at all, or a membership plugin that hides posts on
	 * purpose.
	 *
	 * @return int[] Post IDs.
	 */
	private static function hidden_posts() {
		global $wpdb;

		require_once ABSPATH . 'wp-admin/includes/plugin.php';

		foreach ( array( 'memberpress/memberpress.php', 'paid-memberships-pro/paid-memberships-pro.php', 'restrict-content/restrictcontent.php', 'restrict-content-pro/restrict-content-pro.php', 'ultimate-member/ultimate-member.php', 's2member/s2member.php', 'woocommerce-memberships/woocommerce-memberships.php', 'members/members.php', 'simple-membership/simple-wp-membership.php', 'wishlist-member/wpm.php', 'sfwd-lms/sfwd_lms.php', 'polylang/polylang.php', 'sitepress-multilingual-cms/sitepress.php' ) as $plugin ) {
			if ( is_plugin_active( $plugin ) ) {
				return array();
			}
		}

		$ids = array_map( 'intval', (array) $wpdb->get_col( "SELECT ID FROM {$wpdb->posts} WHERE post_type = 'post' AND post_status = 'publish' ORDER BY ID DESC LIMIT 500" ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		if ( ! $ids ) {
			return array();
		}

		$seen = array();

		// The normal list a visitor gets, page by page (asking for the IDs directly would bypass the filters that hide
		// posts, so the hidden ones would show up).
		for ( $page = 1; $page <= (int) ceil( count( $ids ) / 100 ); $page++ ) {
			$response = wp_remote_get(
				add_query_arg(
					array(
						'per_page' => 100,
						'page'     => $page,
						'orderby'  => 'id',
						'order'    => 'desc',
						'_fields'  => 'id',
					),
					rest_url( 'wp/v2/posts' )
				),
				array(
					'timeout'   => 20,
					/** This filter is documented in wp-includes/class-wp-http-streams.php */
					'sslverify' => apply_filters( 'https_local_ssl_verify', false ),
				)
			);

			// A later page that does not exist (the visible list is shorter): the end of the list.
			if ( $page > 1 && 400 === (int) wp_remote_retrieve_response_code( $response ) ) {
				break;
			}

			if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
				return array();
			}

			$data = json_decode( wp_remote_retrieve_body( $response ), true );

			if ( ! is_array( $data ) ) {
				return array();
			}

			foreach ( $data as $item ) {
				if ( isset( $item['id'] ) ) {
					$seen[] = (int) $item['id'];
				}
			}
		}

		// Nothing visible at all: the REST API is filtered as a whole (a security plugin), not single posts.
		if ( ! $seen ) {
			return array();
		}

		return array_values( array_diff( $ids, $seen ) );
	}

	/* Code -------------------------------------------------------------------------------------------------------- */

	/**
	 * Must-use plugins run on every page and are not listed under Plugins, so malware hides there.
	 *
	 * @return array[]
	 */
	private static function check_mu_plugins() {
		$dir      = Files::mu_plugin_dir();
		$findings = array();

		foreach ( Files::walk( $dir ) as $path ) {
			$top  = dirname( $path ) === $dir;
			$name = basename( $path );

			if ( '.php' !== substr( $name, -4 ) && ! Files::is_strange_dot_file( $path ) ) {
				continue;
			}

			$contents = Files::read( $path );
			$inspect  = Files::inspect( $contents );
			$rel      = Files::rel( $path );

			if ( '' !== $inspect['marker'] || $inspect['strong'] || Files::is_strange_dot_file( $path ) ) {
				$findings[] = self::finding(
					'mu_plugins',
					$rel,
					'high',
					/* translators: %s: file */
					sprintf( __( 'Malware must-use plugin %s', 'lenora-security' ), $rel ),
					'' !== $inspect['marker']
						/* translators: %s: marker text */
						? sprintf( __( 'Contains "%s", which belongs to a known malware kit. It runs on every page and reinstalls the malware when it is removed.', 'lenora-security' ), $inspect['marker'] )
						: __( 'Contains hidden code that runs commands sent by an attacker.', 'lenora-security' ),
					'quarantine',
					array( 'paths' => array( $rel ) ),
					true
				);
			} elseif ( $top && ! preg_match( '/Plugin Name\s*:/i', $contents ) ) {
				$findings[] = self::finding(
					'mu_plugins',
					$rel,
					$inspect['weak'] ? 'high' : 'medium',
					/* translators: %s: file */
					sprintf( __( 'Unnamed must-use plugin %s', 'lenora-security' ), $rel ),
					__( 'It has no plugin name, so it never shows anywhere in wp-admin, yet it runs on every page. Hosting companies sometimes add these; if you do not know it, quarantine it.', 'lenora-security' ),
					'quarantine',
					array( 'paths' => array( $rel ) ),
					(bool) $inspect['weak']
				);
			}
		}

		return $findings;
	}

	/**
	 * @param string $slug Plugin folder (or single file) name.
	 *
	 * @return bool Whether the plugin contains PHP code at all.
	 */
	private static function has_php( $slug ) {
		$path = Files::plugins_dir() . '/' . $slug;

		if ( is_file( $path ) ) {
			return '.php' === strtolower( substr( $slug, -4 ) );
		}

		foreach ( Files::walk( $path ) as $file ) {
			if ( preg_match( '/\.(php\d?|phtml|phar|inc)$/i', $file ) ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Fake plugins, modified copies of WordPress.org plugins, and files added to other plugins.
	 *
	 * @return array[]
	 */
	private static function check_plugins() {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';

		$findings = array();
		$plugins  = get_plugins();
		$self     = basename( untrailingslashit( LENORA_SECURITY_DIR ) );
		$by_slug  = array();

		foreach ( $plugins as $file => $data ) {
			$slug = false === strpos( $file, '/' ) ? $file : dirname( $file );

			$by_slug[ $slug ] = array(
				'file'    => $file,
				'name'    => $data['Name'],
				'version' => $data['Version'],
				'uri'     => $data['PluginURI'],
				'author'  => trim( wp_strip_all_tags( (string) $data['Author'] ) ),
				'about'   => trim( wp_strip_all_tags( (string) $data['Description'] ) ),
			);
		}

		// How many plugins carry each name (attackers install the same disguise more than once).
		$names = array_count_values( array_map( 'strtolower', wp_list_pluck( $by_slug, 'name' ) ) );

		// Folders without a readable plugin header are checked too (malware sometimes breaks its header on purpose).
		foreach ( (array) glob( Files::plugins_dir() . '/*', GLOB_ONLYDIR ) as $dir ) {
			$slug = basename( $dir );

			if ( ! isset( $by_slug[ $slug ] ) ) {
				$by_slug[ $slug ] = array(
					'file'    => '',
					'name'    => $slug,
					'version' => '',
					'uri'     => '',
					'author'  => '',
					'about'   => '',
				);
			}
		}

		foreach ( $by_slug as $slug => $plugin ) {
			if ( $slug === $self || 'index.php' === $slug ) {
				continue;
			}

			$target = array(
				'slug'    => $slug,
				'file'    => $plugin['file'],
				'version' => $plugin['version'],
				'name'    => $plugin['name'],
			);

			if ( in_array( $slug, Signatures::fake_plugins(), true ) ) {
				$findings[] = self::finding(
					'plugins',
					$slug,
					'high',
					/* translators: %s: plugin name */
					sprintf( __( 'Fake plugin "%s"', 'lenora-security' ), $plugin['name'] ),
					__( 'A known malware plugin: it injects hidden casino links or a script that sends visitors to scam pages.', 'lenora-security' ),
					'delete_plugin',
					$target,
					true
				);
				continue;
			}

			// Single-file plugins that come with WordPress itself (Hello Dolly): compare with WordPress's own copy.
			if ( false === strpos( $slug, '/' ) && '.php' === substr( $slug, -4 ) ) {
				$sums = Integrity::core_sums();
				// The key in WordPress's checksum list (always this name), not the file's location on this site.
				$rel  = 'wp-content/plugins/' . $slug;
				$file = Files::plugins_dir() . '/' . $slug;

				if ( isset( $sums[ $rel ] ) ) {
					if ( md5_file( $file ) !== $sums[ $rel ] ) {
						$findings[] = self::finding(
							'plugins',
							$slug,
							'high',
							/* translators: %s: plugin name */
							sprintf( __( '"%s" was changed', 'lenora-security' ), $plugin['name'] ),
							__( 'This plugin comes with WordPress, but the file differs from the official copy. Attackers hide code in it because nobody looks there. The fix moves it to quarantine (you do not need it).', 'lenora-security' ),
							'quarantine',
							array( 'paths' => array( Files::rel( $file ) ) ),
							true
						);
					}

					continue;
				}
			}

			$main    = $plugin['file'] ? Files::read( Files::plugins_dir() . '/' . $plugin['file'] ) : '';
			$inspect = Files::inspect( $main );

			if ( '' !== $inspect['marker'] || $inspect['strong'] ) {
				$org = Integrity::on_wporg( 'plugin', $slug );

				// A real WordPress.org plugin (Elementor...) with malware injected into it: put back a clean copy, never
				// remove it (the site depends on it).
				if ( true === $org ) {
					$findings[] = self::finding(
						'plugins',
						$slug,
						'high',
						/* translators: %s: plugin name */
						sprintf( __( 'Malware injected into "%s"', 'lenora-security' ), $plugin['name'] ),
						__( 'The plugin itself is genuine (it is on WordPress.org), but an attacker added hidden code to its main file. The fix replaces it with a clean copy from WordPress.org; your settings and designs are kept.', 'lenora-security' ),
						'reinstall_plugin',
						$target,
						true
					);
					continue;
				}

				// WordPress.org could not be asked: do not guess.
				if ( null === $org ) {
					$findings[] = self::finding(
						'plugins',
						$slug,
						'high',
						/* translators: %s: plugin name */
						sprintf( __( 'Hidden code in "%s"', 'lenora-security' ), $plugin['name'] ),
						__( 'Its main file contains code that runs attacker commands. WordPress.org could not be reached to check whether this is a real plugin, so nothing was changed: scan again later, or replace the plugin with a fresh copy from where you got it.', 'lenora-security' ),
						'none',
						$target
					);
					continue;
				}

				$findings[] = self::finding(
					'plugins',
					$slug,
					'high',
					/* translators: %s: plugin name */
					sprintf( __( 'Fake plugin "%s"', 'lenora-security' ), $plugin['name'] ),
					__( 'Its main file contains hidden code that injects scripts or runs attacker commands, and it is not a real WordPress.org plugin.', 'lenora-security' ),
					'delete_plugin',
					$target,
					true
				);
				continue;
			}

			// No version, no author, no description, and not from WordPress.org: real plugins always say what they are
			// and who made them. Attackers' disguises ("Content Helpers", "WP Core Tools"...) leave the header empty.
			if ( '' === trim( (string) $plugin['version'] ) && '' === $plugin['author'] && '' === $plugin['about'] && self::has_php( $slug ) && false === Integrity::on_wporg( 'plugin', $slug ) ) {
				$twins = isset( $names[ strtolower( $plugin['name'] ) ] ) ? $names[ strtolower( $plugin['name'] ) ] : 1;

				$findings[] = self::finding(
					'plugins',
					$slug . '-anonymous',
					'high',
					/* translators: %s: plugin name */
					sprintf( __( 'Unknown plugin "%s" with no details', 'lenora-security' ), $plugin['name'] ),
					( $twins > 1
						/* translators: %d: number of plugins with the same name */
						? sprintf( __( 'It has no version, author or description, it is not from WordPress.org, and %d plugins carry this same name. That is how attackers disguise their plugins. ', 'lenora-security' ), $twins )
						: __( 'It has no version, author or description, and it is not from WordPress.org. That is how attackers disguise their plugins. ', 'lenora-security' ) )
					. __( 'Even switched off, its files can be opened directly from the web, so it is moved to quarantine (it can be put back if you made it yourself).', 'lenora-security' ),
					'delete_plugin',
					$target,
					true
				);
				continue;
			}

			$check = $plugin['version'] ? Integrity::plugin( $slug, $plugin['version'] ) : null;

			if ( null !== $check ) {
				$bad = array_merge( $check['modified'], $check['extra'] );

				if ( $bad ) {
					$findings[] = self::finding(
						'plugins',
						$slug,
						'high',
						/* translators: 1: plugin name, 2: number of files */
						sprintf( __( '"%1$s" has %2$d changed or added files', 'lenora-security' ), $plugin['name'], count( $bad ) ),
						/* translators: %s: files */
						sprintf( __( 'Compared with the official WordPress.org copy. Typical of hidden backdoors. Files: %s. The fix reinstalls a clean copy of the same version (your settings and designs are kept).', 'lenora-security' ), self::list_files( $bad ) ),
						'reinstall_plugin',
						$target,
						true
					);
				} elseif ( $check['missing'] ) {
					$findings[] = self::finding(
						'plugins',
						$slug,
						'low',
						/* translators: 1: plugin name, 2: number of files */
						sprintf( __( '"%1$s" is missing %2$d files', 'lenora-security' ), $plugin['name'], count( $check['missing'] ) ),
						__( 'Not dangerous by itself, but a reinstall makes sure it works as intended.', 'lenora-security' ),
						'reinstall_plugin',
						$target
					);
				}

				continue;
			}

			if ( $plugin['uri'] && preg_match( '#wordpress\.org/plugins/#i', $plugin['uri'] ) && false === Integrity::on_wporg( 'plugin', $slug ) ) {
				$findings[] = self::finding(
					'plugins',
					$slug . '-claim',
					'medium',
					/* translators: %s: plugin name */
					sprintf( __( '"%s" pretends to come from WordPress.org', 'lenora-security' ), $plugin['name'] ),
					__( 'Its header links to WordPress.org, but no plugin with that name exists there. Fake plugins do this to look trustworthy. Delete it if you did not install it on purpose.', 'lenora-security' ),
					'delete_plugin',
					$target
				);
			}

			$findings = array_merge( $findings, self::check_package_folder( 'plugins', $slug, Files::plugins_dir() . '/' . $slug, $plugin['name'] ) );
		}

		return $findings;
	}

	/**
	 * Files added to a plugin or theme that cannot be compared with an official copy (premium or custom).
	 *
	 * Signs: dot files the malware uses to store data, hidden code, and PHP files added long after the rest.
	 *
	 * @param string $check Check key.
	 * @param string $slug  Folder name.
	 * @param string $dir   Absolute folder.
	 * @param string $name  Display name.
	 *
	 * @return array[]
	 */
	private static function check_package_folder( $check, $slug, $dir, $name ) {
		$files = Files::walk( $dir );

		if ( ! $files ) {
			return array();
		}

		$days = array();

		foreach ( $files as $path ) {
			$day          = gmdate( 'Y-m-d', (int) filemtime( $path ) );
			$days[ $day ] = isset( $days[ $day ] ) ? $days[ $day ] + 1 : 1;
		}

		arsort( $days );
		$base     = strtotime( (string) key( $days ) . ' 23:59:59 UTC' ) + 3 * DAY_IN_SECONDS;
		$dots     = array();
		$malware  = array();
		$modified = array();
		$late     = array();

		foreach ( $files as $path ) {
			$rel = Files::rel( $path );

			if ( Files::is_strange_dot_file( $path ) ) {
				$dots[] = $rel;
				continue;
			}

			if ( ! preg_match( '/\.(php\d?|phtml|phar|inc)$/i', $path ) ) {
				continue;
			}

			$is_late = filemtime( $path ) > $base;
			$inspect = Files::inspect( Files::read( $path ) );

			if ( '' !== $inspect['marker'] || $inspect['strong'] ) {
				if ( $is_late ) {
					$malware[] = $rel;
				} else {
					$modified[] = $rel;
				}
			} elseif ( $is_late ) {
				$late[] = $rel;
			}
		}

		$findings = array();

		// Dot files of this malware family, hidden code, or PHP added later in a folder that has either.
		if ( $dots || $malware ) {
			$quarantine = array_merge( $dots, $malware, $late );
			$findings[] = self::finding(
				$check,
				$slug . '-added',
				'high',
				/* translators: 1: plugin or theme name, 2: number of files */
				sprintf( __( '%2$d files added to "%1$s" by an attacker', 'lenora-security' ), $name, count( $quarantine ) ),
				/* translators: %s: files */
				sprintf( __( 'Hidden data files and backdoors added after it was installed: %s. They are moved to quarantine (the plugin keeps working). Reinstalling a fresh copy from the vendor afterwards is best.', 'lenora-security' ), self::list_files( $quarantine ) ),
				'quarantine',
				array( 'paths' => $quarantine ),
				true
			);
		} elseif ( $late ) {
			$findings[] = self::finding(
				$check,
				$slug . '-late',
				'medium',
				/* translators: 1: plugin or theme name, 2: number of files */
				sprintf( __( '%2$d PHP files in "%1$s" were added after the rest', 'lenora-security' ), $name, count( $late ) ),
				/* translators: %s: files */
				sprintf( __( 'Could be an update, or files an attacker added: %s. Compare with a fresh copy from the vendor.', 'lenora-security' ), self::list_files( $late ) ),
				'quarantine',
				array( 'paths' => $late )
			);
		}

		if ( $modified ) {
			$findings[] = self::finding(
				$check,
				$slug . '-modified',
				'high',
				/* translators: %s: plugin or theme name */
				sprintf( __( 'Hidden code inside "%s"', 'lenora-security' ), $name ),
				/* translators: %s: files */
				sprintf( __( 'These original files contain code that runs attacker commands: %s. Removing them would break it, so replace it with a fresh copy from the vendor.', 'lenora-security' ), self::list_files( $modified ) )
			);
		}

		return $findings;
	}

	/**
	 * WordPress core files compared with the official release, and unknown files next to them.
	 *
	 * @return array[]
	 */
	private static function check_core() {
		$check    = Integrity::core();
		$findings = array();

		if ( ! $check['ok'] ) {
			return array( self::finding( 'core', 'unchecked', 'low', __( 'WordPress files could not be checked', 'lenora-security' ), __( 'WordPress.org could not be reached. Try again later.', 'lenora-security' ) ) );
		}

		if ( $check['modified'] || $check['missing'] ) {
			$changed    = array_merge( $check['modified'], $check['missing'] );
			$findings[] = self::finding(
				'core',
				'modified',
				$check['modified'] ? 'high' : 'medium',
				/* translators: %d: number of files */
				sprintf( _n( '%d WordPress file is changed or missing', '%d WordPress files are changed or missing', count( $changed ), 'lenora-security' ), count( $changed ) ),
				/* translators: %s: files */
				sprintf( __( 'Compared with the official release: %s. The fix downloads WordPress again and replaces its files (wp-content and wp-config.php are not touched).', 'lenora-security' ), self::list_files( $changed ) ),
				'reinstall_core',
				array( 'files' => $changed ),
				true
			);
		}

		$extra = array();

		foreach ( $check['extra'] as $rel ) {
			if ( preg_match( '/\.(php\d?|phtml|phar|inc)$/i', $rel ) || Files::is_strange_dot_file( $rel ) ) {
				$extra[] = $rel;
			}
		}

		if ( $extra ) {
			$findings[] = self::finding(
				'core',
				'extra',
				'high',
				/* translators: %d: number of files */
				sprintf( _n( '%d unknown file inside WordPress', '%d unknown files inside WordPress', count( $extra ), 'lenora-security' ), count( $extra ) ),
				/* translators: %s: files */
				sprintf( __( 'Files that are not part of WordPress, hidden among its own files (backdoors and their data): %s.', 'lenora-security' ), self::list_files( $extra ) ),
				'quarantine',
				array( 'paths' => $extra ),
				true
			);
		}

		// PHP code in the site folder that is not WordPress (also files like ".dat" that hold PHP).
		$known = array_merge( $check['root'], array( 'wp-config.php' ) );
		$root  = array();

		foreach ( (array) scandir( Files::root_dir() ) as $name ) {
			$path = Files::root_dir() . '/' . $name;

			if ( ! is_file( $path ) || in_array( $name, $known, true ) || filesize( $path ) > Files::MAX_READ ) {
				continue;
			}

			$contents = Files::read( $path );

			if ( false === strpos( $contents, '<?php' ) && false === strpos( $contents, '<?=' ) ) {
				continue;
			}

			$inspect = Files::inspect( $contents );
			$hidden  = '.' === substr( $name, 0, 1 ) || ! preg_match( '/\.php\d?$/i', $name );

			if ( '' !== $inspect['marker'] || $inspect['strong'] || $hidden ) {
				$root[] = $name;
			} else {
				$findings[] = self::finding(
					'core',
					'root-' . $name,
					'medium',
					/* translators: %s: file */
					sprintf( __( 'Unknown PHP file in the site folder: %s', 'lenora-security' ), $name ),
					__( 'Not part of WordPress. Some hosts or tools add files here; if you do not know it, quarantine it.', 'lenora-security' ),
					'quarantine',
					array( 'paths' => array( $name ) )
				);
			}
		}

		if ( $root ) {
			$findings[] = self::finding(
				'core',
				'root-malware',
				'high',
				/* translators: %d: number of files */
				sprintf( _n( '%d malware file in the site folder', '%d malware files in the site folder', count( $root ), 'lenora-security' ), count( $root ) ),
				/* translators: %s: files */
				sprintf( __( 'PHP code hidden in the site folder (often with a fake extension such as .dat): %s.', 'lenora-security' ), implode( ', ', $root ) ),
				'quarantine',
				array( 'paths' => $root ),
				true
			);
		}

		return $findings;
	}

	/**
	 * Themes compared with the official WordPress.org zip; other themes checked for added files.
	 *
	 * @return array[]
	 */
	private static function check_themes() {
		$findings = array();

		foreach ( wp_get_themes( array( 'errors' => null ) ) as $slug => $theme ) {
			$name    = $theme->get( 'Name' ) ? $theme->get( 'Name' ) : $slug;
			$version = (string) $theme->get( 'Version' );
			$on_org  = $version && ! $theme->parent() ? Integrity::on_wporg( 'theme', $slug ) : false;
			$check   = $on_org ? Integrity::theme( $slug, $version ) : null;

			if ( null !== $check ) {
				$bad = array_merge( $check['modified'], $check['extra'] );

				if ( $bad ) {
					$findings[] = self::finding(
						'themes',
						$slug,
						'high',
						/* translators: 1: theme name, 2: number of files */
						sprintf( __( 'Theme "%1$s" has %2$d changed or added files', 'lenora-security' ), $name, count( $bad ) ),
						/* translators: %s: files */
						sprintf( __( 'Compared with the official WordPress.org copy: %s. The fix reinstalls a clean copy of the same version (your Customizer settings are kept; edits made directly in its files are lost — use a child theme for those).', 'lenora-security' ), self::list_files( $bad ) ),
						'reinstall_theme',
						array(
							'slug'    => $slug,
							'version' => $version,
							'name'    => $name,
						),
						true
					);
				}

				continue;
			}

			$findings = array_merge( $findings, self::check_package_folder( 'themes', $slug, wp_normalize_path( $theme->get_stylesheet_directory() ), $name ) );
		}

		return $findings;
	}

	/**
	 * Uploads (no code belongs there) and unknown things directly inside wp-content.
	 *
	 * @return array[]
	 */
	private static function check_files() {
		$findings = array();
		$content  = Files::content_dir();
		$uploads  = wp_get_upload_dir();
		$up_dir   = wp_normalize_path( $uploads['basedir'] );

		// Folders and files a malware kit creates inside wp-content.
		$known = array( basename( Files::plugins_dir() ), basename( get_theme_root() ), basename( $up_dir ), basename( Files::mu_plugin_dir() ), 'plugins', 'themes', 'uploads', 'mu-plugins', 'languages', 'upgrade', 'upgrade-temp-backup', 'cache', 'index.php', 'debug.log', 'advanced-cache.php', 'object-cache.php', 'db.php', 'maintenance.php', 'sunrise.php', 'db-error.php', 'install.php', 'fatal-error-handler.php', 'php-error.php', 'blog-deleted.php', 'blog-inactive.php', 'blog-suspended.php' );

		foreach ( (array) scandir( $content ) as $name ) {
			if ( '.' === $name || '..' === $name || in_array( $name, $known, true ) ) {
				continue;
			}

			$path = $content . '/' . $name;
			$rel  = Files::rel( $path );
			$kit  = false;

			foreach ( Signatures::kit_folders() as $pattern ) {
				if ( is_dir( $path ) && preg_match( $pattern, $name ) ) {
					$kit = true;
				}
			}

			if ( is_dir( $path ) ) {
				$marker = '';

				if ( ! $kit ) {
					foreach ( Files::walk( $path ) as $file ) {
						if ( preg_match( '/\.(php\d?|phtml|phar)$/i', $file ) ) {
							$inspect = Files::inspect( Files::read( $file ) );

							if ( '' !== $inspect['marker'] || $inspect['strong'] ) {
								$marker = Files::rel( $file );
								break;
							}
						}
					}
				}

				if ( $kit || '' !== $marker ) {
					$findings[] = self::finding(
						'files',
						$rel,
						'high',
						/* translators: %s: folder */
						sprintf( __( 'Malware folder %s', 'lenora-security' ), $rel ),
						$kit
							? __( 'A spare copy a malware kit keeps so it can reinstall itself.', 'lenora-security' )
							/* translators: %s: file */
							: sprintf( __( 'Contains malware (%s).', 'lenora-security' ), $marker ),
						'quarantine',
						array( 'paths' => array( $rel ) ),
						true
					);
				}

				continue;
			}

			// Empty marker files such as ".60734cb31e5b7ddc".
			if ( preg_match( '/^\.[0-9a-f]{12,}$/', $name ) ) {
				$findings[] = self::finding( 'files', $rel, 'high', /* translators: %s: file */ sprintf( __( 'Malware marker file %s', 'lenora-security' ), $rel ), __( 'An empty file a malware kit uses to recognise sites it has infected.', 'lenora-security' ), 'quarantine', array( 'paths' => array( $rel ) ), true );
				continue;
			}

			if ( preg_match( '/\.(php\d?|phtml|phar)$/i', $name ) ) {
				$inspect = Files::inspect( Files::read( $path ) );

				if ( '' !== $inspect['marker'] || $inspect['strong'] ) {
					$findings[] = self::finding( 'files', $rel, 'high', /* translators: %s: file */ sprintf( __( 'Malware file %s', 'lenora-security' ), $rel ), __( 'Contains hidden code that runs attacker commands.', 'lenora-security' ), 'quarantine', array( 'paths' => array( $rel ) ), true );
				}
			}
		}

		// Drop-ins (object-cache.php, db.php, advanced-cache.php) load before plugins.
		foreach ( array( 'advanced-cache.php', 'object-cache.php', 'db.php', 'sunrise.php' ) as $dropin ) {
			$path = $content . '/' . $dropin;

			if ( is_file( $path ) ) {
				$inspect = Files::inspect( Files::read( $path ) );

				if ( '' !== $inspect['marker'] || $inspect['strong'] ) {
					$findings[] = self::finding( 'files', 'dropin-' . $dropin, 'high', /* translators: %s: file */ sprintf( __( 'Malware in the drop-in %s', 'lenora-security' ), $dropin ), __( 'This file loads before every plugin. Quarantining it only turns off the cache it may provide.', 'lenora-security' ), 'quarantine', array( 'paths' => array( Files::rel( $path ) ) ), true );
				}
			}
		}

		// Code in uploads.
		$code = array();

		// The plugin's own folder in uploads (the quarantine) is not scanned.
		foreach ( Files::walk( $up_dir, array( Files::storage_dir() ) ) as $path ) {
			$name = basename( $path );

			if ( ! preg_match( '/\.(php\d?|phtml|phar|pht|phps|shtml)$/i', $name ) && '.htaccess' !== $name ) {
				continue;
			}

			$contents = Files::read( $path );

			if ( '.htaccess' === $name ) {
				if ( preg_match( '/(AddHandler|SetHandler|AddType)[^\n]*(php|x-httpd)/i', $contents ) ) {
					$code[] = Files::rel( $path );
				}

				continue;
			}

			// The "Silence is golden" index files WordPress and plugins place in folders.
			if ( 'index.php' === strtolower( $name ) && strlen( $contents ) < 200 && ! preg_match( '/\$|\(/', preg_replace( '#^\s*<\?php\s*(//[^\n]*|/\*.*?\*/)?\s*#s', '', $contents ) ) ) {
				continue;
			}

			// Caches plugins write as PHP that only returns data (MetForm's icon cache, for example): cannot run anything.
			if ( Files::is_data_only( $path ) ) {
				continue;
			}

			$code[] = Files::rel( $path );
		}

		if ( $code ) {
			$findings[] = self::finding(
				'files',
				'uploads',
				'high',
				/* translators: %d: number of files */
				sprintf( _n( '%d code file in uploads', '%d code files in uploads', count( $code ), 'lenora-security' ), count( $code ) ),
				/* translators: %s: files */
				sprintf( __( 'The uploads folder is for images and documents; code there is how attackers keep a way in: %s.', 'lenora-security' ), self::list_files( $code ) ),
				'quarantine',
				array( 'paths' => $code ),
				true
			);
		}

		return $findings;
	}

	/* Visible effects --------------------------------------------------------------------------------------------- */

	/**
	 * The homepage as a visitor and as Google see it: hidden links and disguised scripts.
	 *
	 * @return array[]
	 */
	private static function check_homepage() {
		$findings = array();
		$agents   = array(
			'visitor' => 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0 Safari/537.36',
			'google'  => 'Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)',
		);
		$home     = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		$hosts    = array();
		$scripts  = 0;
		$fetched  = false;

		foreach ( $agents as $agent ) {
			$response = wp_remote_get(
				add_query_arg( 'lenora-security-check', time(), home_url( '/' ) ),
				array(
					'timeout'    => 25,
					'user-agent' => $agent,
					'sslverify'  => false,
				)
			);

			if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
				continue;
			}

			$fetched = true;
			$html    = (string) wp_remote_retrieve_body( $response );

			// Links inside elements styled to be invisible.
			if ( preg_match_all( '#<(?:div|span|p|a|section)[^>]*style=["\'][^"\']*(?:font-size:\s*0|display:\s*none|visibility:\s*hidden|color:\s*transparent|left:\s*-\d{3,}px|top:\s*-\d{3,}px|opacity:\s*0[;"\'])[^"\']*["\'][^>]*>(.{0,1500}?)</(?:div|span|p|a|section)>#is', $html, $blocks ) ) {
				foreach ( $blocks[0] as $block ) {
					if ( preg_match_all( '#href=["\']https?://([^/"\']+)#i', $block, $links ) ) {
						foreach ( $links[1] as $host ) {
							if ( strtolower( $host ) !== strtolower( $home ) ) {
								$hosts[ strtolower( $host ) ] = true;
							}
						}
					}
				}
			}

			// Disguised inline scripts (built from character codes and run with eval).
			if ( preg_match_all( '#<script(?![^>]*\bsrc=)[^>]*>(.*?)</script>#is', $html, $inline ) ) {
				foreach ( $inline[1] as $code ) {
					$signs = (int) preg_match( '/\beval\s*\(/', $code ) + (int) preg_match( '/\bfetch\s*\(/', $code ) + (int) preg_match( '/(\[\s*(\d{2,3}\s*,\s*){20,}\d{2,3}\s*\])|(\(\d{1,3}[+^*-]\d{1,3}\)\s*,\s*){20,}/', $code ) + (int) preg_match( '/\\\\u00[0-9a-f]{2}[a-z]/i', $code );

					if ( strlen( $code ) > 3000 && $signs >= 2 ) {
						++$scripts;
					}
				}
			}
		}

		if ( ! $fetched ) {
			return array( self::finding( 'homepage', 'unreachable', 'low', __( 'The homepage could not be loaded', 'lenora-security' ), __( 'The server could not open its own homepage, so hidden links and scripts were not checked.', 'lenora-security' ) ) );
		}

		if ( $hosts ) {
			$findings[] = self::finding(
				'homepage',
				'hidden-links',
				'high',
				/* translators: %d: number of sites */
				sprintf( _n( 'Hidden links to %d other site on the homepage', 'Hidden links to %d other sites on the homepage', count( $hosts ), 'lenora-security' ), count( $hosts ) ),
				/* translators: %s: hosts */
				sprintf( __( 'Invisible to visitors but read by Google, which can get the site penalised: %s. They disappear when the malware causing them is cleaned; scan again afterwards.', 'lenora-security' ), self::list_files( array_keys( $hosts ), 8 ) )
			);
		}

		if ( $scripts ) {
			$findings[] = self::finding(
				'homepage',
				'scripts',
				'high',
				/* translators: %d: number of scripts */
				sprintf( _n( '%d disguised script on the homepage', '%d disguised scripts on the homepage', $scripts, 'lenora-security' ), $scripts ),
				__( 'Scrambled code that downloads more code from elsewhere and runs it in visitors\' browsers, typically to show fake "update" or "verify you are human" pages. It disappears when the malware causing it is cleaned; scan again afterwards.', 'lenora-security' )
			);
		}

		return $findings;
	}
}
