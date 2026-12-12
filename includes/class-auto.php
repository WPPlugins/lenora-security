<?php
/**
 * Automatic cleaning: starts by itself when the plugin is activated (and once a day), runs in small steps in the
 * background (WP-Cron), and is also pushed along by the Security screen while it is open, so it finishes even on
 * hosts with slow or disabled WP-Cron and never hits a PHP time-out.
 *
 * Only findings the scanner is sure about ("auto") are fixed. Files go to quarantine, posts to the Trash; anything
 * that needs a person stays in the report.
 *
 * @package LenoraSecurity
 */

namespace LenoraSecurity;

defined( 'ABSPATH' ) || exit;

final class Auto {

	const OPTION = 'lenora_security_auto';
	const HOOK   = 'lenora_security_auto_step';
	const DAILY  = 'lenora_security_daily';
	const MUTEX  = 'lenora_security_auto_busy';

	/**
	 * Small autoloaded flag while a run is going, so every page load can cheaply restart a run that stopped.
	 */
	const FLAG = 'lenora_security_auto_on';

	/**
	 * Secret for the site's own background requests (one step starts the next).
	 */
	const KEY  = 'lenora_security_auto_key';

	/**
	 * Set when the owner agreed to automatic cleaning ("Clean my site"); the daily clean only runs after that.
	 */
	const CONSENT = 'lenora_security_consent';
	const KICK = 'lenora_security_auto_kick';

	/**
	 * Seconds of work per background step.
	 */
	const BUDGET = 20;

	/**
	 * Scan-and-fix rounds before giving up on findings that keep coming back.
	 */
	const MAX_PASSES = 2;

	/**
	 * Whether this request holds the lock.
	 *
	 * @var bool
	 */
	private static $holding = false;

	public static function init() {
		add_action( self::HOOK, array( __CLASS__, 'cron_step' ) );
		add_action( self::DAILY, array( __CLASS__, 'daily' ) );
		add_action( 'init', array( __CLASS__, 'nudge' ) );
		add_action( 'wp_ajax_nopriv_lenora_security_auto_bg', array( __CLASS__, 'background' ) );
		add_action( 'wp_ajax_lenora_security_auto_bg', array( __CLASS__, 'background' ) );
	}

	/**
	 * @return array Current state.
	 */
	public static function state() {
		$saved = get_option( self::OPTION, array() );

		return array_merge(
			array(
				'status'    => 'idle',
				'reason'    => '',
				'stage'     => 'scan',
				'checks'    => array(),
				'findings'  => array(),
				'queue'     => array(),
				'results'   => array(),
				'passes'    => 0,
				'total'     => 0,
				'doing'     => '',
				'keep_user' => 0,
				'started'   => 0,
				'updated'   => 0,
				'finished'  => 0,
				'seen'      => true,
			),
			is_array( $saved ) ? $saved : array()
		);
	}

	/**
	 * @return bool
	 */
	public static function is_running() {
		$state = self::state();

		return 'running' === $state['status'];
	}

	/**
	 * Starts a scan-and-clean in the background.
	 *
	 * @param int    $keep_user Account that is never deleted or logged out (the person who started it).
	 * @param string $reason    install, daily or manual.
	 */
	public static function start( $keep_user = 0, $reason = 'manual' ) {
		$state = self::state();

		// One at a time (a run that stopped moving for 15 minutes is started over).
		if ( 'running' === $state['status'] && $state['updated'] > time() - 15 * MINUTE_IN_SECONDS ) {
			return;
		}

		update_option(
			self::OPTION,
			array(
				'status'    => 'running',
				'reason'    => $reason,
				'stage'     => 'scan',
				'checks'    => array_keys( Scanner::checks() ),
				'findings'  => array(),
				'queue'     => array(),
				'results'   => array(),
				'passes'    => 0,
				'total'     => 0,
				'doing'     => '',
				'keep_user' => (int) $keep_user,
				'started'   => time(),
				'updated'   => time(),
				'finished'  => 0,
				'seen'      => 'daily' === $reason,
			),
			false
		);
		update_option( self::FLAG, 1, true );
		Log::add( 'clean', __( 'Automatic scan and clean started.', 'lenora-security' ) );
		// Only queued here: during activation the plugin is not marked active yet, so a background request started
		// now would not know the job. The next page load starts it (see nudge()).
		self::schedule();
	}

	/**
	 * Queues the next step as a WP-Cron job (the fallback when the site cannot call itself).
	 */
	private static function schedule() {
		if ( ! wp_next_scheduled( self::HOOK ) ) {
			wp_schedule_single_event( time() - 1, self::HOOK );
		}
	}

	/**
	 * Starts the next step now, in a background request to the site itself (does not wait for it).
	 *
	 * @param bool $next True from a worker that just finished its step: always start the next one. Page loads
	 *                   (false) start one at most every 30 seconds, and not while a worker is busy.
	 */
	private static function kick( $next = false ) {
		if ( ! $next && ( get_transient( self::KICK ) || self::busy() ) ) {
			return;
		}

		$key = get_option( self::KEY );

		if ( ! $key ) {
			$key = wp_generate_password( 32, false );
			update_option( self::KEY, $key, false );
		}

		set_transient( self::KICK, 1, 30 );
		wp_remote_post(
			admin_url( 'admin-ajax.php' ),
			array(
				'timeout'   => 0.01,
				'blocking'  => false,
				/** This filter is documented in wp-includes/class-wp-http-streams.php */
				'sslverify' => apply_filters( 'https_local_ssl_verify', false ),
				'body'      => array(
					'action' => 'lenora_security_auto_bg',
					'key'    => $key,
				),
			)
		);
	}

	/**
	 * The site's own background request: one step, then the next.
	 */
	public static function background() {
		$key = get_option( self::KEY );

		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- No user session: checked with the site's own secret.
		if ( ! $key || ! isset( $_POST['key'] ) || ! hash_equals( $key, sanitize_text_field( wp_unslash( $_POST['key'] ) ) ) ) {
			wp_die( '', '', array( 'response' => 403 ) );
		}

		ignore_user_abort( true );
		self::continue_run( self::step( self::BUDGET ) );
		wp_die( '', '', array( 'response' => 200 ) );
	}

	public static function cron_step() {
		self::continue_run( self::step( self::BUDGET ) );
	}

	/**
	 * @param array $state State after a step.
	 */
	private static function continue_run( array $state ) {
		if ( 'running' !== $state['status'] ) {
			return;
		}

		self::schedule();
		self::kick( true );
	}

	/**
	 * On every page load while a run is going: start the next step if nothing is working on it (the first step
	 * after activation, a host that killed a request).
	 */
	public static function nudge() {
		if ( ! get_option( self::FLAG ) || self::busy() ) {
			return;
		}

		if ( ! self::is_running() ) {
			delete_option( self::FLAG );

			return;
		}

		self::schedule();
		self::kick();
	}

	public static function daily() {
		if ( self::agreed() && Lock::settings()['auto_clean'] ) {
			self::start( 0, 'daily' );
		}
	}

	/**
	 * @return bool Whether the owner agreed to automatic cleaning.
	 */
	public static function agreed() {
		return (bool) get_option( self::CONSENT );
	}

	public static function agree() {
		if ( ! self::agreed() ) {
			update_option( self::CONSENT, time(), false );
		}
	}

	/**
	 * "Clean my site": turns Admin Lock on (the first time) and starts the first clean.
	 *
	 * @param int $user_id Who started it (never deleted, stays logged in).
	 */
	public static function begin( $user_id ) {
		self::agree();

		if ( false === get_option( Lock::OPTION, false ) ) {
			Lock::enable();
		}

		self::start( $user_id, 'install' );
	}

	/**
	 * Does work for up to $budget seconds.
	 *
	 * @param int $budget Seconds.
	 *
	 * @return array State afterwards.
	 */
	public static function step( $budget ) {
		$state = self::state();

		if ( 'running' !== $state['status'] || ! self::lock() ) {
			return $state;
		}

		// Read again now that this request has the lock: another one may have just finished a step.
		$state = self::state();

		if ( 'running' !== $state['status'] ) {
			self::unlock();

			return $state;
		}

		// Also released if PHP stops halfway (a fatal error, a time-out): otherwise the next step waits 10 minutes.
		register_shutdown_function( array( __CLASS__, 'unlock' ) );

		Cleaner::$keep_user = (int) $state['keep_user'];
		$start              = microtime( true );

		while ( 'running' === $state['status'] ) {
			$state            = self::advance( $state );
			$state['updated'] = time();
			update_option( self::OPTION, $state, false );

			if ( microtime( true ) - $start >= $budget ) {
				break;
			}
		}

		self::unlock();

		return $state;
	}

	/**
	 * Only one request works at a time. Adding a row is atomic in the database (two requests cannot both add it),
	 * unlike reading and then writing a transient. A lock left by a request that died is taken over after
	 * 10 minutes.
	 *
	 * @return bool Whether this request got the lock.
	 */
	private static function lock() {
		global $wpdb;

		$added = $wpdb->query( $wpdb->prepare( "INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')", self::MUTEX, time() ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		if ( $added ) {
			self::$holding = true;

			return true;
		}

		$since = (int) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::MUTEX ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		if ( $since && $since < time() - 10 * MINUTE_IN_SECONDS ) {
			// Take over a dead lock, but only if no other request took it over first.
			self::$holding = (bool) $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->options} SET option_value = %s WHERE option_name = %s AND option_value = %s", time(), self::MUTEX, $since ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

			return self::$holding;
		}

		return false;
	}

	/**
	 * Releases the lock if this request holds it (safe to call more than once).
	 */
	public static function unlock() {
		global $wpdb;

		if ( ! self::$holding ) {
			return;
		}

		self::$holding = false;
		$wpdb->delete( $wpdb->options, array( 'option_name' => self::MUTEX ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
	}

	/**
	 * @return bool Whether a request is working right now (cheap check, not a lock).
	 */
	private static function busy() {
		global $wpdb;

		$since = (int) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::MUTEX ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		return $since && $since > time() - 10 * MINUTE_IN_SECONDS;
	}

	/**
	 * One unit of work: one check, or one fix.
	 *
	 * @param array $state State.
	 *
	 * @return array
	 */
	private static function advance( array $state ) {
		if ( 'scan' === $state['stage'] ) {
			$check = array_shift( $state['checks'] );

			if ( null === $check ) {
				return self::plan( $state );
			}

			$labels         = Scanner::checks();
			$state['doing'] = isset( $labels[ $check ] ) ? $labels[ $check ] : $check;

			foreach ( Scanner::run_check( $check ) as $finding ) {
				$state['findings'][ $finding['id'] ] = $finding;
			}

			return $state;
		}

		$id = array_shift( $state['queue'] );

		if ( null === $id ) {
			// Fixed everything: scan again to confirm (and to catch malware that put itself back).
			$state['stage']    = 'scan';
			$state['checks']   = array_keys( Scanner::checks() );
			$state['findings'] = array();

			return $state;
		}

		if ( isset( $state['findings'][ $id ] ) ) {
			$state['doing']     = $state['findings'][ $id ]['title'];
			$state['results'][] = Cleaner::fix( $state['findings'][ $id ] );
		}

		return $state;
	}

	/**
	 * After a scan: queue what can be fixed safely, or finish.
	 *
	 * @param array $state State.
	 *
	 * @return array
	 */
	private static function plan( array $state ) {
		$order = array_flip( Cleaner::order() );
		$queue = array();

		foreach ( $state['findings'] as $id => $finding ) {
			// Spam posts only go to the Trash on the first clean after installing, never in the daily check.
			$spam = in_array( $id, array( 'content:spam', 'content:copies', 'content:hidden' ), true ) && 'install' === $state['reason'];

			if ( ( ! empty( $finding['auto'] ) || $spam ) && isset( $order[ $finding['fix'] ] ) ) {
				$queue[ $id ] = $order[ $finding['fix'] ];
			}
		}

		if ( ! $queue || $state['passes'] >= self::MAX_PASSES ) {
			return self::finish( $state );
		}

		asort( $queue );
		$state['queue']  = array_keys( $queue );
		$state['total']  = count( $state['queue'] );
		$state['stage']  = 'fix';
		$state['passes'] = $state['passes'] + 1;

		return $state;
	}

	/**
	 * @param array $state State.
	 *
	 * @return array
	 */
	private static function finish( array $state ) {
		Scanner::save( array_values( $state['findings'] ) );

		$fixed = array_filter( wp_list_pluck( $state['results'], 'ok' ) );

		if ( $fixed ) {
			wp_cache_flush();
			// Stolen login cookies stop working; the person who installed the plugin stays logged in.
			Cleaner::log_out_others( (int) $state['keep_user'] );
			// Deleted attacker accounts are no longer remembered as real administrators.
			Lock::relock();

			$sum    = Scanner::summary( $state['findings'] );
			$titles = array();

			foreach ( $state['results'] as $result ) {
				if ( $result['ok'] ) {
					$titles[] = '- ' . $result['title'];
				}
			}

			Log::alert(
				/* translators: %s: site name */
				sprintf( __( '[%s] Hacked files and accounts were cleaned', 'lenora-security' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ) ),
				/* translators: 1: number of fixes, 2: list of fixes, 3: number of findings left, 4: URL */
				sprintf( __( "Lenora Security fixed %1\$d problems on your site:\n\n%2\$s\n\n%3\$d findings need a look: %4\$s", 'lenora-security' ), count( $fixed ), implode( "\n", $titles ), $sum['high'] + $sum['medium'], admin_url( 'admin.php?page=lenora-security' ) )
			);
		}

		Log::add(
			'clean',
			/* translators: %d: number of fixes */
			sprintf( __( 'Automatic scan and clean finished: %d problems fixed.', 'lenora-security' ), count( $fixed ) )
		);

		delete_option( self::FLAG );
		$state['status']   = 'done';
		$state['stage']    = 'done';
		$state['doing']    = '';
		$state['finished'] = time();
		$state['checks']   = array();
		$state['queue']    = array();
		$state['findings'] = array();
		// Nothing to tell after a quiet daily check.
		$state['seen'] = $state['seen'] && ! $fixed;

		return $state;
	}

	/**
	 * @param array $state State.
	 *
	 * @return array{status: string, percent: int, text: string}
	 */
	public static function progress( array $state ) {
		$checks = count( Scanner::checks() );

		if ( 'running' !== $state['status'] ) {
			return array(
				'status'  => $state['status'],
				'percent' => 100,
				'text'    => '',
			);
		}

		if ( 'fix' === $state['stage'] ) {
			$done    = $state['total'] - count( $state['queue'] );
			$percent = 45 + (int) ( 40 * $done / max( 1, $state['total'] ) );
			/* translators: 1: number, 2: total, 3: what */
			$text = sprintf( __( 'Fixing %1$d of %2$d: %3$s', 'lenora-security' ), min( $done + 1, $state['total'] ), $state['total'], $state['doing'] );
		} else {
			$done    = $checks - count( $state['checks'] );
			$percent = ( $state['passes'] ? 85 : 0 ) + (int) ( ( $state['passes'] ? 15 : 45 ) * $done / max( 1, $checks ) );
			/* translators: %s: what */
			$text = sprintf( $state['passes'] ? __( 'Checking again: %s', 'lenora-security' ) : __( 'Checking: %s', 'lenora-security' ), $state['doing'] ? $state['doing'] : '…' );
		}

		return array(
			'status'  => 'running',
			'percent' => min( 99, $percent ),
			'text'    => $text,
		);
	}

	/**
	 * The person has seen the result.
	 */
	public static function mark_seen() {
		$state = self::state();

		if ( 'done' === $state['status'] && ! $state['seen'] ) {
			$state['seen'] = true;
			update_option( self::OPTION, $state, false );
		}
	}
}
