<?php
/**
 * Closes the usual ways in that Admin Lock does not cover: password guessing on the login form, the old XML-RPC
 * login door, and listing the site's usernames. On after the owner started the first clean ("Clean my site"), each
 * one can be switched off under Security → Protection.
 *
 * @package LenoraSecurity
 */

namespace LenoraSecurity;

defined( 'ABSPATH' ) || exit;

final class Harden {

	/**
	 * Wrong passwords before a lockout, and how long it lasts.
	 */
	const MAX_FAILS = 5;
	const LOCK_TIME = 900;

	public static function init() {
		if ( ! Auto::agreed() ) {
			return;
		}

		$settings = Lock::settings();

		if ( $settings['limit_logins'] ) {
			add_filter( 'authenticate', array( __CLASS__, 'refuse_locked' ), 30, 2 );
			add_action( 'wp_login_failed', array( __CLASS__, 'count_failure' ), 10, 1 );
			add_action( 'wp_login', array( __CLASS__, 'forget_failures' ), 10, 1 );
		}

		if ( $settings['block_xmlrpc'] && ! self::needs_xmlrpc() ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', array( __CLASS__, 'drop_pingbacks' ) );
			add_filter( 'wp_headers', array( __CLASS__, 'drop_pingback_header' ) );
		}

		if ( $settings['hide_users'] ) {
			add_filter( 'rest_endpoints', array( __CLASS__, 'hide_user_endpoints' ) );
			add_action( 'template_redirect', array( __CLASS__, 'hide_author_scan' ), 0 );
		}
	}

	/* Login ------------------------------------------------------------------------------------------------------ */

	/**
	 * One counter per address and username: a guessing attack locks only that pair, so other people who share the
	 * address (an office, a proxy) can still log in with their own accounts.
	 *
	 * @param string $username Username or email typed in.
	 *
	 * @return string Transient key.
	 */
	private static function key( $username ) {
		return 'lenora_sec_login_' . md5( Log::ip() . '|' . strtolower( trim( (string) $username ) ) );
	}

	/**
	 * @param \WP_User|\WP_Error|null $user     Result so far.
	 * @param string                  $username Username.
	 *
	 * @return \WP_User|\WP_Error|null
	 */
	public static function refuse_locked( $user, $username ) {
		if ( '' === (string) $username || (int) get_transient( self::key( $username ) ) < self::MAX_FAILS ) {
			return $user;
		}

		/* translators: %d: minutes */
		return new \WP_Error( 'lenora_security_locked', sprintf( __( 'Too many wrong passwords. Try again in %d minutes.', 'lenora-security' ), (int) ( self::LOCK_TIME / MINUTE_IN_SECONDS ) ) );
	}

	/**
	 * @param string $username Username.
	 */
	public static function count_failure( $username ) {
		$key   = self::key( $username );
		$fails = (int) get_transient( $key ) + 1;

		set_transient( $key, $fails, self::LOCK_TIME );

		if ( self::MAX_FAILS === $fails ) {
			/* translators: 1: username, 2: address */
			Log::add( 'lock', sprintf( __( 'Login locked for 15 minutes after %3$d wrong passwords: "%1$s" from %2$s.', 'lenora-security' ), sanitize_user( (string) $username ), Log::ip(), self::MAX_FAILS ) );
		}
	}

	/**
	 * @param string $username Username.
	 */
	public static function forget_failures( $username ) {
		delete_transient( self::key( $username ) );
	}

	/* XML-RPC ---------------------------------------------------------------------------------------------------- */

	/**
	 * Jetpack and the WordPress mobile apps' older login connect through XML-RPC; with Jetpack it stays on.
	 *
	 * @return bool
	 */
	private static function needs_xmlrpc() {
		return defined( 'JETPACK__VERSION' ) || class_exists( 'Jetpack', false );
	}

	/**
	 * @param array $methods XML-RPC methods.
	 *
	 * @return array
	 */
	public static function drop_pingbacks( $methods ) {
		unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'], $methods['system.multicall'] );

		return $methods;
	}

	/**
	 * @param array $headers Response headers.
	 *
	 * @return array
	 */
	public static function drop_pingback_header( $headers ) {
		unset( $headers['X-Pingback'] );

		return $headers;
	}

	/* Usernames -------------------------------------------------------------------------------------------------- */

	/**
	 * The REST user list shows every author's username to anyone; logged-in people (the editor) still get it.
	 *
	 * @param array $endpoints REST endpoints.
	 *
	 * @return array
	 */
	public static function hide_user_endpoints( $endpoints ) {
		if ( is_user_logged_in() ) {
			return $endpoints;
		}

		foreach ( array_keys( $endpoints ) as $route ) {
			if ( 0 === strpos( $route, '/wp/v2/users' ) ) {
				unset( $endpoints[ $route ] );
			}
		}

		return $endpoints;
	}

	/**
	 * "?author=1" redirects to the author's page, whose address contains the username. Visitors who ask by number
	 * get the home page instead (normal author links keep working).
	 */
	public static function hide_author_scan() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Read-only check of a public query string.
		if ( is_user_logged_in() || ! isset( $_GET['author'] ) ) {
			return;
		}

		wp_safe_redirect( home_url( '/' ), 301 );
		exit;
	}
}
