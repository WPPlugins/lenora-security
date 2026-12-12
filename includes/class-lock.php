<?php
/**
 * Admin Lock: keeps a cleaned site clean.
 *
 * - Administrator lock: an account that becomes administrator (any way: admin screen, REST API, code, or straight
 *   in the database) is turned back into a Subscriber and the owner gets an email, unless changes are unlocked.
 * - Install lock: no installing or uploading plugins and themes, no editing their files in wp-admin.
 * - Application password lock: new application passwords are removed straight away.
 * - Always: requests to known malware control panels are blocked and known fake plugins cannot run.
 *
 * "Allow changes for 15 minutes" (password required) lifts the locks for the owner.
 *
 * @package LenoraSecurity
 */

namespace LenoraSecurity;

defined( 'ABSPATH' ) || exit;

final class Lock {

	const OPTION = 'lenora_security_settings';

	/**
	 * Set while the plugin itself demotes an account, so its own role change is not treated as an attack.
	 *
	 * @var bool
	 */
	private static $busy = false;

	/**
	 * @return array{lock_admins: bool, lock_installs: bool, lock_app_passwords: bool, auto_clean: bool, limit_logins: bool, block_xmlrpc: bool, hide_users: bool, alerts: bool, alert_email: string, known_admins: int[], unlock_until: int}
	 */
	public static function settings() {
		$saved = get_option( self::OPTION, array() );
		$saved = is_array( $saved ) ? $saved : array();

		return array(
			'lock_admins'        => ! empty( $saved['lock_admins'] ),
			'lock_installs'      => ! empty( $saved['lock_installs'] ),
			'lock_app_passwords' => ! empty( $saved['lock_app_passwords'] ),
			'auto_clean'         => ! isset( $saved['auto_clean'] ) || ! empty( $saved['auto_clean'] ),
			'limit_logins'       => ! isset( $saved['limit_logins'] ) || ! empty( $saved['limit_logins'] ),
			'block_xmlrpc'       => ! isset( $saved['block_xmlrpc'] ) || ! empty( $saved['block_xmlrpc'] ),
			'hide_users'         => ! isset( $saved['hide_users'] ) || ! empty( $saved['hide_users'] ),
			'alerts'             => ! isset( $saved['alerts'] ) || ! empty( $saved['alerts'] ),
			'alert_email'        => isset( $saved['alert_email'] ) ? sanitize_email( $saved['alert_email'] ) : '',
			'known_admins'       => isset( $saved['known_admins'] ) ? array_map( 'intval', (array) $saved['known_admins'] ) : array(),
			'unlock_until'       => isset( $saved['unlock_until'] ) ? (int) $saved['unlock_until'] : 0,
		);
	}

	/**
	 * @param array $changes Settings to change.
	 */
	public static function update( array $changes ) {
		update_option( self::OPTION, array_merge( self::settings(), $changes ), false );
	}

	/**
	 * @return bool Whether the owner has allowed changes for a while.
	 */
	public static function is_unlocked() {
		return self::settings()['unlock_until'] > time();
	}

	/**
	 * Turns the locks on and remembers today's administrators as the real ones.
	 *
	 * @param bool $admins        Administrator lock.
	 * @param bool $installs      Install lock.
	 * @param bool $app_passwords Application password lock.
	 */
	public static function enable( $admins = true, $installs = true, $app_passwords = true ) {
		self::update(
			array(
				'lock_admins'        => (bool) $admins,
				'lock_installs'      => (bool) $installs,
				'lock_app_passwords' => (bool) $app_passwords,
				'known_admins'       => self::current_admin_ids(),
				'unlock_until'       => 0,
			)
		);
		Log::add( 'lock', __( 'Admin Lock turned on.', 'lenora-security' ) );
	}

	/**
	 * @param int $minutes How long.
	 */
	public static function unlock( $minutes = 15 ) {
		self::update( array( 'unlock_until' => time() + max( 1, (int) $minutes ) * MINUTE_IN_SECONDS ) );
		/* translators: %d: minutes */
		Log::add( 'lock', sprintf( __( 'Changes allowed for %d minutes.', 'lenora-security' ), $minutes ) );
	}

	public static function relock() {
		self::update(
			array(
				'unlock_until' => 0,
				'known_admins' => self::current_admin_ids(),
			)
		);
	}

	/**
	 * Administrators read straight from the database (malware can hide accounts from the normal user lists).
	 *
	 * @return int[]
	 */
	public static function current_admin_ids() {
		global $wpdb;

		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT user_id, meta_value FROM {$wpdb->usermeta} WHERE meta_key = %s", $wpdb->get_blog_prefix() . 'capabilities' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		$ids  = array();

		foreach ( (array) $rows as $row ) {
			$caps = maybe_unserialize( $row->meta_value );

			if ( is_array( $caps ) && ! empty( $caps['administrator'] ) ) {
				$ids[] = (int) $row->user_id;
			}
		}

		return $ids;
	}

	public static function init() {
		// Always on: no requests to malware control panels, no known fake plugins.
		add_filter( 'pre_http_request', array( __CLASS__, 'block_panels' ), 0, 3 );
		add_filter( 'option_active_plugins', array( __CLASS__, 'drop_fake_plugins' ), 0 );

		add_action( 'set_user_role', array( __CLASS__, 'role_changed' ), 10, 2 );
		add_action( 'add_user_role', array( __CLASS__, 'role_changed' ), 10, 2 );
		add_action( 'user_register', array( __CLASS__, 'user_added' ), 10, 1 );
		add_action( 'lenora_security_watch', array( __CLASS__, 'watch' ) );
		add_action( 'admin_init', array( __CLASS__, 'watch_soon' ) );
		add_filter( 'map_meta_cap', array( __CLASS__, 'block_installs' ), 10, 2 );
		add_action( 'wp_create_application_password', array( __CLASS__, 'app_password_added' ), 10, 2 );
	}

	/**
	 * @param false|array|\WP_Error $response Response.
	 * @param array                 $args     Request arguments.
	 * @param string                $url      URL.
	 *
	 * @return false|array|\WP_Error
	 */
	public static function block_panels( $response, $args, $url ) {
		$host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );

		foreach ( Signatures::panel_hosts() as $blocked ) {
			if ( $host === $blocked || substr( $host, -strlen( '.' . $blocked ) ) === '.' . $blocked ) {
				return new \WP_Error( 'lenora_security_blocked', __( 'Blocked by Lenora Security: known malware control panel.', 'lenora-security' ) );
			}
		}

		return $response;
	}

	/**
	 * @param mixed $plugins Active plugins.
	 *
	 * @return mixed
	 */
	public static function drop_fake_plugins( $plugins ) {
		if ( ! is_array( $plugins ) ) {
			return $plugins;
		}

		return array_values(
			array_filter(
				$plugins,
				static function ( $plugin ) {
					return ! in_array( strtok( (string) $plugin, '/' ), Signatures::fake_plugins(), true );
				}
			)
		);
	}

	/**
	 * @param int    $user_id User ID.
	 * @param string $role    New role.
	 */
	public static function role_changed( $user_id, $role ) {
		if ( 'administrator' === $role ) {
			self::check_new_admin( (int) $user_id );
		}
	}

	/**
	 * @param int $user_id User ID.
	 */
	public static function user_added( $user_id ) {
		$user = get_userdata( $user_id );

		if ( $user && in_array( 'administrator', (array) $user->roles, true ) ) {
			self::check_new_admin( (int) $user_id );
		}
	}

	/**
	 * A new administrator: accepted while unlocked, otherwise demoted with an alert.
	 *
	 * @param int $user_id User ID.
	 */
	private static function check_new_admin( $user_id ) {
		$settings = self::settings();

		if ( self::$busy || ! $settings['lock_admins'] || in_array( $user_id, $settings['known_admins'], true ) ) {
			return;
		}

		if ( self::is_unlocked() ) {
			self::update( array( 'known_admins' => array_values( array_unique( array_merge( $settings['known_admins'], array( $user_id ) ) ) ) ) );

			return;
		}

		self::demote( $user_id );
	}

	/**
	 * @param int $user_id User ID.
	 */
	private static function demote( $user_id ) {
		$user = new \WP_User( $user_id );

		if ( ! $user->exists() ) {
			return;
		}

		self::$busy = true;
		$user->set_role( 'subscriber' );
		self::$busy = false;

		Log::alert(
			__( 'new administrator blocked', 'lenora-security' ),
			/* translators: 1: login, 2: email */
			sprintf( __( 'Someone tried to give the account "%1$s" (%2$s) administrator rights. It was turned into a Subscriber. If this was you, unlock changes for 15 minutes under Lenora Security and try again.', 'lenora-security' ), $user->user_login, $user->user_email )
		);
	}

	/**
	 * Hourly (and on wp-admin visits, at most every 5 minutes): administrators added straight in the database.
	 */
	public static function watch() {
		$settings = self::settings();

		if ( ! $settings['lock_admins'] || self::is_unlocked() || ! $settings['known_admins'] ) {
			return;
		}

		foreach ( array_diff( self::current_admin_ids(), $settings['known_admins'] ) as $user_id ) {
			self::demote( (int) $user_id );
		}
	}

	public static function watch_soon() {
		if ( get_transient( 'lenora_security_watch' ) ) {
			return;
		}

		set_transient( 'lenora_security_watch', 1, 5 * MINUTE_IN_SECONDS );
		self::watch();
	}

	/**
	 * @param string[] $caps Primitive capabilities.
	 * @param string   $cap  Capability checked.
	 *
	 * @return string[]
	 */
	public static function block_installs( $caps, $cap ) {
		static $blocked = array( 'install_plugins', 'upload_plugins', 'install_themes', 'upload_themes', 'edit_plugins', 'edit_themes', 'edit_files' );

		if ( in_array( $cap, $blocked, true ) && self::settings()['lock_installs'] && ! self::is_unlocked() ) {
			return array( 'do_not_allow' );
		}

		return $caps;
	}

	/**
	 * @param int   $user_id User ID.
	 * @param array $item    New application password.
	 */
	public static function app_password_added( $user_id, $item ) {
		if ( ! self::settings()['lock_app_passwords'] || self::is_unlocked() || empty( $item['uuid'] ) ) {
			return;
		}

		\WP_Application_Passwords::delete_application_password( (int) $user_id, $item['uuid'] );

		$user = get_userdata( $user_id );

		Log::alert(
			__( 'application password blocked', 'lenora-security' ),
			/* translators: 1: password name, 2: login */
			sprintf( __( 'An application password "%1$s" was created for "%2$s" and removed straight away. To connect an app, unlock changes for 15 minutes under Lenora Security first.', 'lenora-security' ), $item['name'] ?? '', $user ? $user->user_login : '#' . $user_id )
		);
	}
}
