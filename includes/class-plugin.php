<?php
/**
 * Starts the plugin.
 *
 * @package LenoraSecurity
 */

namespace LenoraSecurity;

defined( 'ABSPATH' ) || exit;

final class Plugin {

	/**
	 * @var Plugin|null
	 */
	private static $instance = null;

	/**
	 * @return Plugin
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}

		return self::$instance;
	}

	private function __construct() {
		Lock::init();
		Auto::init();
		Harden::init();

		if ( is_admin() ) {
			Admin::init();
		}

		if ( defined( 'WP_CLI' ) && WP_CLI && class_exists( 'WP_CLI' ) ) {
			CLI::register();
		}
	}

	/**
	 * Installing the plugin is enough: it turns Admin Lock on (first time only) and starts cleaning the site in the
	 * background straight away.
	 */
	public static function activate() {
		if ( ! wp_next_scheduled( 'lenora_security_watch' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'hourly', 'lenora_security_watch' );
		}

		if ( ! wp_next_scheduled( Auto::DAILY ) ) {
			wp_schedule_event( time() + DAY_IN_SECONDS, 'daily', Auto::DAILY );
		}

		// Installed by the server tool (safe mode): that tool has just cleaned the site and turns Admin Lock on.
		if ( defined( 'LENORA_SECURITY_SAFE_MODE' ) ) {
			Auto::agree();

			return;
		}

		// Otherwise nothing changes until the owner clicks "Clean my site" (or the site is set to start by itself).
		if ( LENORA_SECURITY_AUTOSTART ) {
			Auto::begin( get_current_user_id() );
		}
	}

	public static function deactivate() {
		wp_clear_scheduled_hook( 'lenora_security_watch' );
		wp_clear_scheduled_hook( Auto::DAILY );
		wp_clear_scheduled_hook( Auto::HOOK );
		delete_option( Auto::FLAG );
	}
}
