<?php
/**
 * Activity log (last 200 events) and email alerts.
 *
 * @package LenoraSecurity
 */

namespace LenoraSecurity;

defined( 'ABSPATH' ) || exit;

final class Log {

	const OPTION = 'lenora_security_log';
	const MAX    = 200;

	/**
	 * @param string $type    Short type: scan, clean, blocked, alert, lock…
	 * @param string $message What happened (plain text).
	 */
	public static function add( $type, $message ) {
		$log = get_option( self::OPTION, array() );
		$log = is_array( $log ) ? $log : array();

		array_unshift(
			$log,
			array(
				'time'    => time(),
				'type'    => sanitize_key( $type ),
				'message' => wp_strip_all_tags( $message ),
				'user'    => get_current_user_id(),
				'ip'      => self::ip(),
			)
		);

		update_option( self::OPTION, array_slice( $log, 0, self::MAX ), false );
	}

	/**
	 * @return array[] Newest first.
	 */
	public static function all() {
		$log = get_option( self::OPTION, array() );

		return is_array( $log ) ? $log : array();
	}

	/**
	 * Logs and emails the site owner (when alerts are on).
	 *
	 * @param string $subject Short subject.
	 * @param string $message Plain-text body.
	 */
	public static function alert( $subject, $message ) {
		self::add( 'alert', $subject . ': ' . $message );

		$settings = Lock::settings();

		if ( empty( $settings['alerts'] ) ) {
			return;
		}

		$to = is_email( $settings['alert_email'] ) ? $settings['alert_email'] : get_option( 'admin_email' );

		if ( ! is_email( $to ) ) {
			return;
		}

		/* translators: 1: site name, 2: alert subject */
		$title = sprintf( __( '[%1$s] Security alert: %2$s', 'lenora-security' ), wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES ), $subject );
		$body  = $message . "\n\n" . sprintf(
			/* translators: 1: site address, 2: IP address */
			__( "Site: %1\$s\nIP address: %2\$s\n\nLenora Security has already undone the change. Review it under Lenora Security in wp-admin.", 'lenora-security' ),
			home_url( '/' ),
			self::ip()
		);

		wp_mail( $to, $title, $body );
	}

	/**
	 * @return string Visitor IP (or "server" for command-line runs).
	 */
	public static function ip() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'server (WP-CLI)';
		}

		$ip = isset( $_SERVER['REMOTE_ADDR'] ) ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) : '';

		return filter_var( $ip, FILTER_VALIDATE_IP ) ? $ip : '';
	}
}
