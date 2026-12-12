<?php
/**
 * Removes everything the plugin stored when it is deleted from Plugins → Installed Plugins.
 *
 * Its folder in uploads (uploads/lenora-security, with the quarantine) is deleted with it: the quarantine holds what
 * the scans found and removed from the site.
 *
 * @package LenoraSecurity
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

$lenora_security_uploads = wp_upload_dir( null, false );

if ( empty( $lenora_security_uploads['error'] ) ) {
	require_once ABSPATH . 'wp-admin/includes/file.php';

	if ( WP_Filesystem() ) {
		global $wp_filesystem;

		$wp_filesystem->delete( trailingslashit( $lenora_security_uploads['basedir'] ) . 'lenora-security', true );
	}
}

foreach ( array( 'lenora_security_watch', 'lenora_security_daily', 'lenora_security_auto_step' ) as $lenora_security_hook ) {
	wp_clear_scheduled_hook( $lenora_security_hook );
}

global $wpdb;

$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s OR option_name LIKE %s", $wpdb->esc_like( 'lenora_security_' ) . '%', $wpdb->esc_like( '_transient_lenora_sec' ) . '%', $wpdb->esc_like( '_transient_timeout_lenora_sec' ) . '%' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
