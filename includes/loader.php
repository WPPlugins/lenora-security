<?php
/**
 * Loads the plugin classes. Used by the plugin and by the server tool (cli-safe.php), so it must not depend on
 * plugin_dir_path() or other functions that only exist after WordPress has loaded.
 *
 * @package LenoraSecurity
 */

defined( 'ABSPATH' ) || exit;

if ( ! defined( 'LENORA_SECURITY_DIR' ) ) {
	define( 'LENORA_SECURITY_DIR', dirname( dirname( __FILE__ ) ) . '/' );
}

if ( ! class_exists( 'LenoraSecurity\\Plugin', false ) ) {
	foreach ( array( 'signatures', 'files', 'log', 'integrity', 'scanner', 'cleaner', 'lock', 'auto', 'harden', 'plugin', 'admin', 'cli' ) as $lenora_security_class ) {
		require_once dirname( __FILE__ ) . '/class-' . $lenora_security_class . '.php';
	}
	unset( $lenora_security_class );
}
