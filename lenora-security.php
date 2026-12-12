<?php
/**
 * Plugin Name:       Lenora Security – Malware Scan, Hack Cleanup & Admin Lock
 * Plugin URI:        https://wordpress.org/plugins/lenora-security/
 * Description:       Finds and removes hacked-site malware: hidden administrators, fake plugins, self-repairing backdoors, modified WordPress files, hidden spam links and spam posts. Then locks administrator accounts and plugin installs.
 * Version:           1.0.0
 * Requires at least: 6.3
 * Requires PHP:      7.4
 * Author:            Lenora
 * License:           GPLv2 or later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       lenora-security
 *
 * @package LenoraSecurity
 */

defined( 'ABSPATH' ) || exit;

if ( ! defined( 'LENORA_SECURITY_VERSION' ) ) {
	define( 'LENORA_SECURITY_VERSION', '1.0.0' );
}
if ( ! defined( 'LENORA_SECURITY_FILE' ) ) {
	define( 'LENORA_SECURITY_FILE', __FILE__ );
}
if ( ! defined( 'LENORA_SECURITY_DIR' ) ) {
	define( 'LENORA_SECURITY_DIR', plugin_dir_path( __FILE__ ) );
}
// true: start cleaning as soon as the plugin is activated, without the "Clean my site" click (can also be set in
// wp-config.php for sites you manage yourself).
if ( ! defined( 'LENORA_SECURITY_AUTOSTART' ) ) {
	define( 'LENORA_SECURITY_AUTOSTART', false );
}

require_once LENORA_SECURITY_DIR . 'includes/loader.php';

LenoraSecurity\Plugin::instance();

register_activation_hook( __FILE__, array( 'LenoraSecurity\\Plugin', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'LenoraSecurity\\Plugin', 'deactivate' ) );
