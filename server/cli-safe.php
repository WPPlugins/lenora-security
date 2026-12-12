<?php
/**
 * Safe mode for scanning and cleaning from the server, without running any of the site's own code.
 *
 * Part of the server package (next to the lenora-security plugin folder), not of the plugin. Use with WP-CLI's
 * --require, together with --skip-plugins --skip-themes:
 *
 *     wp --path=/site --require=/opt/lenora-security/cli-safe.php --skip-plugins --skip-themes lenora-security scan
 *
 * Before WordPress loads, it points must-use plugins at an empty folder (so malware in mu-plugins cannot run) and
 * allows outgoing requests only to WordPress.org and the site itself (so malware cannot call home or download
 * itself again). The plugin does not need to be installed on the site for this.
 *
 * @package LenoraSecurity
 */

if ( PHP_SAPI !== 'cli' || ! defined( 'WP_CLI' ) || ! WP_CLI || ! class_exists( 'WP_CLI' ) ) {
	return;
}

define( 'LENORA_SECURITY_SAFE_MODE', true );

// The plugin folder that came in the same package.
$lenora_security_plugin = __DIR__ . '/lenora-security';

WP_CLI::add_hook(
	'before_wp_load',
	static function () use ( $lenora_security_plugin ) {
		// An empty folder instead of wp-content/mu-plugins: nothing in there runs during the scan.
		// One per system user: on a server every site runs as its own user and they share the temp folder.
		$who   = function_exists( 'posix_geteuid' ) ? (string) posix_geteuid() : (string) getenv( 'USERNAME' );
		$empty = rtrim( sys_get_temp_dir(), '/\\' ) . '/lenora-security-empty-mu-' . md5( __DIR__ . '|' . $who );

		if ( ! is_dir( $empty ) ) {
			mkdir( $empty, 0700, true );
		}

		if ( ! defined( 'WPMU_PLUGIN_DIR' ) ) {
			define( 'WPMU_PLUGIN_DIR', $empty );
		}

		if ( ! defined( 'WPMU_PLUGIN_URL' ) ) {
			define( 'WPMU_PLUGIN_URL', 'http://localhost/lenora-security-empty-mu' );
		}

		if ( ! defined( 'LENORA_SECURITY_DIR' ) ) {
			define( 'LENORA_SECURITY_DIR', $lenora_security_plugin . '/' );
		}

		if ( ! defined( 'LENORA_SECURITY_VERSION' ) ) {
			define( 'LENORA_SECURITY_VERSION', '1.0.0' );
		}
	}
);

// Outgoing requests: only WordPress.org (checksums, clean copies) and the site itself (homepage check).
WP_CLI::add_wp_hook(
	'pre_http_request',
	static function ( $response, $args, $url ) {
		$host    = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		$home    = strtolower( (string) wp_parse_url( home_url(), PHP_URL_HOST ) );
		$allowed = ( '' !== $home && $host === $home ) || 'wordpress.org' === $host || '.wordpress.org' === substr( $host, -14 );

		return $allowed ? $response : new WP_Error( 'lenora_security_safe_mode', 'Blocked in safe mode: ' . $host );
	},
	0,
	3
);

WP_CLI::add_hook(
	'after_wp_config_load',
	static function () use ( $lenora_security_plugin ) {
		// The real must-use plugins folder (WPMU_PLUGIN_DIR points at the empty one during the scan).
		if ( ! defined( 'LENORA_SECURITY_MU_DIR' ) ) {
			define( 'LENORA_SECURITY_MU_DIR', ( defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : ABSPATH . 'wp-content' ) . '/mu-plugins' );
		}

		require_once $lenora_security_plugin . '/includes/loader.php';
		LenoraSecurity\CLI::register();
	}
);
