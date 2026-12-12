<?php
/**
 * Compares WordPress, plugins and themes with the official copies on WordPress.org.
 *
 * @package LenoraSecurity
 */

namespace LenoraSecurity;

defined( 'ABSPATH' ) || exit;

final class Integrity {

	/**
	 * Checksum lists of large plugins are megabytes: they are kept in memory for this run only. Only "not on
	 * WordPress.org" answers are remembered (for a day).
	 *
	 * @var array<string, array|null>
	 */
	private static $memory = array();

	/**
	 * @param string $url URL on wordpress.org.
	 *
	 * @return array|null Decoded JSON, or null when not available.
	 */
	private static function json( $url ) {
		if ( array_key_exists( $url, self::$memory ) ) {
			return self::$memory[ $url ];
		}

		$missing = 'lenora_sec_404_' . md5( $url );

		if ( get_site_transient( $missing ) ) {
			return null;
		}

		$response = wp_remote_get( $url, array( 'timeout' => 30 ) );

		if ( is_wp_error( $response ) ) {
			return null;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		$data = json_decode( wp_remote_retrieve_body( $response ), true );

		if ( 200 !== $code || ! is_array( $data ) ) {
			if ( 404 === $code ) {
				set_site_transient( $missing, 1, DAY_IN_SECONDS );
			}

			return null;
		}

		self::$memory[ $url ] = $data;

		return $data;
	}

	/**
	 * Whether a changed or added file can carry malware (code, markup, server rules and the hidden data files of
	 * this malware family). Images, fonts, CSS and translations cannot run on the server.
	 *
	 * @param string $file File path.
	 *
	 * @return bool
	 */
	public static function matters( $file ) {
		return (bool) preg_match( '/\.(php\d?|phtml|phar|pht|inc|js|mjs|html?|shtml|htaccess|user\.ini|svg)$/i', $file ) || Files::is_strange_dot_file( $file ) || '.htaccess' === basename( $file );
	}

	/**
	 * @param array $result Integrity result.
	 *
	 * @return array The result with only files that matter in "modified" and "extra".
	 */
	private static function only_code( array $result ) {
		$result['modified'] = array_values( array_filter( $result['modified'], array( __CLASS__, 'matters' ) ) );
		$result['extra']    = array_values( array_filter( $result['extra'], array( __CLASS__, 'matters' ) ) );

		return $result;
	}

	/**
	 * The official md5 of every file in this WordPress version (empty when WordPress.org cannot be reached).
	 *
	 * @return array<string, string>
	 */
	public static function core_sums() {
		global $wp_version, $wp_local_package;

		$locale = ! empty( $wp_local_package ) ? $wp_local_package : 'en_US';
		$data   = self::json( 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( $wp_version ) . '&locale=' . rawurlencode( $locale ) );

		if ( ( empty( $data['checksums'] ) || ! is_array( $data['checksums'] ) ) && 'en_US' !== $locale ) {
			$data = self::json( 'https://api.wordpress.org/core/checksums/1.0/?version=' . rawurlencode( $wp_version ) . '&locale=en_US' );
		}

		return ( ! empty( $data['checksums'] ) && is_array( $data['checksums'] ) ) ? $data['checksums'] : array();
	}

	/**
	 * WordPress core files that differ from the official release.
	 *
	 * @return array{ok: bool, modified: string[], missing: string[], extra: string[], root: string[]} "root": WordPress's own files in the site folder.
	 */
	public static function core() {
		$result = array(
			'ok'       => false,
			'modified' => array(),
			'missing'  => array(),
			'extra'    => array(),
			'root'     => array(),
		);
		$sums = self::core_sums();

		if ( ! $sums ) {
			return $result;
		}

		foreach ( $sums as $file => $md5 ) {
			// Bundled themes and plugins are checked with the themes and plugins.
			if ( 0 === strpos( $file, 'wp-content/' ) ) {
				continue;
			}

			if ( false === strpos( $file, '/' ) ) {
				$result['root'][] = $file;
			}

			$path = Files::abs( $file );

			if ( ! is_file( $path ) ) {
				$result['missing'][] = $file;
			} elseif ( md5_file( $path ) !== $md5 ) {
				$result['modified'][] = $file;
			}
		}

		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			foreach ( Files::walk( Files::root_dir() . '/' . $dir ) as $path ) {
				$rel = Files::rel( $path );

				if ( ! isset( $sums[ $rel ] ) ) {
					$result['extra'][] = $rel;
				}
			}
		}

		$result['ok'] = true;

		return $result;
	}

	/**
	 * Plugin files that differ from the official copy of the same version.
	 *
	 * @param string $slug    Plugin folder.
	 * @param string $version Installed version.
	 *
	 * @return array{ok: bool, modified: string[], missing: string[], extra: string[]}|null Null when the plugin is not on WordPress.org.
	 */
	public static function plugin( $slug, $version ) {
		$data = self::json( 'https://downloads.wordpress.org/plugin-checksums/' . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json' );

		if ( empty( $data['files'] ) || ! is_array( $data['files'] ) ) {
			return null;
		}

		$dir    = Files::plugins_dir() . '/' . $slug;
		$result = array(
			'ok'       => true,
			'modified' => array(),
			'missing'  => array(),
			'extra'    => array(),
		);

		foreach ( $data['files'] as $file => $sums ) {
			$path = $dir . '/' . $file;

			if ( ! is_file( $path ) ) {
				$result['missing'][] = $file;
				continue;
			}

			$md5 = isset( $sums['md5'] ) ? (array) $sums['md5'] : array();

			if ( $md5 && ! in_array( md5_file( $path ), $md5, true ) ) {
				$result['modified'][] = $file;
			}
		}

		foreach ( Files::walk( $dir ) as $path ) {
			$rel = substr( $path, strlen( $dir ) + 1 );

			if ( ! isset( $data['files'][ $rel ] ) ) {
				$result['extra'][] = $rel;
			}
		}

		return self::only_code( $result );
	}

	/**
	 * Whether a plugin or theme is published on WordPress.org (cached).
	 *
	 * @param string $type plugin or theme.
	 * @param string $slug Folder name.
	 *
	 * @return bool|null Null when WordPress.org could not be reached.
	 */
	public static function on_wporg( $type, $slug ) {
		$key    = 'lenora_sec_org_' . $type . '_' . md5( $slug );
		$cached = get_site_transient( $key );

		if ( 'yes' === $cached || 'no' === $cached ) {
			return 'yes' === $cached;
		}

		$url      = 'theme' === $type
			? 'https://api.wordpress.org/themes/info/1.2/?action=theme_information&request[slug]=' . rawurlencode( $slug )
			: 'https://api.wordpress.org/plugins/info/1.2/?action=plugin_information&request[slug]=' . rawurlencode( $slug ) . '&request[fields][sections]=0';
		$response = wp_remote_get( $url, array( 'timeout' => 20 ) );

		if ( is_wp_error( $response ) ) {
			return null;
		}

		$code  = (int) wp_remote_retrieve_response_code( $response );
		$data  = json_decode( wp_remote_retrieve_body( $response ), true );
		$found = 200 === $code && is_array( $data ) && ! empty( $data['slug'] ) && empty( $data['error'] );

		if ( 200 !== $code && 404 !== $code ) {
			return null;
		}

		set_site_transient( $key, $found ? 'yes' : 'no', DAY_IN_SECONDS );

		return $found;
	}

	/**
	 * Theme files that differ from the official zip of the same version (themes have no published checksums).
	 *
	 * @param string $slug    Theme folder.
	 * @param string $version Installed version.
	 *
	 * @return array{ok: bool, modified: string[], missing: string[], extra: string[]}|null Null when the zip could not be fetched.
	 */
	public static function theme( $slug, $version ) {
		require_once ABSPATH . 'wp-admin/includes/file.php';

		$zip = download_url( 'https://downloads.wordpress.org/theme/' . rawurlencode( $slug ) . '.' . rawurlencode( $version ) . '.zip', 120 );

		if ( is_wp_error( $zip ) ) {
			return null;
		}

		$sums = self::zip_md5s( $zip, $slug . '/' );
		wp_delete_file( $zip );

		if ( null === $sums ) {
			return null;
		}

		$dir    = wp_normalize_path( get_theme_root( $slug ) . '/' . $slug );
		$result = array(
			'ok'       => true,
			'modified' => array(),
			'missing'  => array(),
			'extra'    => array(),
		);

		foreach ( $sums as $file => $md5 ) {
			$path = $dir . '/' . $file;

			if ( ! is_file( $path ) ) {
				$result['missing'][] = $file;
			} elseif ( md5_file( $path ) !== $md5 ) {
				$result['modified'][] = $file;
			}
		}

		foreach ( Files::walk( $dir ) as $path ) {
			$rel = substr( $path, strlen( $dir ) + 1 );

			if ( ! isset( $sums[ $rel ] ) ) {
				$result['extra'][] = $rel;
			}
		}

		return self::only_code( $result );
	}

	/**
	 * @param string $zip    Zip file.
	 * @param string $prefix Folder inside the zip.
	 *
	 * @return array<string, string>|null MD5 of each file, by path below the prefix.
	 */
	private static function zip_md5s( $zip, $prefix ) {
		if ( ! class_exists( 'ZipArchive' ) ) {
			return null;
		}

		$archive = new \ZipArchive();

		if ( true !== $archive->open( $zip ) ) {
			return null;
		}

		$sums = array();

		for ( $i = 0; $i < $archive->numFiles; $i++ ) { // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- ZipArchive property.
			$name = $archive->getNameIndex( $i );

			if ( 0 !== strpos( $name, $prefix ) || '/' === substr( $name, -1 ) ) {
				continue;
			}

			$sums[ substr( $name, strlen( $prefix ) ) ] = md5( (string) $archive->getFromIndex( $i ) );
		}

		$archive->close();

		return $sums;
	}
}
