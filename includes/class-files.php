<?php
/**
 * File helpers: reading, walking folders and quarantine.
 *
 * Quarantine moves a file into wp-content/lenora-quarantine-<random>/ and adds ".quarantine" to its name, so it
 * can never run again but can be restored. A manifest records where each file came from.
 *
 * @package LenoraSecurity
 */

namespace LenoraSecurity;

defined( 'ABSPATH' ) || exit;

final class Files {

	const QUARANTINE_OPTION = 'lenora_security_quarantine';

	/**
	 * Files larger than this are not read for code patterns (malware droppers are small).
	 */
	const MAX_READ = 3145728;

	/**
	 * @var \WP_Filesystem_Direct|null
	 */
	private static $fs = null;

	/**
	 * WordPress's filesystem. Reading and moving the site's own files needs no FTP credentials, so when WordPress is
	 * set up for FTP the direct method is still used for that (every write passes its file mode explicitly).
	 *
	 * @return \WP_Filesystem_Direct
	 */
	public static function fs() {
		global $wp_filesystem;

		if ( null === self::$fs ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';

			if ( WP_Filesystem() && $wp_filesystem instanceof \WP_Filesystem_Direct ) {
				self::$fs = $wp_filesystem;
			} else {
				// WP_Filesystem() has loaded the base class; the direct class only when that method was chosen.
				require_once ABSPATH . 'wp-admin/includes/class-wp-filesystem-direct.php';

				self::$fs = new \WP_Filesystem_Direct( null );
			}
		}

		return self::$fs;
	}

	/**
	 * @param string $path Absolute path.
	 *
	 * @return string Path relative to the WordPress folder (for messages and finding IDs).
	 */
	public static function rel( $path ) {
		$path = wp_normalize_path( $path );
		$root = self::root_dir() . '/';

		return 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : $path;
	}

	/**
	 * @param string $rel Path relative to the WordPress folder, or an absolute path for folders that are set up
	 *                    outside it (a custom wp-content, plugins or uploads folder).
	 *
	 * @return string Absolute path ('' when an absolute path is outside every WordPress folder).
	 */
	public static function abs( $rel ) {
		$rel = wp_normalize_path( (string) $rel );

		if ( '/' !== substr( $rel, 0, 1 ) && ! preg_match( '#^[A-Za-z]:/#', $rel ) ) {
			return self::root_dir() . '/' . ltrim( $rel, '/' );
		}

		foreach ( self::site_dirs() as $dir ) {
			if ( 0 === strpos( $rel . '/', $dir . '/' ) ) {
				return $rel;
			}
		}

		return '';
	}

	/**
	 * The WordPress folder, from WordPress's filesystem API.
	 *
	 * @return string Absolute path, no trailing slash.
	 */
	public static function root_dir() {
		return untrailingslashit( wp_normalize_path( self::fs()->abspath() ) );
	}

	/**
	 * The wp-content folder (wherever it is set up), from WordPress's filesystem API.
	 *
	 * @return string Absolute path, no trailing slash.
	 */
	public static function content_dir() {
		return untrailingslashit( wp_normalize_path( self::fs()->wp_content_dir() ) );
	}

	/**
	 * The plugins folder (wherever it is set up), from WordPress's filesystem API.
	 *
	 * @return string Absolute path, no trailing slash.
	 */
	public static function plugins_dir() {
		return untrailingslashit( wp_normalize_path( self::fs()->wp_plugins_dir() ) );
	}

	/**
	 * Every folder that belongs to this WordPress site: the only places files are taken from or put back to.
	 *
	 * @return string[]
	 */
	private static function site_dirs() {
		$uploads = wp_upload_dir( null, false );

		return array_filter(
			array_unique(
				array(
					self::root_dir(),
					self::content_dir(),
					self::plugins_dir(),
					self::mu_plugin_dir(),
					untrailingslashit( wp_normalize_path( get_theme_root() ) ),
					untrailingslashit( wp_normalize_path( $uploads['basedir'] ) ),
				)
			)
		);
	}

	/**
	 * Contents of a local file ('' when unreadable or too large).
	 *
	 * @param string $path Absolute path.
	 *
	 * @return string
	 */
	public static function read( $path ) {
		if ( ! is_file( $path ) || ! is_readable( $path ) || filesize( $path ) > self::MAX_READ ) {
			return '';
		}

		$contents = self::fs()->get_contents( $path );

		return is_string( $contents ) ? $contents : '';
	}

	/**
	 * Whether a PHP file only holds data: an array of strings and numbers it returns, behind the usual
	 * "defined( 'ABSPATH' ) || exit;" guard. Plugins write such files as caches (MetForm's icon cache in
	 * uploads/metform/cache/icons, for example). Nothing in them can run: no function calls besides the guard, no
	 * variables, no includes, no strings that are evaluated. A backdoor always has to run something, so it never
	 * passes this test.
	 *
	 * @param string $path Absolute path.
	 *
	 * @return bool
	 */
	public static function is_data_only( $path ) {
		if ( ! function_exists( 'token_get_all' ) || ! is_file( $path ) || ! is_readable( $path ) || filesize( $path ) > 16 * MB_IN_BYTES ) {
			return false;
		}

		$code = self::fs()->get_contents( $path );

		if ( ! is_string( $code ) || '' === $code ) {
			return false;
		}

		$plain   = array( T_OPEN_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_RETURN, T_ARRAY, T_DOUBLE_ARROW, T_CONSTANT_ENCAPSED_STRING, T_LNUMBER, T_DNUMBER, T_EXIT, T_BOOLEAN_OR, T_LOGICAL_OR, T_IF );
		$names   = array( 'defined', 'true', 'false', 'null', 'abspath', 'wpinc' );
		$chars   = array( '(', ')', '[', ']', ',', ';', '-', '+', '!' );
		$returns = false;

		foreach ( token_get_all( $code ) as $index => $token ) {
			if ( is_string( $token ) ) {
				if ( ! in_array( $token, $chars, true ) ) {
					return false;
				}

				continue;
			}

			// Text before the opening tag means it is not a pure PHP file.
			if ( 0 === $index && T_OPEN_TAG !== $token[0] ) {
				return false;
			}

			if ( T_RETURN === $token[0] ) {
				$returns = true;
			}

			if ( T_STRING === $token[0] ) {
				if ( ! in_array( strtolower( $token[1] ), $names, true ) ) {
					return false;
				}

				continue;
			}

			if ( ! in_array( $token[0], $plain, true ) ) {
				return false;
			}
		}

		return $returns;
	}

	/**
	 * Every file below a folder.
	 *
	 * @param string   $dir  Absolute folder path.
	 * @param string[] $skip Absolute folder paths not to enter.
	 *
	 * @return string[] Absolute, normalized file paths.
	 */
	public static function walk( $dir, array $skip = array() ) {
		$dir = wp_normalize_path( untrailingslashit( $dir ) );

		if ( ! is_dir( $dir ) ) {
			return array();
		}

		$skip  = array_map(
			static function ( $path ) {
				return wp_normalize_path( untrailingslashit( $path ) );
			},
			$skip
		);
		$files = array();

		try {
			$iterator = new \RecursiveIteratorIterator(
				new \RecursiveCallbackFilterIterator(
					new \RecursiveDirectoryIterator( $dir, \FilesystemIterator::SKIP_DOTS ),
					static function ( $current ) use ( $skip ) {
						if ( $current->isDir() && ! $current->isLink() ) {
							return ! in_array( wp_normalize_path( $current->getPathname() ), $skip, true );
						}

						return true;
					}
				),
				\RecursiveIteratorIterator::LEAVES_ONLY,
				\RecursiveIteratorIterator::CATCH_GET_CHILD
			);

			foreach ( $iterator as $file ) {
				if ( $file->isFile() ) {
					$files[] = wp_normalize_path( $file->getPathname() );
				}
			}
		} catch ( \Exception $e ) {
			return $files;
		}

		return $files;
	}

	/**
	 * A dot file without an extension that is not a known normal one (".locked", ".dba_insertion"…).
	 *
	 * @param string $path File path.
	 *
	 * @return bool
	 */
	public static function is_strange_dot_file( $path ) {
		$name = basename( $path );

		if ( '.' !== substr( $name, 0, 1 ) || in_array( $name, Signatures::safe_dot_files(), true ) ) {
			return false;
		}

		// ".eslintrc.json", ".travis.yml"…: dot files with an extension are configuration files.
		return false === strpos( substr( $name, 1 ), '.' );
	}

	/**
	 * Malware markers and hidden-code patterns in a file.
	 *
	 * @param string $contents File contents.
	 *
	 * @return array{marker: string, strong: bool, weak: int}
	 */
	public static function inspect( $contents ) {
		$result = array(
			'marker' => '',
			'strong' => false,
			'weak'   => 0,
		);

		if ( '' === $contents ) {
			return $result;
		}

		foreach ( Signatures::file_markers() as $marker ) {
			if ( false !== strpos( $contents, $marker ) ) {
				$result['marker'] = $marker;
				break;
			}
		}

		$patterns = Signatures::code_patterns();

		foreach ( $patterns['strong'] as $pattern ) {
			if ( preg_match( $pattern, $contents ) ) {
				$result['strong'] = true;
				break;
			}
		}

		foreach ( $patterns['weak'] as $pattern ) {
			if ( preg_match( $pattern, $contents ) ) {
				++$result['weak'];
			}
		}

		return $result;
	}

	/**
	 * Folder that holds quarantined files: uploads/lenora-security/quarantine-<random> (created on first use; the
	 * random name cannot be guessed).
	 *
	 * @return string Absolute path.
	 */
	public static function quarantine_dir() {
		$name = get_option( 'lenora_security_quarantine_dir', '' );

		if ( ! is_string( $name ) || ! preg_match( '/^quarantine-[a-z0-9]{12}$/', $name ) ) {
			$name = 'quarantine-' . strtolower( wp_generate_password( 12, false, false ) );
			update_option( 'lenora_security_quarantine_dir', $name, false );
		}

		$dir = self::storage_dir() . '/' . $name;

		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
			self::guard_dir( $dir );
		}

		return $dir;
	}

	/**
	 * The plugin's own folder in uploads (uploads/lenora-security), closed to the web.
	 *
	 * @return string Absolute path, no trailing slash.
	 */
	public static function storage_dir() {
		$uploads = wp_upload_dir( null, false );
		$dir     = untrailingslashit( wp_normalize_path( $uploads['basedir'] ) ) . '/lenora-security';

		if ( ! is_dir( $dir ) ) {
			wp_mkdir_p( $dir );
			self::guard_dir( $dir );
		}

		return $dir;
	}

	/**
	 * No listing and no web access (Apache, LiteSpeed). Quarantined files also get a ".quarantine" ending, so no
	 * web server runs them as code either.
	 *
	 * @param string $dir Folder.
	 */
	private static function guard_dir( $dir ) {
		$fs = self::fs();

		$fs->put_contents( $dir . '/index.php', "<?php\n// Silence is golden.\n", 0644 );
		$fs->put_contents( $dir . '/.htaccess', "Require all denied\nDeny from all\n", 0644 );
	}

	/**
	 * Moves a file or folder into quarantine.
	 *
	 * @param string $path   Absolute path.
	 * @param string $reason Why (kept in the manifest).
	 *
	 * @return bool
	 */
	public static function quarantine( $path, $reason ) {
		$path = wp_normalize_path( untrailingslashit( $path ) );

		if ( ! file_exists( $path ) || self::is_protected( $path ) ) {
			return false;
		}

		$id   = gmdate( 'Ymd-His' ) . '-' . strtolower( wp_generate_password( 6, false, false ) );
		$dest = self::quarantine_dir() . '/' . $id;

		wp_mkdir_p( $dest );

		$fs     = self::fs();
		$target = $dest . '/' . basename( $path ) . ( is_dir( $path ) ? '' : '.quarantine' );
		$moved  = $fs->move( $path, $target, true );

		if ( ! $moved && is_dir( $path ) ) {
			$moved = self::copy_dir( $path, $target ) && $fs->delete( $path, true );
		}

		if ( ! $moved ) {
			return false;
		}

		if ( is_dir( $target ) ) {
			self::neutralize_dir( $target );
		}

		$manifest        = self::manifest();
		$manifest[ $id ] = array(
			'from'   => self::rel( $path ),
			'stored' => $id . '/' . basename( $target ),
			'reason' => $reason,
			'time'   => time(),
		);
		update_option( self::QUARANTINE_OPTION, $manifest, false );

		return true;
	}

	/**
	 * @return array[] Quarantined items by ID.
	 */
	public static function manifest() {
		$manifest = get_option( self::QUARANTINE_OPTION, array() );

		return is_array( $manifest ) ? $manifest : array();
	}

	/**
	 * Puts a quarantined item back where it came from.
	 *
	 * @param string $id Quarantine ID.
	 *
	 * @return bool
	 */
	public static function restore( $id ) {
		$manifest = self::manifest();

		if ( empty( $manifest[ $id ] ) ) {
			return false;
		}

		$item   = $manifest[ $id ];
		$stored = self::quarantine_dir() . '/' . $item['stored'];
		$from   = self::abs( $item['from'] );

		// Only back into this site's own folders, and never over a file that is there again.
		if ( '' === $from || ! file_exists( $stored ) || file_exists( $from ) ) {
			return false;
		}

		if ( is_dir( $stored ) ) {
			self::neutralize_dir( $stored, true );
		}

		wp_mkdir_p( dirname( $from ) );

		if ( ! self::fs()->move( $stored, $from, false ) ) {
			return false;
		}

		unset( $manifest[ $id ] );
		update_option( self::QUARANTINE_OPTION, $manifest, false );

		return true;
	}

	/**
	 * Deletes a quarantined item for good.
	 *
	 * @param string $id Quarantine ID.
	 *
	 * @return bool
	 */
	public static function purge( $id ) {
		$manifest = self::manifest();

		if ( empty( $manifest[ $id ] ) ) {
			return false;
		}

		self::fs()->delete( self::quarantine_dir() . '/' . $id, true );
		unset( $manifest[ $id ] );
		update_option( self::QUARANTINE_OPTION, $manifest, false );

		return true;
	}

	/**
	 * Adds (or removes) ".quarantine" on every file of a quarantined folder.
	 *
	 * @param string $dir     Folder.
	 * @param bool   $restore Remove the suffix instead.
	 */
	private static function neutralize_dir( $dir, $restore = false ) {
		$fs = self::fs();

		foreach ( self::walk( $dir ) as $file ) {
			if ( $restore && '.quarantine' === substr( $file, -11 ) ) {
				$fs->move( $file, substr( $file, 0, -11 ), true );
			} elseif ( ! $restore && '.quarantine' !== substr( $file, -11 ) ) {
				$fs->move( $file, $file . '.quarantine', true );
			}
		}
	}

	/**
	 * @param string $from Source folder.
	 * @param string $to   Target folder.
	 *
	 * @return bool
	 */
	private static function copy_dir( $from, $to ) {
		global $wp_filesystem;

		// Sets up WordPress's filesystem (which loads copy_dir() from wp-admin/includes/file.php).
		$fs = self::fs();

		if ( ! $wp_filesystem ) {
			$wp_filesystem = $fs; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- copy_dir() needs it.
		}

		wp_mkdir_p( $to );

		return true === copy_dir( $from, $to );
	}

	/**
	 * Files and folders the tool must never move (WordPress itself, wp-config, the quarantine).
	 *
	 * @param string $path Absolute path.
	 *
	 * @return bool
	 */
	public static function is_protected( $path ) {
		$path      = wp_normalize_path( untrailingslashit( $path ) );
		$protected = array(
			self::root_dir(),
			self::root_dir() . '/wp-admin',
			self::root_dir() . '/wp-includes',
			self::root_dir() . '/wp-config.php',
			self::content_dir(),
			self::plugins_dir(),
			WPMU_PLUGIN_DIR,
			self::mu_plugin_dir(),
			get_theme_root(),
			wp_upload_dir( null, false )['basedir'],
			self::storage_dir(),
			LENORA_SECURITY_DIR,
		);

		foreach ( $protected as $item ) {
			if ( wp_normalize_path( untrailingslashit( $item ) ) === $path ) {
				return true;
			}
		}

		return 0 === strpos( $path . '/', wp_normalize_path( untrailingslashit( LENORA_SECURITY_DIR ) ) . '/' )
			|| 0 === strpos( $path . '/', self::storage_dir() . '/' );
	}

	/**
	 * The real must-use plugins folder. The server tool's safe mode points WPMU_PLUGIN_DIR at an empty folder (so
	 * malware there cannot run while it scans) and keeps the real one in LENORA_SECURITY_MU_DIR.
	 *
	 * @return string
	 */
	public static function mu_plugin_dir() {
		return wp_normalize_path( defined( 'LENORA_SECURITY_MU_DIR' ) ? LENORA_SECURITY_MU_DIR : WPMU_PLUGIN_DIR );
	}
}
