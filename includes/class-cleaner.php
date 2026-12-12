<?php
/**
 * Fixes findings.
 *
 * Order matters: the malware's settings and scheduled tasks go first (so its self-repair has nothing to work
 * with), then its files, then fresh copies of WordPress, plugins and themes, then accounts.
 *
 * @package LenoraSecurity
 */

namespace LenoraSecurity;

defined( 'ABSPATH' ) || exit;

final class Cleaner {

	/**
	 * Account that is never deleted or logged out (the person running the clean, also from the background).
	 *
	 * @var int
	 */
	public static $keep_user = 0;

	/**
	 * Post meta that marks posts written by a deleted attacker account.
	 */
	const ATTACKER_META = '_lenora_security_attacker';

	/**
	 * Fix actions in the order they run.
	 *
	 * @return string[]
	 */
	public static function order() {
		return array( 'delete_options', 'unschedule', 'quarantine', 'delete_plugin', 'reinstall_core', 'reinstall_plugin', 'reinstall_theme', 'delete_app_password', 'delete_user', 'reset_settings', 'trash_posts' );
	}

	/**
	 * Fixes the given findings.
	 *
	 * @param array[] $findings Findings to fix.
	 *
	 * @return array[] One entry per finding: id, ok (bool), message.
	 */
	public static function fix_all( array $findings ) {
		$order = array_flip( self::order() );

		usort(
			$findings,
			static function ( $a, $b ) use ( $order ) {
				return ( isset( $order[ $a['fix'] ] ) ? $order[ $a['fix'] ] : 99 ) <=> ( isset( $order[ $b['fix'] ] ) ? $order[ $b['fix'] ] : 99 );
			}
		);

		$results = array();

		foreach ( $findings as $finding ) {
			$results[] = self::fix( $finding );
		}

		if ( array_filter( wp_list_pluck( $results, 'ok' ) ) ) {
			wp_cache_flush();
		}

		return $results;
	}

	/**
	 * @param array $finding Finding.
	 *
	 * @return array{id: string, ok: bool, message: string}
	 */
	public static function fix( array $finding ) {
		$method = 'fix_' . $finding['fix'];

		if ( ! method_exists( __CLASS__, $method ) ) {
			return self::result( $finding, false, __( 'Needs a person: see the details.', 'lenora-security' ) );
		}

		// Only reinstalling WordPress, a plugin or a theme (download and copy) gets more time.
		if ( in_array( $finding['fix'], array( 'reinstall_core', 'reinstall_plugin', 'reinstall_theme' ), true ) && function_exists( 'set_time_limit' ) ) {
			set_time_limit( 600 ); // phpcs:ignore Squiz.PHP.DiscouragedFunctions.Discouraged -- Downloading and copying a package can take a while.
		}

		$result = self::$method( $finding['target'] );
		$ok     = true === $result;
		$text   = $ok ? __( 'Fixed', 'lenora-security' ) : ( is_string( $result ) ? $result : __( 'Could not fix it', 'lenora-security' ) );

		Log::add( 'clean', $finding['title'] . ': ' . $text );

		return self::result( $finding, $ok, $text );
	}

	/**
	 * @param array  $finding Finding.
	 * @param bool   $ok      Success.
	 * @param string $message Message.
	 *
	 * @return array
	 */
	private static function result( array $finding, $ok, $message ) {
		return array(
			'id'      => $finding['id'],
			'title'   => $finding['title'],
			'ok'      => $ok,
			'message' => $message,
		);
	}

	/**
	 * @param array $target Target.
	 *
	 * @return true|string
	 */
	private static function fix_delete_options( array $target ) {
		global $wpdb;

		foreach ( (array) $target['names'] as $name ) {
			// Delete straight from the table: some of these are not autoloaded and some plugins filter them.
			$wpdb->delete( $wpdb->options, array( 'option_name' => (string) $name ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			wp_cache_delete( (string) $name, 'options' );
		}

		wp_cache_delete( 'alloptions', 'options' );

		return true;
	}

	/**
	 * @param array $target Target.
	 *
	 * @return true|string
	 */
	private static function fix_unschedule( array $target ) {
		wp_unschedule_hook( (string) $target['hook'] );

		return wp_next_scheduled( (string) $target['hook'] ) ? __( 'The task was scheduled again; scan again after the other fixes.', 'lenora-security' ) : true;
	}

	/**
	 * @param array $target Target (paths relative to the WordPress folder).
	 *
	 * @return true|string
	 */
	private static function fix_quarantine( array $target ) {
		$failed = array();

		foreach ( (array) $target['paths'] as $rel ) {
			$path = Files::abs( (string) $rel );

			if ( file_exists( $path ) && ! Files::quarantine( $path, __( 'Malware found by a scan', 'lenora-security' ) ) ) {
				$failed[] = $rel;
			}
		}

		/* translators: %s: files */
		return $failed ? sprintf( __( 'Could not move: %s (check file permissions).', 'lenora-security' ), implode( ', ', $failed ) ) : true;
	}

	/**
	 * Switches a plugin off and moves its folder to quarantine.
	 *
	 * @param array $target Target.
	 *
	 * @return true|string
	 */
	private static function fix_delete_plugin( array $target ) {
		global $wpdb;

		$slug = (string) $target['slug'];

		// Never remove a genuine WordPress.org plugin (a site can depend on it, like on Elementor): put back a clean
		// copy instead.
		if ( is_dir( Files::plugins_dir() . '/' . $slug ) && true === Integrity::on_wporg( 'plugin', $slug ) ) {
			return self::fix_reinstall_plugin( $target + array( 'version' => '' ) );
		}

		// Off first, straight in the database so none of its code runs.
		foreach ( array( 'active_plugins' ) as $option ) {
			$active = maybe_unserialize( $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $option ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

			if ( is_array( $active ) ) {
				$kept = array_values(
					array_filter(
						$active,
						static function ( $file ) use ( $slug ) {
							return strtok( (string) $file, '/' ) !== $slug && (string) $file !== $slug;
						}
					)
				);

				if ( count( $kept ) !== count( $active ) ) {
					$wpdb->update( $wpdb->options, array( 'option_value' => maybe_serialize( $kept ) ), array( 'option_name' => $option ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
				}
			}
		}

		wp_cache_delete( 'alloptions', 'options' );
		wp_cache_delete( 'active_plugins', 'options' );

		$path = Files::plugins_dir() . '/' . $slug;

		if ( ! file_exists( $path ) ) {
			return true;
		}

		/* translators: %s: plugin name */
		return Files::quarantine( $path, sprintf( __( 'Fake plugin %s', 'lenora-security' ), $target['name'] ) ) ? true : __( 'Switched off, but its folder could not be moved (check file permissions).', 'lenora-security' );
	}

	/**
	 * Loads what the WordPress upgraders need, outside wp-admin too.
	 */
	private static function load_upgraders() {
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';

		if ( ! WP_Filesystem() ) {
			global $wp_filesystem;

			$wp_filesystem = Files::fs(); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Direct access as the site's own user.
		}
	}

	/**
	 * Puts back the official files of the installed WordPress version with WordPress's own updater: the same as
	 * Dashboard → Updates → "Re-install version …" (wp-content and wp-config.php are not touched).
	 *
	 * @param array $target Target.
	 *
	 * @return true|string
	 */
	private static function fix_reinstall_core( array $target ) {
		global $wp_version;

		unset( $target );
		self::load_upgraders();
		require_once ABSPATH . 'wp-admin/includes/update.php';

		wp_version_check( array(), true );

		$update = find_core_update( $wp_version, get_locale() );

		if ( ! $update ) {
			$update = find_core_update( $wp_version, 'en_US' );
		}

		if ( ! $update ) {
			return __( 'WordPress.org only offers the newest WordPress version for reinstalling. Update WordPress under Dashboard → Updates: that replaces every WordPress file.', 'lenora-security' );
		}

		$update->response = 'reinstall';

		$upgrader = new \Core_Upgrader( new \Automatic_Upgrader_Skin() );
		$result   = $upgrader->upgrade( $update );

		if ( is_wp_error( $result ) ) {
			/* translators: %s: error */
			return sprintf( __( 'Could not reinstall WordPress: %s', 'lenora-security' ), $result->get_error_message() );
		}

		return true;
	}

	/**
	 * Reinstalls a WordPress.org plugin (same version; latest when that version is gone). Files an attacker added go
	 * too. Whether it is active does not change.
	 *
	 * @param array $target Target.
	 *
	 * @return true|string
	 */
	private static function fix_reinstall_plugin( array $target ) {
		$slug   = (string) $target['slug'];
		$result = self::reinstall_package(
			'plugin',
			$slug,
			isset( $target['file'] ) ? (string) $target['file'] : '',
			array(
				'https://downloads.wordpress.org/plugin/' . rawurlencode( $slug ) . '.' . rawurlencode( (string) $target['version'] ) . '.zip',
				'https://downloads.wordpress.org/plugin/' . rawurlencode( $slug ) . '.latest-stable.zip',
			)
		);

		if ( true === $result ) {
			wp_clean_plugins_cache();
		}

		return $result;
	}

	/**
	 * @param array $target Target.
	 *
	 * @return true|string
	 */
	private static function fix_reinstall_theme( array $target ) {
		$slug   = (string) $target['slug'];
		$result = self::reinstall_package(
			'theme',
			$slug,
			$slug,
			array(
				'https://downloads.wordpress.org/theme/' . rawurlencode( $slug ) . '.' . rawurlencode( (string) $target['version'] ) . '.zip',
				'https://downloads.wordpress.org/theme/' . rawurlencode( $slug ) . '.zip',
			)
		);

		if ( true === $result ) {
			wp_clean_themes_cache();
		}

		return $result;
	}

	/**
	 * Replaces a plugin or theme with a clean copy from WordPress.org through WordPress's own updater, with its
	 * automatic rollback: the old copy is first moved to wp-content/upgrade-temp-backup and is put back
	 * automatically if the new one cannot be installed, even when PHP stops halfway. While the files are swapped,
	 * visitors see WordPress's "Briefly unavailable for scheduled maintenance" page.
	 *
	 * @param string   $type     plugin or theme.
	 * @param string   $slug     Folder name.
	 * @param string   $which    Plugin file (folder/main.php) or theme folder, for other plugins' update hooks.
	 * @param string[] $packages Zip URLs to try, in order.
	 *
	 * @return true|string
	 */
	private static function reinstall_package( $type, $slug, $which, array $packages ) {
		self::load_upgraders();

		if ( '' === $slug || false !== strpos( $slug, '/' ) || false !== strpos( $slug, '..' ) ) {
			return __( 'Could not reinstall it.', 'lenora-security' );
		}

		$root = untrailingslashit( wp_normalize_path( 'theme' === $type ? get_theme_root( $slug ) : Files::plugins_dir() ) );
		$why  = __( 'download failed', 'lenora-security' );

		// The updater installs into, and first clears, exactly this plugin's or theme's own folder. (Given the plugins
		// or themes folder itself, WordPress only adds the subfolder when the path matches its own constant letter
		// for letter; otherwise it would clear the whole folder.)
		$folder = $root . '/' . $slug;

		if ( '' === $root || $folder === $root || ! is_dir( $root ) ) {
			return __( 'Could not reinstall it.', 'lenora-security' );
		}

		foreach ( $packages as $package ) {
			$skin     = new \Automatic_Upgrader_Skin();
			$upgrader = 'theme' === $type ? new \Theme_Upgrader( $skin ) : new \Plugin_Upgrader( $skin );

			$upgrader->init();
			$upgrader->upgrade_strings();

			$on = static function ( $response ) use ( $upgrader ) {
				$upgrader->maintenance_mode( true );

				return $response;
			};

			add_filter( 'upgrader_pre_install', $on );
			$result = $upgrader->run(
				array(
					'package'           => $package,
					'destination'       => $folder,
					'clear_destination' => true,
					'clear_working'     => true,
					'hook_extra'        => array(
						$type         => $which,
						'type'        => $type,
						'action'      => 'update',
						'temp_backup' => array(
							'slug' => $slug,
							'src'  => $root,
							'dir'  => 'theme' === $type ? 'themes' : 'plugins',
						),
					),
				)
			);
			remove_filter( 'upgrader_pre_install', $on );
			$upgrader->maintenance_mode( false );

			if ( $result && ! is_wp_error( $result ) ) {
				return true;
			}

			$messages = $skin->get_upgrade_messages();
			$why      = is_wp_error( $result ) ? $result->get_error_message() : ( $messages ? wp_strip_all_tags( (string) end( $messages ) ) : $why );
		}

		/* translators: %s: reason */
		return sprintf( __( 'Could not reinstall it: %s', 'lenora-security' ), $why );
	}

	/**
	 * @param array $target Target.
	 *
	 * @return true|string
	 */
	private static function fix_delete_app_password( array $target ) {
		if ( ! class_exists( 'WP_Application_Passwords' ) ) {
			return __( 'Application passwords are not available.', 'lenora-security' );
		}

		$result = \WP_Application_Passwords::delete_application_password( (int) $target['user_id'], (string) $target['uuid'] );

		return true === $result || ( is_wp_error( $result ) && 'application_password_not_found' === $result->get_error_code() ) ? true : __( 'Could not remove it.', 'lenora-security' );
	}

	/**
	 * Deletes an attacker account and everything it published (never the last administrator or yourself).
	 *
	 * @param array $target Target.
	 *
	 * @return true|string
	 */
	private static function fix_delete_user( array $target ) {
		global $wpdb;

		$user_id = (int) $target['user_id'];

		if ( ! get_userdata( $user_id ) ) {
			return true;
		}

		if ( get_current_user_id() === $user_id || self::$keep_user === $user_id ) {
			return __( 'This is the account you are logged in with; it was not deleted.', 'lenora-security' );
		}

		$admins = get_users(
			array(
				'role'    => 'administrator',
				'fields'  => 'ID',
				'exclude' => array( $user_id ),
			)
		);

		if ( ! $admins ) {
			return __( 'It is the only administrator left; create your own administrator account first.', 'lenora-security' );
		}

		require_once ABSPATH . 'wp-admin/includes/user.php';

		// Their posts go to the Trash (they can be put back; WordPress empties it after 30 days) and are handed to a
		// remaining administrator, so deleting the account does not delete them for good. Each one is marked as the
		// attacker's, so a post that is published again later is still recognised as spam.
		$login = (string) get_userdata( $user_id )->user_login;
		$posts = $wpdb->get_col( $wpdb->prepare( "SELECT ID FROM {$wpdb->posts} WHERE post_author = %d AND post_status NOT IN ('trash','inherit','auto-draft')", $user_id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		foreach ( (array) $posts as $post_id ) {
			$post_id = (int) $post_id;

			update_post_meta( $post_id, self::ATTACKER_META, $login );
			wp_trash_post( $post_id );

			// Malware can stop posts from being trashed (it hooks into WordPress to protect its spam). Then they are
			// trashed straight in the database, the way WordPress itself does it, instead of being handed over still
			// published.
			if ( 'trash' !== get_post_status( $post_id ) ) {
				self::force_trash( $post_id );
			}
		}

		$heir = in_array( self::$keep_user, array_map( 'intval', $admins ), true ) ? self::$keep_user : (int) min( $admins );

		return wp_delete_user( $user_id, $heir ) ? true : __( 'Could not delete it.', 'lenora-security' );
	}

	/**
	 * Moves a post to the Trash directly in the database, with the same data WordPress keeps for "Restore", for when
	 * wp_trash_post() is stopped by a filter.
	 *
	 * @param int $post_id Post ID.
	 *
	 * @return bool
	 */
	private static function force_trash( $post_id ) {
		global $wpdb;

		$status = get_post_status( $post_id );

		if ( false === $status || 'trash' === $status ) {
			return false !== $status;
		}

		update_post_meta( $post_id, '_wp_trash_meta_status', $status );
		update_post_meta( $post_id, '_wp_trash_meta_time', time() );
		$done = (bool) $wpdb->update( $wpdb->posts, array( 'post_status' => 'trash' ), array( 'ID' => $post_id ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
		clean_post_cache( $post_id );

		return $done;
	}

	/**
	 * Ends every login session except the given account's (stolen login cookies stop working).
	 *
	 * @param int $keep Account to keep logged in.
	 */
	public static function log_out_others( $keep ) {
		global $wpdb;

		$ids = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT user_id FROM {$wpdb->usermeta} WHERE meta_key = %s", 'session_tokens' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching

		foreach ( (array) $ids as $id ) {
			if ( (int) $id !== (int) $keep && class_exists( 'WP_Session_Tokens' ) ) {
				\WP_Session_Tokens::get_instance( (int) $id )->destroy_all();
			}
		}

		Log::add( 'clean', __( 'Everyone else was logged out.', 'lenora-security' ) );
	}

	/**
	 * @param array $target Target.
	 *
	 * @return true|string
	 */
	private static function fix_reset_settings( array $target ) {
		unset( $target );
		update_option( 'users_can_register', 0 );
		update_option( 'default_role', 'subscriber' );

		return true;
	}

	/**
	 * @param array $target Target.
	 *
	 * @return true|string
	 */
	private static function fix_trash_posts( array $target ) {
		$left = 0;

		foreach ( (array) $target['ids'] as $post_id ) {
			$status = get_post_status( (int) $post_id );

			// Already in the Trash or gone (for example with the attacker's account): nothing to do.
			if ( false === $status || 'trash' === $status ) {
				continue;
			}

			if ( ! wp_trash_post( (int) $post_id ) && ! self::force_trash( (int) $post_id ) ) {
				++$left;
			}
		}

		/* translators: %d: number of posts */
		return $left ? sprintf( _n( '%d post could not be moved to the Trash.', '%d posts could not be moved to the Trash.', $left, 'lenora-security' ), $left ) : true;
	}

	/**
	 * Ends every login session (attackers who stole a login cookie are thrown out).
	 */
	public static function log_everyone_out() {
		if ( class_exists( 'WP_Session_Tokens' ) ) {
			\WP_Session_Tokens::destroy_all_for_all_users();
		}

		Log::add( 'clean', __( 'Everyone was logged out.', 'lenora-security' ) );
	}
}
