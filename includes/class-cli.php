<?php
/**
 * WP-CLI commands: scan and clean from the server (used by the tool that cleans every site on a server).
 *
 * @package LenoraSecurity
 */

namespace LenoraSecurity;

defined( 'ABSPATH' ) || exit;

/**
 * Finds and removes malware, and locks administrator accounts.
 */
final class CLI {

	public static function register() {
		if ( defined( 'LENORA_SECURITY_CLI' ) || ! class_exists( 'WP_CLI' ) ) {
			return;
		}

		define( 'LENORA_SECURITY_CLI', true );
		\WP_CLI::add_command( 'lenora-security', __CLASS__ );
	}

	/**
	 * Scans the site.
	 *
	 * ## OPTIONS
	 *
	 * [--checks=<checks>]
	 * : Comma-separated checks to run (default: all).
	 *
	 * [--format=<format>]
	 * : table, json or summary.
	 * ---
	 * default: table
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp lenora-security scan
	 *     wp lenora-security scan --format=json
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 */
	public function scan( $args, $assoc_args ) {
		unset( $args );

		$only     = empty( $assoc_args['checks'] ) ? array() : array_map( 'trim', explode( ',', $assoc_args['checks'] ) );
		$findings = Scanner::run( $only );

		Scanner::save( $findings );
		Log::add( 'scan', __( 'Scan from the server.', 'lenora-security' ) );
		$this->output( $findings, isset( $assoc_args['format'] ) ? $assoc_args['format'] : 'table' );
	}

	/**
	 * Scans and fixes everything that is certain to be malware, then scans again.
	 *
	 * ## OPTIONS
	 *
	 * [--spam]
	 * : Also move spam posts (gambling, adult, pharma titles) to the Trash.
	 *
	 * [--ids=<ids>]
	 * : Fix these findings (comma-separated IDs from a scan) instead of the automatic ones.
	 *
	 * [--dry-run]
	 * : Only show what would be fixed.
	 *
	 * [--[no-]logout]
	 * : Log everyone out afterwards (default: yes).
	 *
	 * [--format=<format>]
	 * : table or json.
	 * ---
	 * default: table
	 * ---
	 *
	 * [--yes]
	 * : Do not ask for confirmation.
	 *
	 * ## EXAMPLES
	 *
	 *     wp lenora-security clean --yes
	 *     wp lenora-security clean --spam --yes --format=json
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 */
	public function clean( $args, $assoc_args ) {
		unset( $args );

		$format   = isset( $assoc_args['format'] ) ? $assoc_args['format'] : 'table';
		$before   = Scanner::run();
		$ids      = empty( $assoc_args['ids'] ) ? array() : array_map( 'trim', explode( ',', $assoc_args['ids'] ) );
		$selected = array_values(
			array_filter(
				$before,
				static function ( $finding ) use ( $ids, $assoc_args ) {
					if ( $ids ) {
						return in_array( $finding['id'], $ids, true ) && 'none' !== $finding['fix'];
					}

					return $finding['auto'] || ( ! empty( $assoc_args['spam'] ) && in_array( $finding['id'], array( 'content:spam', 'content:copies', 'content:hidden' ), true ) );
				}
			)
		);

		if ( ! empty( $assoc_args['dry-run'] ) ) {
			$this->output( $selected, 'json' === $format ? 'json' : 'table' );

			return;
		}

		if ( ! $selected ) {
			if ( 'json' === $format ) {
				\WP_CLI::line( (string) wp_json_encode( $this->report( $before, array(), $before ) ) );
			} else {
				\WP_CLI::success( __( 'Nothing to clean automatically.', 'lenora-security' ) );
			}

			return;
		}

		if ( 'json' !== $format ) {
			/* translators: %d: number of fixes */
			\WP_CLI::confirm( sprintf( __( 'Fix %d findings?', 'lenora-security' ), count( $selected ) ), $assoc_args );
		}

		$actions = Cleaner::fix_all( $selected );

		if ( \WP_CLI\Utils\get_flag_value( $assoc_args, 'logout', true ) ) {
			Cleaner::log_everyone_out();
		}

		$after = Scanner::run();
		Scanner::save( $after );

		if ( 'json' === $format ) {
			\WP_CLI::line( (string) wp_json_encode( $this->report( $before, $actions, $after ) ) );

			return;
		}

		foreach ( $actions as $action ) {
			\WP_CLI::line( ( $action['ok'] ? '[fixed] ' : '[NOT FIXED] ' ) . $action['title'] . ( $action['ok'] ? '' : ' — ' . $action['message'] ) );
		}

		$sum = Scanner::summary( $after );
		/* translators: 1: high, 2: medium, 3: low */
		\WP_CLI::success( sprintf( __( 'Done. Left after cleaning: %1$d high, %2$d medium, %3$d low.', 'lenora-security' ), $sum['high'], $sum['medium'], $sum['low'] ) );
	}

	/**
	 * Turns Admin Lock on or off.
	 *
	 * ## OPTIONS
	 *
	 * <state>
	 * : on or off.
	 *
	 * [--[no-]installs]
	 * : Block plugin and theme installs (default: yes).
	 *
	 * [--[no-]app-passwords]
	 * : Remove new application passwords (default: yes).
	 *
	 * [--email=<email>]
	 * : Where alerts go (default: the site's admin email).
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 */
	public function lock( $args, $assoc_args ) {
		$state = isset( $args[0] ) ? $args[0] : 'on';

		if ( ! empty( $assoc_args['email'] ) && is_email( $assoc_args['email'] ) ) {
			Lock::update( array( 'alert_email' => sanitize_email( $assoc_args['email'] ) ) );
		}

		if ( 'off' === $state ) {
			Lock::update(
				array(
					'lock_admins'        => false,
					'lock_installs'      => false,
					'lock_app_passwords' => false,
				)
			);
			\WP_CLI::success( __( 'Admin Lock is off.', 'lenora-security' ) );

			return;
		}

		Lock::enable( true, (bool) \WP_CLI\Utils\get_flag_value( $assoc_args, 'installs', true ), (bool) \WP_CLI\Utils\get_flag_value( $assoc_args, 'app-passwords', true ) );
		\WP_CLI::success( __( 'Admin Lock is on.', 'lenora-security' ) );
	}

	/**
	 * Allows administrator, plugin and application password changes for a while.
	 *
	 * ## OPTIONS
	 *
	 * [--minutes=<minutes>]
	 * : How long.
	 * ---
	 * default: 15
	 * ---
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 */
	public function unlock( $args, $assoc_args ) {
		unset( $args );

		$minutes = max( 1, (int) $assoc_args['minutes'] );

		Lock::unlock( $minutes );
		/* translators: %d: minutes */
		\WP_CLI::success( sprintf( __( 'Changes allowed for %d minutes.', 'lenora-security' ), $minutes ) );
	}

	/**
	 * Lists, restores or deletes quarantined files.
	 *
	 * ## OPTIONS
	 *
	 * <action>
	 * : list, restore or purge.
	 *
	 * [<id>]
	 * : Quarantine ID (for restore and purge).
	 *
	 * @param array $args       Positional arguments.
	 * @param array $assoc_args Options.
	 */
	public function quarantine( $args, $assoc_args ) {
		unset( $assoc_args );

		$action = isset( $args[0] ) ? $args[0] : 'list';
		$id     = isset( $args[1] ) ? $args[1] : '';

		if ( 'list' === $action ) {
			$rows = array();

			foreach ( Files::manifest() as $key => $item ) {
				$rows[] = array(
					'id'     => $key,
					'from'   => $item['from'],
					'reason' => $item['reason'],
					'date'   => gmdate( 'Y-m-d H:i', (int) $item['time'] ),
				);
			}

			\WP_CLI\Utils\format_items( 'table', $rows, array( 'id', 'from', 'reason', 'date' ) );

			return;
		}

		$ok = 'restore' === $action ? Files::restore( $id ) : ( 'purge' === $action ? Files::purge( $id ) : false );

		if ( $ok ) {
			\WP_CLI::success( __( 'Done.', 'lenora-security' ) );
		} else {
			\WP_CLI::error( __( 'Nothing done: check the ID (or the original place is taken again).', 'lenora-security' ) );
		}
	}

	/**
	 * @param array[] $before  Findings before.
	 * @param array[] $actions Fixes.
	 * @param array[] $after   Findings after.
	 *
	 * @return array
	 */
	private function report( array $before, array $actions, array $after ) {
		return array(
			'site'    => home_url( '/' ),
			'time'    => gmdate( 'c' ),
			'before'  => array(
				'summary'  => Scanner::summary( $before ),
				'findings' => $this->compact( $before ),
			),
			'actions' => $actions,
			'after'   => array(
				'summary'  => Scanner::summary( $after ),
				'findings' => $this->compact( $after ),
			),
		);
	}

	/**
	 * @param array[] $findings Findings.
	 *
	 * @return array[] Without the fix data.
	 */
	private function compact( array $findings ) {
		return array_map(
			static function ( $finding ) {
				return array(
					'id'       => $finding['id'],
					'severity' => $finding['severity'],
					'auto'     => $finding['auto'],
					'title'    => $finding['title'],
					'detail'   => $finding['detail'],
				);
			},
			$findings
		);
	}

	/**
	 * @param array[] $findings Findings.
	 * @param string  $format   table, json or summary.
	 */
	private function output( array $findings, $format ) {
		if ( 'json' === $format ) {
			\WP_CLI::line(
				(string) wp_json_encode(
					array(
						'site'     => home_url( '/' ),
						'time'     => gmdate( 'c' ),
						'summary'  => Scanner::summary( $findings ),
						'findings' => $this->compact( $findings ),
					)
				)
			);

			return;
		}

		if ( 'summary' !== $format && $findings ) {
			$rows = array();

			foreach ( $findings as $finding ) {
				$rows[] = array(
					'severity' => $finding['severity'],
					'auto'     => $finding['auto'] ? 'yes' : '',
					'title'    => $finding['title'],
					'id'       => $finding['id'],
				);
			}

			\WP_CLI\Utils\format_items( 'table', $rows, array( 'severity', 'auto', 'title', 'id' ) );
		}

		$sum = Scanner::summary( $findings );
		/* translators: 1: high, 2: medium, 3: low, 4: automatic fixes */
		\WP_CLI::line( sprintf( __( 'High: %1$d  Medium: %2$d  Low: %3$d  (fixed automatically by "clean": %4$d)', 'lenora-security' ), $sum['high'], $sum['medium'], $sum['low'], $sum['auto'] ) );
	}
}
