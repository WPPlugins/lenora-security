<?php
/**
 * Builds report.html and report.csv from the per-site results of lenora-security-all.sh.
 *
 * Usage: php report.php <report folder> <scan|clean>
 *
 * Runs on the server's command line, outside WordPress.
 *
 * @package LenoraSecurity
 */

if ( PHP_SAPI !== 'cli' ) {
	exit;
}

$lenora_dir  = isset( $argv[1] ) ? rtrim( $argv[1], '/' ) : '';
$lenora_mode = isset( $argv[2] ) ? $argv[2] : 'scan';

if ( '' === $lenora_dir || ! is_dir( $lenora_dir . '/sites' ) ) {
	fwrite( STDERR, "Usage: php report.php <report folder> <scan|clean>\n" );
	exit( 1 );
}

/**
 * @param string $text Text.
 *
 * @return string HTML-escaped.
 */
function lenora_report_e( $text ) {
	return htmlspecialchars( (string) $text, ENT_QUOTES, 'UTF-8' );
}

$lenora_rows = array();

foreach ( glob( $lenora_dir . '/sites/*.log' ) as $lenora_log ) {
	$lenora_name = basename( $lenora_log, '.log' );
	$lenora_file = $lenora_dir . '/sites/' . $lenora_name . '.' . $lenora_mode . '.json';
	$lenora_raw  = is_file( $lenora_file ) ? trim( (string) file_get_contents( $lenora_file ) ) : '';
	// WP-CLI may print notices before the JSON: use the last line that is JSON.
	$lenora_json = null;

	foreach ( array_reverse( preg_split( '/\R/', $lenora_raw ) ) as $lenora_line ) {
		$lenora_try = json_decode( $lenora_line, true );

		if ( is_array( $lenora_try ) ) {
			$lenora_json = $lenora_try;
			break;
		}
	}

	$lenora_row = array(
		'site'     => $lenora_name,
		'url'      => '',
		'status'   => 'error',
		'high'     => 0,
		'medium'   => 0,
		'low'      => 0,
		'left'     => '',
		'fixed'    => 0,
		'failed'   => 0,
		'findings' => array(),
		'review'   => array(),
		'error'    => '',
	);

	if ( ! is_array( $lenora_json ) || isset( $lenora_json['error'] ) ) {
		$lenora_err          = is_array( $lenora_json ) && isset( $lenora_json['error'] ) ? $lenora_json['error'] : trim( (string) @file_get_contents( $lenora_log ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Command-line report.
		$lenora_row['error'] = substr( preg_replace( '/\s+/', ' ', $lenora_err ), 0, 300 );
		$lenora_rows[]       = $lenora_row;
		continue;
	}

	$lenora_before            = 'clean' === $lenora_mode ? $lenora_json['before'] : $lenora_json;
	$lenora_row['url']        = isset( $lenora_json['site'] ) ? $lenora_json['site'] : '';
	$lenora_row['high']       = (int) $lenora_before['summary']['high'];
	$lenora_row['medium']     = (int) $lenora_before['summary']['medium'];
	$lenora_row['low']        = (int) $lenora_before['summary']['low'];
	$lenora_row['status']     = $lenora_row['high'] ? 'infected' : ( $lenora_row['medium'] ? 'review' : 'clean' );

	foreach ( $lenora_before['findings'] as $lenora_finding ) {
		if ( 'high' === $lenora_finding['severity'] ) {
			$lenora_row['findings'][] = $lenora_finding['title'];
		} elseif ( 'medium' === $lenora_finding['severity'] ) {
			$lenora_row['review'][] = $lenora_finding['title'];
		}
	}

	if ( 'clean' === $lenora_mode ) {
		$lenora_after         = $lenora_json['after']['summary'];
		$lenora_row['left']   = (int) $lenora_after['high'] . ' high, ' . (int) $lenora_after['medium'] . ' to review';
		$lenora_row['fixed']  = count( array_filter( $lenora_json['actions'], static function ( $a ) { return ! empty( $a['ok'] ); } ) );
		$lenora_row['failed'] = count( $lenora_json['actions'] ) - $lenora_row['fixed'];
		$lenora_row['status'] = (int) $lenora_after['high'] ? 'still infected' : ( $lenora_row['high'] ? 'cleaned' : $lenora_row['status'] );
		$lenora_row['review'] = array();

		foreach ( $lenora_json['after']['findings'] as $lenora_finding ) {
			if ( 'low' !== $lenora_finding['severity'] ) {
				$lenora_row['review'][] = $lenora_finding['title'];
			}
		}
	}

	$lenora_rows[] = $lenora_row;
}

$lenora_rank = array(
	'still infected' => 0,
	'infected'       => 1,
	'error'          => 2,
	'review'         => 3,
	'cleaned'        => 4,
	'clean'          => 5,
);

usort(
	$lenora_rows,
	static function ( $a, $b ) use ( $lenora_rank ) {
		return array( $lenora_rank[ $a['status'] ], -$a['high'], $a['site'] ) <=> array( $lenora_rank[ $b['status'] ], -$b['high'], $b['site'] );
	}
);

$lenora_counts = array_count_values( array_column( $lenora_rows, 'status' ) );

// CSV.
$lenora_csv = fopen( $lenora_dir . '/report.csv', 'w' );
fputcsv( $lenora_csv, array( 'site', 'url', 'status', 'high', 'medium', 'low', 'fixed', 'not fixed', 'left after cleaning', 'malware found', 'to review', 'error' ) );

foreach ( $lenora_rows as $lenora_row ) {
	fputcsv( $lenora_csv, array( $lenora_row['site'], $lenora_row['url'], $lenora_row['status'], $lenora_row['high'], $lenora_row['medium'], $lenora_row['low'], $lenora_row['fixed'], $lenora_row['failed'], $lenora_row['left'], implode( ' | ', $lenora_row['findings'] ), implode( ' | ', $lenora_row['review'] ), $lenora_row['error'] ) );
}

fclose( $lenora_csv );

// HTML.
ob_start();
?>
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Lenora Security — <?php echo lenora_report_e( $lenora_mode ); ?> report</title>
<style>
	:root { --bg: #f6f7f7; --card: #fff; --ink: #1d2327; --muted: #646970; --line: #dcdcde; --red: #b32d2e; --amber: #8a6d00; --green: #007017; }
	@media (prefers-color-scheme: dark) { :root { --bg: #1d2327; --card: #2c3338; --ink: #f0f0f1; --muted: #a7aaad; --line: #3c434a; --red: #f86368; --amber: #dba617; --green: #68de7c; } }
	body { margin: 0; padding: 24px 16px; background: var(--bg); color: var(--ink); font: 14px/1.5 -apple-system, "Segoe UI", Roboto, sans-serif; }
	h1 { margin: 0 0 4px; font-size: 22px; }
	.muted { color: var(--muted); }
	.cards { display: flex; flex-wrap: wrap; gap: 12px; margin: 16px 0; }
	.card { min-width: 130px; padding: 12px 16px; border: 1px solid var(--line); border-radius: 8px; background: var(--card); }
	.card b { display: block; font-size: 24px; }
	.wrap { overflow-x: auto; border: 1px solid var(--line); border-radius: 8px; background: var(--card); }
	table { width: 100%; border-collapse: collapse; }
	th, td { padding: 8px 10px; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
	th { position: sticky; top: 0; background: var(--card); }
	.st { white-space: nowrap; font-weight: 600; }
	.st-infected, .st-still-infected, .st-error { color: var(--red); }
	.st-review { color: var(--amber); }
	.st-clean, .st-cleaned { color: var(--green); }
	ul { margin: 0; padding-left: 18px; }
	input { width: 100%; max-width: 360px; margin: 0 0 12px; padding: 8px; border: 1px solid var(--line); border-radius: 6px; background: var(--card); color: var(--ink); }
</style>
</head>
<body>
<h1>Lenora Security — <?php echo 'clean' === $lenora_mode ? 'cleaning report' : 'scan report'; ?></h1>
<p class="muted"><?php echo lenora_report_e( count( $lenora_rows ) . ' WordPress sites · ' . gmdate( 'Y-m-d H:i' ) . ' UTC' ); ?></p>
<div class="cards">
<?php foreach ( array( 'infected', 'still infected', 'cleaned', 'review', 'clean', 'error' ) as $lenora_status ) : ?>
	<?php if ( ! empty( $lenora_counts[ $lenora_status ] ) ) : ?>
	<div class="card"><b class="st st-<?php echo lenora_report_e( str_replace( ' ', '-', $lenora_status ) ); ?>"><?php echo (int) $lenora_counts[ $lenora_status ]; ?></b><?php echo lenora_report_e( $lenora_status ); ?></div>
	<?php endif; ?>
<?php endforeach; ?>
</div>
<input type="search" id="filter" placeholder="Filter sites…" aria-label="Filter sites">
<div class="wrap"><table id="sites">
<thead><tr><th>Site</th><th>Status</th><th>High</th><th>Review</th><?php if ( 'clean' === $lenora_mode ) : ?><th>Fixed</th><th>Left</th><?php endif; ?><th>Malware found</th><th>To review</th></tr></thead>
<tbody>
<?php foreach ( $lenora_rows as $lenora_row ) : ?>
<tr>
	<td><?php echo lenora_report_e( $lenora_row['site'] ); ?><?php if ( $lenora_row['error'] ) : ?><br><small class="muted"><?php echo lenora_report_e( $lenora_row['error'] ); ?></small><?php endif; ?></td>
	<td class="st st-<?php echo lenora_report_e( str_replace( ' ', '-', $lenora_row['status'] ) ); ?>"><?php echo lenora_report_e( $lenora_row['status'] ); ?></td>
	<td><?php echo (int) $lenora_row['high']; ?></td>
	<td><?php echo (int) $lenora_row['medium']; ?></td>
	<?php if ( 'clean' === $lenora_mode ) : ?>
	<td><?php echo (int) $lenora_row['fixed']; ?><?php echo $lenora_row['failed'] ? ' <span class="st-error">(' . (int) $lenora_row['failed'] . ' failed)</span>' : ''; ?></td>
	<td><?php echo lenora_report_e( $lenora_row['left'] ); ?></td>
	<?php endif; ?>
	<td><?php echo $lenora_row['findings'] ? '<ul><li>' . implode( '</li><li>', array_map( 'lenora_report_e', array_slice( $lenora_row['findings'], 0, 8 ) ) ) . '</li></ul>' : ''; ?></td>
	<td><?php echo $lenora_row['review'] ? '<ul><li>' . implode( '</li><li>', array_map( 'lenora_report_e', array_slice( $lenora_row['review'], 0, 6 ) ) ) . '</li></ul>' : ''; ?></td>
</tr>
<?php endforeach; ?>
</tbody></table></div>
<script>
document.getElementById( 'filter' ).addEventListener( 'input', function () {
	var q = this.value.toLowerCase();
	document.querySelectorAll( '#sites tbody tr' ).forEach( function ( row ) {
		row.hidden = q && row.textContent.toLowerCase().indexOf( q ) === -1;
	} );
} );
</script>
</body>
</html>
<?php
file_put_contents( $lenora_dir . '/report.html', ob_get_clean() );

printf( "%d sites: %s\n", count( $lenora_rows ), implode( ', ', array_map( static function ( $k, $v ) { return $v . ' ' . $k; }, array_keys( $lenora_counts ), $lenora_counts ) ) );
