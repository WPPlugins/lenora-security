<?php
/**
 * What hacked sites look like: names, patterns and code markers the scanner looks for.
 *
 * Everything here is data. Keeping it in one place lets new attacks be added without touching the checks.
 *
 * @package LenoraSecurity
 */

namespace LenoraSecurity;

defined( 'ABSPATH' ) || exit;

final class Signatures {

	/**
	 * Hosts of known malware control panels. Requests to them are always blocked.
	 *
	 * @return string[]
	 */
	public static function panel_hosts() {
		return array( 'cachelayer.top' );
	}

	/**
	 * Plugin folders of known fake plugins (link-selling kits and footer script injectors).
	 *
	 * @return string[]
	 */
	public static function fake_plugins() {
		return array( 'wp-link-helper', 'agile-cache-cue', 'sleek-guard' );
	}

	/**
	 * Text found in malware files (self-repair channels, link kits, injectors). A file containing one of these is
	 * malware, whatever its name.
	 *
	 * @return string[]
	 */
	public static function file_markers() {
		return array(
			'cachelayer.top',
			'Recovery Channel (must-use)',
			'WPRC_THROTTLE',
			'WPRC_FB_URL',
			'wprc_deobf',
			'WLH_REMOTE_URL',
			'WLH_HANDSHAKE',
			'class WLH_',
			'easypost_runtime_',
			'easypost_homepage_placements',
			'wp_extra_bot_heartbeat',
		);
	}

	/**
	 * Folders a malware kit creates directly inside wp-content (regular expressions on the folder name).
	 *
	 * @return string[]
	 */
	public static function kit_folders() {
		return array( '/^wp-[0-9a-f]{10,}-prev$/', '/^easypost$/' );
	}

	/**
	 * Option names written by malware (regular expressions).
	 *
	 * @return string[]
	 */
	public static function options() {
		return array(
			'/^wp_[0-9a-f]{24}$/',
			'/^wlh_/',
			'/^easypost_/',
			'/^_transient_(timeout_)?wlh_/',
			'/^_transient_(timeout_)?easypost_/',
		);
	}

	/**
	 * Scheduled task names created by malware (regular expressions).
	 *
	 * @return string[]
	 */
	public static function cron_hooks() {
		return array( '/^wlh_/', '/^wp_extra_bot_heartbeat$/', '/^easypost/' );
	}

	/**
	 * Names of application passwords that malware creates for itself.
	 *
	 * @return string[]
	 */
	public static function app_password_names() {
		return array( 'auto-bootstrap', 'Site REST general' );
	}

	/**
	 * Accounts that are certainly not real people. Each rule: field (login or email) and a regular expression.
	 *
	 * @return array[]
	 */
	public static function attacker_users() {
		return array(
			array( 'email', '/\.invalid$/i', __( 'uses an email address that cannot exist (.invalid)', 'lenora-security' ) ),
			array( 'email', '/^admin@wordpress\.com$/i', __( 'uses the fake address admin@wordpress.com', 'lenora-security' ) ),
			array( 'login', '/^(manager|support|admin|editor|operator|service|system|site|wp|user|maint)_[0-9a-f]{12,}$/i', __( 'has a generated name (word + long random code)', 'lenora-security' ) ),
			array( 'login', '/^content_operator$/i', __( 'is a name used by a known malware kit', 'lenora-security' ) ),
		);
	}

	/**
	 * Words in post titles that mark gambling, adult and pharma spam, in the languages spammers use most.
	 *
	 * @return string
	 */
	public static function spam_title_regex() {
		// Casino words also with endings ("Kazinoları", "kasyna"), betting brands built on "bet" (Betzino, "Premier Bet
		// Zone", 1xbet) but not English words that start with bet (better, between, betray, beta, Bethany...), cricket
		// betting exchanges ("Cxcrickex"), and bonus / free-spin spam.
		return '/\b(casin\p{L}*|kasin\p{L}*|kasyn\p{L}*|cazin\p{L}*|kazin\p{L}*|kumarhane\p{L}*|\d*x?bet(?!t(?:er|ered|ering|ers|y|ie)\b|ween|ray|a\b|as\b|h|el\b|ide|oken)\p{L}+|bet ?(?:zone|bonus|apps?|apk|login|casino|sports?|online|\d+)|\d+x?bet|vavada|mostbet|melbet|1win|pin-?up|parimatch|sportsbook|bookmaker\p{L}*|bukmek\p{L}*|slot ?machines?|slots|slot online|jackpot|roulette|blackjack|poker|togel|gacor|judi online|aviator (?:game|bet|app)|\p{L}*crick\p{L}*ex|cricket (?:betting|exchange|id)|free ?spins?|freispiele|giros gratis|no deposit|welcome bonus|bonus de bienvenue|bonus sans d[ée]p[oô]t|onlyfans|viagra|cialis|loan online)\b|казино|ставки|ক্যাসিনো|καζίνο|카지노|カジノ|赌场/iu';
	}

	/**
	 * Dot files that are normal in plugins, themes and WordPress itself. Any other dot file without an extension in
	 * code folders is how this malware family stores its data.
	 *
	 * @return string[]
	 */
	public static function safe_dot_files() {
		return array(
			'.htaccess', '.htpasswd', '.user.ini', '.gitignore', '.gitattributes', '.gitkeep', '.gitmodules', '.keep',
			'.editorconfig', '.distignore', '.svnignore', '.npmignore', '.npmrc', '.nvmrc', '.yarnrc', '.babelrc',
			'.browserslistrc', '.eslintrc', '.eslintignore', '.prettierrc', '.prettierignore', '.stylelintrc',
			'.stylelintignore', '.jshintrc', '.jshintignore', '.jscsrc', '.csscomb', '.csslintrc', '.DS_Store', '.mailmap',
			'.php-version', '.phpcs', '.phplint', '.travis', '.coveralls', '.scrutinizer', '.styleci', '.env.example',
			'.wp-env', '.lando', '.nojekyll', '.empty', '.placeholder', '.version',
		);
	}

	/**
	 * Patterns of hidden code in PHP files. "strong" means malware with near certainty; "weak" means suspicious
	 * but also found in some normal code.
	 *
	 * @return array{strong: string[], weak: string[]}
	 */
	public static function code_patterns() {
		return array(
			'strong' => array(
				'/\beval\s*\(\s*(base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|strrev|hex2bin)\s*\(/i',
				'/\beval\s*\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)/i',
				'/\bassert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/i',
				'/\$_(POST|GET|REQUEST|COOKIE)\s*\[[^\]]{1,40}\]\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/i',
				'/\b(shell_exec|passthru|system|proc_open|popen)\s*\(\s*\$_(POST|GET|REQUEST|COOKIE)/i',
				'/preg_replace\s*\(\s*[\'"]([^\'"\\\\]).{0,80}\1[a-z]*e[a-z]*[\'"]\s*,/i',
				'/move_uploaded_file\s*\(\s*\$_FILES\s*\[[^\]]+\]\s*\[\s*[\'"]tmp_name[\'"]\s*\]\s*,\s*\$_(POST|GET|REQUEST)/i',
				'/\bcreate_function\s*\(\s*[\'"][^\'"]*[\'"]\s*,\s*\$_(POST|GET|REQUEST|COOKIE)/i',
				// A hook name built from pieces and hex codes, e.g. 'w' . 'p_fo' . "\x6ft" . 'er' = wp_footer.
				'/add_(action|filter)\s*\(\s*([\'"][^\'"]{0,8}[\'"]\s*\.\s*){1,4}"[^"]*\\\\x[0-9a-f]{2}/i',
			),
			'weak'   => array(
				'/(\\\\x[0-9a-f]{2}){12,}/i',
				'/[A-Za-z0-9+\/=]{2000,}/',
				'/(chr\s*\(\s*\d+\s*\)\s*\.\s*){10,}/i',
				'/\bgoto\s+[a-z_0-9]+;\s*[a-z_0-9]+:/i',
			),
		);
	}
}
