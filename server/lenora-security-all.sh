#!/usr/bin/env bash
#
# Lenora Security — scan and clean every WordPress site on this server.
#
#   bash lenora-security-all.sh scan              Look only. Writes a report of every site.
#   bash lenora-security-all.sh clean             Back up, clean, log everyone out, install the plugin
#                                                  with Admin Lock on. Asks for confirmation.
#   bash lenora-security-all.sh switch            Install Lenora Security on every site (Admin Lock and the
#                                                  login protections on) and remove the old Themofy Security.
#
# Options:
#   --spam              Also move spam posts (casino, adult, pharma titles) to the Trash.
#   --only=TEXT         Only sites whose folder contains TEXT (e.g. --only=softzap).
#   --sites=GLOB        Where sites live (default: /home/*/htdocs/*  — CloudPanel).
#   --jobs=N            Sites at the same time (default 4).
#   --backup=MODE       code (default: database + files without uploads), full, or none.
#   --no-install        Do not install the plugin / turn on Admin Lock after cleaning.
#   --email=ADDRESS     Where Admin Lock alerts go (default: each site's admin email).
#   --yes               Do not ask before cleaning.
#
# Nothing from the sites runs during scan and clean: each site's plugins, themes and must-use plugins are
# switched off for that command, and outgoing requests are limited to WordPress.org.
#
set -u

MODE="${1:-help}"
[ $# -gt 0 ] && shift

SITES_GLOB="/home/*/htdocs/*"
ONLY=""
SPAM="${SPAM:-0}"
JOBS=4
BACKUP="${BACKUP:-code}"
INSTALL="${INSTALL:-1}"
EMAIL="${EMAIL:-}"
YES=0
WP_BIN="${WP_BIN:-wp}"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_DIR="${INSTALL_DIR:-${LENORA_INSTALL_DIR:-/opt/lenora-security}}"

# Internal: one site, started in parallel by xargs (settings come from the environment).
if [ "$MODE" = "__site" ]; then
	SITE_MODE="$1"
	REPORT_DIR="$2"
	SITE_PATH="$3"
	set --
fi

for arg in "$@"; do
	case "$arg" in
		--spam) SPAM=1 ;;
		--only=*) ONLY="${arg#*=}" ;;
		--sites=*) SITES_GLOB="${arg#*=}" ;;
		--jobs=*) JOBS="${arg#*=}" ;;
		--backup=*) BACKUP="${arg#*=}" ;;
		--no-install) INSTALL=0 ;;
		--email=*) EMAIL="${arg#*=}" ;;
		--yes) YES=1 ;;
		*) echo "Unknown option: $arg" >&2; exit 2 ;;
	esac
done

say() { printf '%s\n' "$*"; }

usage() {
	sed -n '2,24p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

# Runs a command as the site's own system user (files keep the right owner, and a site can only touch itself).
run_as() {
	local user="$1"; shift
	if [ "${LENORA_TEST:-0}" = "1" ] || [ "$(id -u)" != "0" ]; then
		"$@"
	elif command -v runuser >/dev/null 2>&1; then
		runuser -u "$user" -- env HOME="$(getent passwd "$user" 2>/dev/null | cut -d: -f6)" "$@"
	else
		sudo -u "$user" -H "$@"
	fi
}

# wp-cli in safe mode for one site.
wp_safe() {
	local user="$1" site="$2"; shift 2
	run_as "$user" $WP_BIN --path="$site" --require="$INSTALL_DIR/cli-safe.php" --skip-plugins --skip-themes "$@"
}

# One site: called in parallel by xargs.
one_site() {
	local site="$1"
	local name owner out base status
	site="${site%/}"
	name="$(basename "$site")"
	owner="$(stat -c %U "$site" 2>/dev/null || echo root)"
	out="$REPORT_DIR/sites/$name"
	base="$(getent passwd "$owner" 2>/dev/null | cut -d: -f6)"
	base="${base:-$(dirname "$site")}"

	if [ "$MODE" = "switch" ]; then
		# Lenora Security in, with Admin Lock and the login protections on, then the old Themofy Security out.
		if wp_safe "$owner" "$site" plugin install "$INSTALL_DIR/lenora-security.zip" --force --activate >>"$out.log" 2>&1; then
			if [ -n "$EMAIL" ]; then
				wp_safe "$owner" "$site" lenora-security lock on --email="$EMAIL" >>"$out.log" 2>&1
			else
				wp_safe "$owner" "$site" lenora-security lock on >>"$out.log" 2>&1
			fi
			if [ -d "$site/wp-content/plugins/themofy-security" ]; then
				wp_safe "$owner" "$site" plugin deactivate themofy-security >>"$out.log" 2>&1
				wp_safe "$owner" "$site" plugin delete themofy-security >>"$out.log" 2>&1
			fi
			status="switched"
		else
			status="error"
		fi
		say "[$status] $name"
		return 0
	fi

	if [ "$MODE" = "scan" ]; then
		if wp_safe "$owner" "$site" lenora-security scan --format=json >"$out.scan.json" 2>"$out.log"; then
			status="scanned"
		else
			status="error"
		fi
		say "[$status] $name"
		return 0
	fi

	# Clean: backup first.
	local stamp backup_dir
	stamp="$(date +%Y%m%d-%H%M%S)"
	backup_dir="$base/lenora-backups"
	if [ "$BACKUP" != "none" ]; then
		run_as "$owner" mkdir -p "$backup_dir"
		run_as "$owner" chmod 700 "$backup_dir"
		if ! wp_safe "$owner" "$site" db export "$backup_dir/$name-$stamp.sql" >>"$out.log" 2>&1; then
			say "[skipped: database backup failed] $name"
			echo '{"error":"database backup failed"}' >"$out.clean.json"
			return 0
		fi
		if [ "$BACKUP" = "full" ]; then
			run_as "$owner" tar -czf "$backup_dir/$name-$stamp-files.tar.gz" -C "$(dirname "$site")" "$name" >>"$out.log" 2>&1
		else
			run_as "$owner" tar -czf "$backup_dir/$name-$stamp-files.tar.gz" -C "$(dirname "$site")" --exclude="$name/wp-content/uploads" "$name" >>"$out.log" 2>&1
		fi
	fi

	local spam_flag=""
	[ "$SPAM" = "1" ] && spam_flag="--spam"

	if wp_safe "$owner" "$site" lenora-security clean --yes --format=json $spam_flag >"$out.clean.json" 2>>"$out.log"; then
		status="cleaned"
	else
		status="error"
	fi

	# New login keys: every login cookie (also stolen ones) stops working.
	wp_safe "$owner" "$site" config shuffle-salts >>"$out.log" 2>&1

	if [ "$INSTALL" = "1" ] && [ "$status" = "cleaned" ]; then
		wp_safe "$owner" "$site" plugin install "$INSTALL_DIR/lenora-security.zip" --force --activate >>"$out.log" 2>&1
		if [ -n "$EMAIL" ]; then
			wp_safe "$owner" "$site" lenora-security lock on --email="$EMAIL" >>"$out.log" 2>&1
		else
			wp_safe "$owner" "$site" lenora-security lock on >>"$out.log" 2>&1
		fi
	fi

	say "[$status] $name"
}

case "$MODE" in
	scan|clean|switch) ;;
	__site) MODE="$SITE_MODE"; one_site "$SITE_PATH"; exit 0 ;;
	*) usage; exit 0 ;;
esac

if [ "${LENORA_TEST:-0}" != "1" ] && [ "$(id -u)" != "0" ]; then
	say "Run this as root (sudo bash $0 $MODE ...)."
	exit 1
fi

if ! command -v $WP_BIN >/dev/null 2>&1 && [ "${LENORA_TEST:-0}" != "1" ]; then
	say "WP-CLI (wp) was not found. Install it first: https://wp-cli.org/#installing"
	exit 1
fi

if [ ! -f "$HERE/cli-safe.php" ] || [ ! -d "$HERE/lenora-security" ] || [ ! -f "$HERE/lenora-security.zip" ]; then
	say "Keep this script next to the lenora-security folder and lenora-security.zip (unzip the whole package)."
	exit 1
fi

# The tool must be readable by every site's user: copy it to a shared, read-only place (unless it is already
# there; compare the real folders, not how they are written).
mkdir -p "$INSTALL_DIR"
HERE_REAL="$(cd "$HERE" && pwd -P)"
INSTALL_REAL="$(cd "$INSTALL_DIR" && pwd -P)"
if [ "$HERE_REAL" != "$INSTALL_REAL" ]; then
	rm -rf "$INSTALL_REAL/lenora-security"
	cp -r "$HERE_REAL/lenora-security" "$INSTALL_REAL/"
	cp "$HERE_REAL/lenora-security.zip" "$HERE_REAL/cli-safe.php" "$INSTALL_REAL/"
fi
chmod -R a+rX,go-w "$INSTALL_REAL" 2>/dev/null
INSTALL_DIR="$INSTALL_REAL"

# Find the sites: folders with WordPress in them.
SITES_FILE="$(mktemp)"
for dir in $SITES_GLOB; do
	[ -f "$dir/wp-includes/version.php" ] || continue
	if [ -n "$ONLY" ] && [[ "$dir" != *"$ONLY"* ]]; then
		continue
	fi
	printf '%s\n' "$dir" >>"$SITES_FILE"
done

COUNT="$(wc -l <"$SITES_FILE" | tr -d ' ')"
if [ "$COUNT" = "0" ]; then
	say "No WordPress sites found in $SITES_GLOB."
	rm -f "$SITES_FILE"
	exit 1
fi

REPORT_DIR="$HERE/reports/$(date +%Y%m%d-%H%M%S)-$MODE"
mkdir -p "$REPORT_DIR/sites"

say "Lenora Security: $MODE $COUNT WordPress sites ($JOBS at a time)."
if [ "$MODE" = "clean" ] && [ "$YES" != "1" ]; then
	say ""
	say "For each site this will: back up (backup=$BACKUP, in the site user's ~/lenora-backups),"
	say "quarantine malware, reinstall changed WordPress/plugin/theme files from WordPress.org,"
	say "delete attacker accounts and their posts$( [ "$SPAM" = "1" ] && echo ', trash spam posts'),"
	say "log everyone out$( [ "$INSTALL" = "1" ] && echo ', and install Lenora Security with Admin Lock on')."
	printf 'Type CLEAN to start: '
	read -r answer
	if [ "$answer" != "CLEAN" ]; then
		say "Nothing done."
		rm -f "$SITES_FILE"
		exit 0
	fi
fi

export WP_BIN INSTALL_DIR SPAM BACKUP INSTALL EMAIL LENORA_TEST
xargs -a "$SITES_FILE" -d '\n' -P "$JOBS" -I{} bash "${BASH_SOURCE[0]}" __site "$MODE" "$REPORT_DIR" {} | tee "$REPORT_DIR/results.txt"
rm -f "$SITES_FILE"

if [ "$MODE" = "switch" ]; then
	say ""
	say "Switched: $(grep -c '^\[switched\]' "$REPORT_DIR/results.txt")   Errors: $(grep -c '^\[error\]' "$REPORT_DIR/results.txt")"
	say "Details per site: $REPORT_DIR/sites/<site>.log"
	exit 0
fi

php "$HERE/report.php" "$REPORT_DIR" "$MODE"
say ""
say "Report: $REPORT_DIR/report.html  (and report.csv)"
