#!/bin/sh
set -eu

FEED_BASE="https://alvstw.github.io/SwitchBoard-releases"
DOWNLOAD_PREFIX="https://github.com/alvstw/SwitchBoard-releases/releases/download/"

usage() {
	/bin/cat <<'EOF'
Usage: install.sh [--channel stable|beta|alpha] [--operator USER]... [--trust-system-ca]

Downloads the latest verified SwitchBoard release archive for this Mac as your
normal user, checks its SHA-256 digest, and runs sudo switchboard-installer install.
EOF
}

fail() {
	printf 'switchboard install.sh: %s\n' "$1" >&2
	exit 1
}

if [ "$(/usr/bin/id -u)" -eq 0 ]; then
	fail "Run this script as your normal macOS user, not with sudo. It invokes sudo only for the verified installer."
fi

if [ "$(/usr/bin/uname -s)" != "Darwin" ]; then
	fail "SwitchBoard supports macOS only."
fi

channel="stable"
trust_system_ca=0
operators=""

while [ "$#" -gt 0 ]; do
	case "$1" in
		--help|-h)
			usage
			exit 0
			;;
		--channel)
			[ "$#" -ge 2 ] || fail "Provide a value for --channel (stable, beta, or alpha)."
			channel="$(printf '%s' "$2" | /usr/bin/tr '[:upper:]' '[:lower:]')"
			case "$channel" in
				stable|beta|alpha) ;;
				*) fail "Unsupported channel '$2'. Use stable, beta, or alpha." ;;
			esac
			shift 2
			;;
		--operator)
			[ "$#" -ge 2 ] || fail "Provide a username for --operator."
			case "$2" in
				""|-*|*[![:alnum:]._-]*)
					fail "Invalid operator username '$2'."
					;;
			esac
			if [ -z "$operators" ]; then
				operators="$2"
			else
				operators="${operators} $2"
			fi
			shift 2
			;;
		--trust-system-ca)
			trust_system_ca=1
			shift
			;;
		*)
			fail "Unknown option '$1'. Run with --help for usage."
			;;
	esac
done

arch="$(/usr/bin/uname -m)"
case "$arch" in
	arm64) rid="osx-arm64" ;;
	x86_64) rid="osx-x64" ;;
	*) fail "Unsupported macOS architecture '$arch'." ;;
esac

tmp_base="${TMPDIR:-/tmp}"
tmp_base="${tmp_base%/}"
[ -n "$tmp_base" ] || tmp_base="/tmp"
workdir="$(/usr/bin/mktemp -d "${tmp_base}/switchboard-install-XXXXXX")"
/bin/chmod 0700 "$workdir"
cleanup() {
	/bin/rm -rf "$workdir"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

channel_url="${FEED_BASE}/channels/${channel}.json"
channel_file="${workdir}/channel.json"

printf 'Fetching SwitchBoard %s channel metadata...\n' "$channel"
/usr/bin/curl -fsSL --proto '=https' --tlsv1.2 --max-redirs 5 --max-filesize 262144 --max-time 30 "$channel_url" -o "$channel_file" ||
	fail "Could not fetch ${channel_url}."

schema_version="$(/usr/bin/plutil -extract schemaVersion raw -o - "$channel_file" 2>/dev/null || true)"
[ "$schema_version" = "2" ] || fail "Unexpected channel manifest schema version '${schema_version}'."

manifest_channel="$(/usr/bin/plutil -extract channel raw -o - "$channel_file" 2>/dev/null || true)"
case "${channel}:${manifest_channel}" in
	stable:1|beta:1|beta:2|alpha:1|alpha:2|alpha:3) ;;
	*) fail "Channel manifest stage '${manifest_channel}' is not eligible for channel '${channel}'." ;;
esac

version="$(/usr/bin/plutil -extract version raw -o - "$channel_file" 2>/dev/null || true)"
case "$version" in
	""|*[![:alnum:].-]*) fail "Invalid release version in channel manifest." ;;
esac

selected_idx=""
for idx in 0 1; do
	entry_rid="$(/usr/bin/plutil -extract "artifacts.${idx}.bundle.runtimeIdentifier" raw -o - "$channel_file" 2>/dev/null || true)"
	if [ "$entry_rid" = "$rid" ]; then
		selected_idx="$idx"
		break
	fi
done
[ -n "$selected_idx" ] || fail "No ${rid} release artifact found in the ${channel} channel."

zip_name="$(/usr/bin/plutil -extract "artifacts.${selected_idx}.zipFileName" raw -o - "$channel_file" 2>/dev/null || true)"
zip_sha="$(/usr/bin/plutil -extract "artifacts.${selected_idx}.zipSha256Hex" raw -o - "$channel_file" 2>/dev/null || true)"
zip_url="$(/usr/bin/plutil -extract "artifacts.${selected_idx}.downloadUrl" raw -o - "$channel_file" 2>/dev/null || true)"
installer_sha="$(/usr/bin/plutil -extract "artifacts.${selected_idx}.bundle.installerBinarySha256Hex" raw -o - "$channel_file" 2>/dev/null || true)"

expected_zip="switchboard-${version}-${rid}.zip"
expected_url="${DOWNLOAD_PREFIX}v${version}/${expected_zip}"
[ "$zip_name" = "$expected_zip" ] || fail "Unexpected archive filename '${zip_name}'."
[ "$zip_url" = "$expected_url" ] || fail "Archive download URL does not match pinned SwitchBoard release origin."

check_hex64() {
	[ "${#1}" -eq 64 ] || return 1
	case "$1" in
		*[!0-9a-f]*) return 1 ;;
	esac
	return 0
}
check_hex64 "$zip_sha" || fail "Invalid archive SHA-256 digest in channel manifest."
check_hex64 "$installer_sha" || fail "Invalid installer SHA-256 digest in channel manifest."

zip_path="${workdir}/${zip_name}"
printf 'Downloading SwitchBoard %s (%s)...\n' "$version" "$rid"
/usr/bin/curl -fsSL --proto '=https' --tlsv1.2 --max-redirs 5 --max-filesize 268435456 --max-time 600 "$zip_url" -o "$zip_path" ||
	fail "Could not download ${zip_url}."

printf '%s  %s\n' "$zip_sha" "$zip_path" | /usr/bin/shasum -a 256 -c - >/dev/null ||
	fail "Downloaded archive SHA-256 verification failed."

installer_entry="switchboard-${version}-${rid}/bin/switchboard-installer"
extract_dir="${workdir}/extract"
/bin/mkdir -m 0700 "$extract_dir"
/usr/bin/unzip -q -o "$zip_path" "$installer_entry" -d "$extract_dir" ||
	fail "Could not extract switchboard-installer from ${zip_name}."

installer_bin="${extract_dir}/${installer_entry}"
[ -f "$installer_bin" ] && [ ! -L "$installer_bin" ] || fail "Extracted switchboard-installer is missing or invalid."
printf '%s  %s\n' "$installer_sha" "$installer_bin" | /usr/bin/shasum -a 256 -c - >/dev/null ||
	fail "Extracted switchboard-installer SHA-256 verification failed."
/bin/chmod 0755 "$installer_bin"

# Build installer arguments safely without eval; switchboard-installer independently verifies
# the archive's ECDSA P-384 signature against its compiled-in public key before making changes.
set -- install "$zip_path"
if [ "$trust_system_ca" -eq 1 ]; then
	set -- "$@" --trust-system-ca
fi
OLD_IFS="${IFS:-}"
IFS=' '
for op in $operators; do
	set -- "$@" --operator "$op"
done
IFS="$OLD_IFS"

printf 'Starting verified SwitchBoard %s installer (administrator password required)...\n' "$version"
/usr/bin/sudo "$installer_bin" "$@"
