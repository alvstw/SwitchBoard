#!/bin/sh
set -eu

FEED_BASE="https://alvstw.github.io/SwitchBoard-releases"
DOWNLOAD_PREFIX="https://github.com/alvstw/SwitchBoard-releases/releases/download/"
INSTALL_BASE="/Library/Application Support/SwitchBoard"
PINNED_KEY_ID="sb-rel-2026-01"
PINNED_PUBLIC_KEY_PEM='-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEMJXSt7tseXwVAQMxLlNx1HCigwOiQ7XH
v2XMuMcld0lo3KXbry0pdyAHY27miMiLtSNpYTtGfd24oAg41UoWm0deOrW8eflQ
ksv4TyuhiKUxo2yC87HT5dvq9wyw3cJ3
-----END PUBLIC KEY-----'

usage() {
	/bin/cat <<'EOF'
Usage: install.sh [--channel stable|beta|alpha] [--operator USER]... [--trust-system-ca]

Downloads the latest signed SwitchBoard release archive for this Mac as your
normal user, verifies its ECDSA P-384 channel signature and SHA-256 digests,
and runs sudo switchboard-installer install (or upgrade if SwitchBoard is
already installed). --operator applies only to fresh installs; use
'sudo switchboard-installer ops add USER' on an existing installation.
EOF
}

fail() {
	printf 'switchboard install.sh: %s\n' "$1" >&2
	exit 1
}

# --- begin channel-verification ---
# SECURITY INVARIANT: INV-SIGNED-RELEASES.
# Authenticate channels/<channel>.json with the pinned NIST P-384 public key before parsing
# any download URL or digest, and reject expired channel manifests.
verify_channel_signature() {
	manifest_path="$1"
	sig_path="$2"
	expected_key_id="$3"
	pubkey_path="$4"
	scratch_dir="$5"

	sig_schema="$(/usr/bin/plutil -extract schemaVersion raw -o - "$sig_path" 2>/dev/null || true)"
	[ "$sig_schema" = "1" ] || fail "Unexpected channel signature schema version '${sig_schema}'."

	sig_alg="$(/usr/bin/plutil -extract algorithm raw -o - "$sig_path" 2>/dev/null || true)"
	[ "$sig_alg" = "ECDSA-P384-SHA384" ] || fail "Unsupported channel signature algorithm '${sig_alg}'."

	sig_key_id="$(/usr/bin/plutil -extract keyId raw -o - "$sig_path" 2>/dev/null || true)"
	[ "$sig_key_id" = "$expected_key_id" ] || fail "Untrusted channel signing key '${sig_key_id}'."

	sig_b64="$(/usr/bin/plutil -extract signatureBase64 raw -o - "$sig_path" 2>/dev/null || true)"
	[ "${#sig_b64}" -eq 128 ] || fail "Invalid channel signature encoding length."
	case "$sig_b64" in
		*[![:alnum:]+/=]*) fail "Invalid characters in channel signature." ;;
	esac

	sig_raw="${scratch_dir}/channel.sig.raw"
	sig_der="${scratch_dir}/channel.sig.der"
	printf '%s' "$sig_b64" | /usr/bin/base64 --decode > "$sig_raw" 2>/dev/null ||
		fail "Could not decode channel signature."
	sig_len="$(/usr/bin/wc -c < "$sig_raw" | /usr/bin/tr -d '[:space:]')"
	[ "$sig_len" -eq 96 ] || fail "Channel signature must decode to exactly 96 bytes."

	# Convert fixed-length 96-byte IEEE P1363 (r || s) into ASN.1 DER for /usr/bin/openssl.
	der_octal="$(/usr/bin/od -An -tu1 -v "$sig_raw" | LC_ALL=C /usr/bin/awk '
		function emit_int(start, finish,   i, k, out, len) {
			i = start
			while (i < finish && b[i] == 0) i++
			out = ""
			len = finish - i + 1
			if (b[i] >= 128) {
				out = "\\000"
				len++
			}
			for (k = i; k <= finish; k++) {
				out = out sprintf("\\%03o", b[k])
			}
			return sprintf("\\002\\%03o%s", len, out)
		}
		{
			for (f = 1; f <= NF; f++) b[++n] = $f + 0
		}
		END {
			if (n != 96) exit 1
			r = emit_int(1, 48)
			s = emit_int(49, 96)
			printf "\\060\\%03o%s%s", (length(r) + length(s)) / 4, r, s
		}')" || fail "Could not encode channel signature."
	/usr/bin/printf "$der_octal" > "$sig_der"

	/usr/bin/openssl dgst -sha384 -verify "$pubkey_path" -signature "$sig_der" "$manifest_path" >/dev/null 2>&1 ||
		fail "Channel manifest ECDSA P-384 signature verification failed."
}

verify_channel_freshness() {
	manifest_path="$1"
	now_utc="$2"

	expires_at="$(/usr/bin/plutil -extract expiresAtUtc raw -o - "$manifest_path" 2>/dev/null || true)"
	expires_core="$(printf '%s' "$expires_at" | LC_ALL=C /usr/bin/awk '
		/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|\+00:00)$/ {
			print substr($0, 1, 19)
			ok = 1
		}
		END { if (!ok) exit 1 }')" || fail "Invalid UTC expiration timestamp in channel manifest."

	if ! LC_ALL=C /usr/bin/awk -v expires="$expires_core" -v now="$now_utc" 'BEGIN { exit !(expires > now) }'; then
		fail "Signed channel manifest expired at ${expires_at}."
	fi
}
# --- end channel-verification ---

# --- begin install-action ---
detect_install_action() {
	base_dir="$1"
	current_link="${base_dir}/current"

	if [ -L "$current_link" ]; then
		if [ ! -d "$current_link" ]; then
			fail "Detected an incomplete SwitchBoard installation (${current_link} target is missing). Run 'sudo switchboard-installer repair' or 'sudo switchboard-installer uninstall'."
		fi
		printf 'upgrade\n'
		return 0
	fi

	if [ -e "$current_link" ]; then
		fail "Unexpected non-symlink entry at ${current_link}. Inspect ${base_dir} before continuing."
	fi

	printf 'install\n'
}
# --- end install-action ---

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
				""|-*) fail "Invalid operator username '$2'." ;;
			esac
			printf '%s\n' "$2" | LC_ALL=C /usr/bin/grep -Eq '^[A-Za-z0-9._-]+$' ||
				fail "Invalid operator username '$2'."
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

action="$(detect_install_action "$INSTALL_BASE")"
if [ "$action" = "upgrade" ] && [ -n "$operators" ]; then
	fail "--operator is only supported during a fresh install. To add operators to an existing installation, run: sudo switchboard-installer ops add <USER>"
fi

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
sig_url="${FEED_BASE}/channels/${channel}.sig"
channel_file="${workdir}/channel.json"
sig_file="${workdir}/channel.sig"
pubkey_file="${workdir}/signing-key.pem"

printf '%s\n' "$PINNED_PUBLIC_KEY_PEM" > "$pubkey_file"
/bin/chmod 0600 "$pubkey_file"

printf 'Fetching signed SwitchBoard %s channel metadata...\n' "$channel"
/usr/bin/curl -fsSL --proto '=https' --tlsv1.2 --max-redirs 5 --max-filesize 262144 --max-time 30 "$channel_url" -o "$channel_file" ||
	fail "Could not fetch ${channel_url}."
/usr/bin/curl -fsSL --proto '=https' --tlsv1.2 --max-redirs 5 --max-filesize 4096 --max-time 30 "$sig_url" -o "$sig_file" ||
	fail "Could not fetch ${sig_url}."

verify_channel_signature "$channel_file" "$sig_file" "$PINNED_KEY_ID" "$pubkey_file" "$workdir"
verify_channel_freshness "$channel_file" "$(/bin/date -u '+%Y-%m-%dT%H:%M:%S')"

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
set -- "$action" "$zip_path"
if [ "$trust_system_ca" -eq 1 ]; then
	set -- "$@" --trust-system-ca
fi
if [ "$action" = "install" ]; then
	if [ -n "${IFS+x}" ]; then
		old_ifs="$IFS"
		had_ifs=1
	else
		had_ifs=0
	fi
	IFS=' '
	for op in $operators; do
		set -- "$@" --operator "$op"
	done
	if [ "$had_ifs" -eq 1 ]; then
		IFS="$old_ifs"
	else
		unset IFS
	fi
fi

if [ "$action" = "upgrade" ]; then
	printf 'Existing SwitchBoard installation detected; upgrading to %s (administrator password required)...\n' "$version"
else
	printf 'Starting verified SwitchBoard %s installer (administrator password required)...\n' "$version"
fi
/usr/bin/sudo -- "$installer_bin" "$@"
