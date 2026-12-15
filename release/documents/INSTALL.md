# Install SwitchBoard

This guide installs SwitchBoard 1.0 on macOS from a signed release bundle. It also covers upgrading, repairing, rolling back, and uninstalling SwitchBoard 1.0.

## Prerequisites

Verify each requirement before you begin.

| Requirement | How to verify |
| --- | --- |
| Supported Mac architecture | Run `uname -m`. `arm64` uses `osx-arm64`; `x86_64` uses `osx-x64`. |
| Administrator account | Run `sudo -v`. |
| No legacy SwitchBoard 0.3.x installation | Follow [LEGACY-UNINSTALL.md](LEGACY-UNINSTALL.md) first if `local.switchboard.*` plists or `/Library/Application Support/SwitchBoard` exist. |
| TCP port `7780` free on loopback | Run `sudo lsof -nP -iTCP:7780 -sTCP:LISTEN`. Output should be empty. |

No .NET runtime or separate `mihomo` installation is required. Each SwitchBoard release ships four self-contained native executables, the pinned `mihomo` engine binary, and the static dashboard bundle.

## 1. Download and verify the release files

Download four files for your version and architecture from the GitHub release page into a private directory owned only by your account:

- `switchboard-<VERSION>-<RID>.zip`
- `release-manifest.json`
- `release-manifest.sig`
- `SHA256SUMS.txt`

Create a private working folder, verify every SHA-256 digest before unpacking or executing any file, and unpack the archive:

```sh
mkdir -m 0700 ~/switchboard-release && cd ~/switchboard-release
# Place the four downloaded files in this directory, then verify checksums:
grep -E "(<RID>|release-manifest)" SHA256SUMS.txt | shasum -a 256 -c -
unzip -q "switchboard-<VERSION>-<RID>.zip" -d unpacked
```

Check that the unpacked installer runs without `sudo`:

```sh
./unpacked/bin/switchboard-installer --version
```

The command prints `<VERSION>`.

If macOS blocks the executable with a Gatekeeper quarantine error, clear the quarantine attribute only after `shasum -a 256 -c` has passed:

```sh
xattr -dr com.apple.quarantine ./unpacked
```

Never disable Gatekeeper globally.

## 2. Inspect the installation plan

Preview the exact steps without changing anything on this Mac:

```sh
./unpacked/bin/switchboard-installer plan install
```

Expected output lists seven ordered steps:

1. `VerifySignedReleaseManifest`
2. `StageReleaseAndVerifyEngineBinary`
3. `ReconcileAccountsAndSocketDirs`
4. `ReconcileScopedTlsAndSystemTrust`
5. `BackupAndReconcileServiceJobs`
6. `VerifyRootAndDaemonTlsKey`
7. `PruneOldReleases`

By default, installation skips System Keychain modification so headless and SSH installs succeed without a GUI console.

## 3. Optional: Rehearse in an isolated sandbox

Before running with `sudo`, you can test manifest signature verification, file staging, TLS certificate generation, plist rendering, and clean removal inside a private temporary directory. Run this without `sudo`:

```sh
SBX=$(mktemp -d /private/tmp/sb-rehearsal-XXXXXX)
./unpacked/bin/switchboard-installer --sandbox-root "$SBX" install \
	--source ./unpacked \
	--manifest ./release-manifest.json \
	--signature ./release-manifest.sig \
	--operator "$(id -un)"
./unpacked/bin/switchboard-installer --sandbox-root "$SBX" uninstall
rm -rf "$SBX"
```

The rehearsal touches nothing under `/Library`, `/usr/local/bin`, Keychains, or `launchd`.

## 4. Run the live installation

Run `switchboard-installer install` with `sudo` from your administrator account.

When `--operator` is omitted, the installer grants `_switchboard_ops` membership to `$SUDO_USER`. If you log into the macOS desktop with a different user account (for example `next`) than your `sudo` admin account (for example `x`), pass `--operator` for every user who will run `switchboard` or open the dashboard:

```sh
sudo ./unpacked/bin/switchboard-installer install \
	--source ./unpacked \
	--manifest ./release-manifest.json \
	--signature ./release-manifest.sig \
	--operator <admin-user> \
	--operator <desktop-user>
```

Optional System Keychain trust: pass `--trust-system-ca` to trust the SwitchBoard Name-Constrained Root CA (`DNS:switchboard.localhost` only) in `/Library/Keychains/System.keychain` for all accounts on this Mac. Omit `--trust-system-ca` to keep System Keychain untouched and let each desktop user opt in individually in Step 5.

What fresh installation configures:

- Verifies `release-manifest.json` and `release-manifest.sig` against the NIST P-384 signing key compiled into `switchboard-installer`.
- Stages all binaries, the pinned `mihomo` engine, and the dashboard bundle under `/Library/Application Support/SwitchBoard/releases/<VERSION>/`, and symlinks `current`, `/usr/local/bin/switchboard`, and `/usr/local/bin/switchboard-installer`.
- Creates or verifies `_switchboard` (service account and group) and `_switchboard_ops` (operator group), and creates directory permissions with strict least privilege.
- Initializes `state/update-policy.json` to the natural channel of the installed release (`Alpha` for `-alpha.*`, `Beta` for `-beta.*`, `Stable` for `X.Y.Z`) with mode `DownloadAndNotify` and the signed release feed `https://alvstw.github.io/SwitchBoard-releases`.
- Generates a Name-Constrained local Root CA (`CA:TRUE`, `pathlen:0`, permitted `DNS:switchboard.localhost` only) and leaf certificate for `https://switchboard.localhost:7780`.
- Installs and starts `com.switchboard.root` and `com.switchboard.daemon` (socket-activated on `127.0.0.1:7780` and `[::1]:7780`), then polls Root `local.sock` and Daemon's TLS leaf public key hash before committing `state/release-state.json`.
- Rolls back automatically if any step fails before commit.

## 5. Trust the local CA in your desktop account

Skip this step if you installed with `--trust-system-ca`.

Log into your desktop macOS user account (an account listed in `_switchboard_ops`). If that account was just added to `_switchboard_ops`, start a fresh login session so macOS applies the new group membership. Then run without `sudo`:

```sh
switchboard trust-ca
```

This adds `/Library/Application Support/SwitchBoard/tls/public/ca.pem` to `~/Library/Keychains/login.keychain-db`, scoped to SSL for `switchboard.localhost`. macOS prompts for your login password or Touch ID to confirm the keychain change.

## 6. Verify the live installation

Run these read-only checks to confirm every installed component is healthy:

```sh
sudo switchboard-installer ops list
sudo switchboard-installer update-policy show
sudo launchctl print system/com.switchboard.root | grep -E 'state =|pid ='
sudo launchctl print system/com.switchboard.daemon | grep -E 'state =|pid ='
switchboard status
switchboard root status
curl -fsS --cacert "/Library/Application Support/SwitchBoard/tls/public/ca.pem" \
	https://switchboard.localhost:7780/health
```

Expected results:

- `ops list` prints your operator usernames.
- `update-policy show` prints `<Channel> DownloadAndNotify https://alvstw.github.io/SwitchBoard-releases`.
- Both `com.switchboard.root` and `com.switchboard.daemon` report `state = running` with live PIDs.
- `switchboard status` reports `Engine Stopped  active revision 0  guard Open ...`.
- `curl` returns `{"status":"ok"}`.

Next, follow [OPERATING.md](OPERATING.md) to import your Managed Network configuration, start the engine, approve your tampering baseline, and open the dashboard.

## Installed file layout

| Path | Owner and mode | Purpose |
| --- | --- | --- |
| `/Library/Application Support/SwitchBoard/releases/<VERSION>/` | `root:wheel` `0755` | Immutable release slot (`bin/`, `engine/mihomo`, `dashboard/`, `launchd/`) |
| `/Library/Application Support/SwitchBoard/current` | symlink | Active release slot |
| `/Library/Application Support/SwitchBoard/state/` | `root:_switchboard` `0750` | `release-state.json` and `update-policy.json` (`0640`); private Root and Installer records (`0600 root:wheel`) |
| `/Library/Application Support/SwitchBoard/data/` | `_switchboard:_switchboard` `0700` | SQLite database (`switchboard-3.db`, `0600`) |
| `/Library/Application Support/SwitchBoard/tls/ca/` | `root:wheel` `0700` | Private Root CA key and certificate (`0600`) |
| `/Library/Application Support/SwitchBoard/tls/leaf/` | `root:_switchboard` `0750` | Daemon HTTPS leaf key and certificate |
| `/Library/Application Support/SwitchBoard/tls/public/ca.pem` | `root:wheel` `0644` | Public Root CA certificate for `switchboard trust-ca` |
| `/Library/Application Support/SwitchBoard/run/` | `root:wheel` `0755` | Unix domain sockets (`root-daemon/daemon.sock`, `root-local/local.sock`, `daemon/control.sock`, `engine/mihomo.sock`) |
| `/Library/Application Support/SwitchBoard/anchors/` | `root:wheel` `0700` | Root-pinned monotonic audit tip and baseline digest anchors |
| `/Library/Application Support/SwitchBoard/engine/` | `root:wheel` `0700` | Compiled revisions (`revisions/`), `active.yaml`, geodata, and providers |
| `/Library/LaunchDaemons/com.switchboard.{root,daemon}.plist` | `root:wheel` `0644` | System `launchd` definitions |
| `/usr/local/bin/switchboard`, `/usr/local/bin/switchboard-installer` | symlinks | Command entrypoints pointing through `current/bin/` |

## Upgrade, repair, rollback, and uninstall

### Upgrade to a newer signed release

Download and verify the new release files as in Step 1, inspect the plan, and upgrade:

```sh
./unpacked/bin/switchboard-installer plan upgrade
sudo ./unpacked/bin/switchboard-installer upgrade \
	--source ./unpacked \
	--manifest ./release-manifest.json \
	--signature ./release-manifest.sig
```

Before cutover, `upgrade` validates your active engine configuration offline against the target engine binary inside a zero-network Seatbelt sandbox. If validation or post-cutover health checks fail, the installer restores the prior release automatically.

### Repair permissions or drifted `launchd` plists

```sh
sudo switchboard-installer repair
```

### Roll back to the previous release slot

```sh
sudo switchboard-installer rollback
```

Rollback restores the saved release binaries, engine selection, and `launchd` jobs without rewinding the signed manifest sequence floor.

### Uninstall SwitchBoard 1.0

1. In each desktop user account that ran `switchboard trust-ca`, remove the login keychain trust entry while `switchboard` is still installed:

```sh
switchboard untrust-ca
```

2. From an administrator account, run:

```sh
sudo switchboard-installer uninstall
```

`uninstall` unseals the network guard and restores any SwitchBoard-managed System Proxy settings over `local.sock`, unloads and deletes `com.switchboard.{root,daemon}.plist`, removes recorded System Keychain trust if `--trust-system-ca` was used, deletes `/Library/Application Support/SwitchBoard`, and removes the `/usr/local/bin/switchboard` and `/usr/local/bin/switchboard-installer` symlinks. Service accounts (`_switchboard`), operator group membership (`_switchboard_ops`), and shared system directories are preserved.
