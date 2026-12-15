# Install SwitchBoard

This guide walks you through verifying and installing SwitchBoard 1.0 on macOS. It also covers upgrading, repairing, rolling back, and uninstalling.

## Before you begin

Installation takes a few minutes and requires no extra software or runtimes. If any step fails before completion, the installer automatically restores the previous state.

Two roles are used on a Mac:

- **Administrator account (`sudo`):** Runs installation, upgrades, policy changes, and operator access management.
- **Desktop user account (no `sudo`):** Runs everyday `switchboard` commands and opens the local dashboard once listed as an operator. On a single-user Mac, this can be the same account.

Check each prerequisite before starting:

| Requirement | How to verify |
| --- | --- |
| Supported Mac architecture | Run `uname -m`. `arm64` uses `osx-arm64`; `x86_64` uses `osx-x64`. |
| Administrator access | Run `sudo -v`. |
| No legacy SwitchBoard 0.3.x installation | Follow [LEGACY-UNINSTALL.md](LEGACY-UNINSTALL.md) first if `local.switchboard.*` services or an earlier `/Library/Application Support/SwitchBoard` directory exist. |
| Local port `7780` available | Run `sudo lsof -nP -iTCP:7780 -sTCP:LISTEN`. Output should be empty. |

## 1. Download and verify the release files

Download four files for your version and Mac architecture from the GitHub release page into a private folder owned only by your account:

- `switchboard-<VERSION>-<RID>.zip`
- `release-manifest.json`
- `release-manifest.sig`
- `SHA256SUMS.txt`

Create a private working directory, check every SHA-256 digest before unpacking or running any program, and extract the archive:

```sh
mkdir -m 0700 ~/switchboard-release && cd ~/switchboard-release
# Place the four downloaded files in this folder, then check their integrity:
grep -E "(<RID>|release-manifest)" SHA256SUMS.txt | shasum -a 256 -c -
unzip -q "switchboard-<VERSION>-<RID>.zip" -d unpacked
```

Confirm that the installer binary runs without `sudo`:

```sh
./unpacked/bin/switchboard-installer --version
```

The command prints `<VERSION>`.

If macOS blocks the downloaded executable with a Gatekeeper warning, clear the quarantine mark on the unpacked folder only after `shasum -a 256 -c` has reported `OK` for every file:

```sh
xattr -dr com.apple.quarantine ./unpacked
```

Never turn off macOS Gatekeeper globally.

## 2. Review the installation plan

Preview every step the installer will take without modifying your Mac:

```sh
./unpacked/bin/switchboard-installer plan install
```

Expected output lists seven steps in order:

1. `VerifySignedReleaseManifest`
2. `StageReleaseAndVerifyEngineBinary`
3. `ReconcileAccountsAndSocketDirs`
4. `ReconcileScopedTlsAndSystemTrust`
5. `BackupAndReconcileServiceJobs`
6. `VerifyRootAndDaemonTlsKey`
7. `PruneOldReleases`

By default, installation leaves the macOS System Keychain untouched so automated and remote SSH installs succeed without a desktop prompt.

## 3. Optional: Run a no-change sandbox rehearsal

You can test signature verification, file staging, local certificate creation, service configuration, and clean removal inside a private temporary folder before touching your Mac. Run this without `sudo`:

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

The rehearsal writes only inside `$SBX` and changes nothing under `/Library`, `/usr/local/bin`, Keychains, or background services.

## 4. Run the live installation

Run `switchboard-installer install` with `sudo` from your administrator account.

When `--operator` is omitted, the installer grants operator access (`_switchboard_ops`) to the administrator account running `sudo`. If day-to-day work happens in a separate standard macOS user account (for example `next`), pass `--operator` for each user who should be allowed to open the dashboard or run `switchboard`:

```sh
sudo ./unpacked/bin/switchboard-installer install \
	--source ./unpacked \
	--manifest ./release-manifest.json \
	--signature ./release-manifest.sig \
	--operator <admin-user> \
	--operator <desktop-user>
```

Optional system-wide browser trust: add `--trust-system-ca` to register the local SwitchBoard certificate (restricted strictly to `switchboard.localhost`) in `/Library/Keychains/System.keychain` for all users on this Mac. Omit `--trust-system-ca` to let each desktop user approve browser trust individually in Step 5.

What live installation sets up:

- Verifies `release-manifest.json` and `release-manifest.sig` against the public key compiled into `switchboard-installer`.
- Installs the SwitchBoard executables, pinned `mihomo` network engine, and dashboard bundle into `/Library/Application Support/SwitchBoard/releases/<VERSION>/`, and links `/usr/local/bin/switchboard` and `/usr/local/bin/switchboard-installer`.
- Creates or verifies the dedicated unprivileged service account (`_switchboard`) and operator group (`_switchboard_ops`) with least-privilege permissions.
- Configures the update channel to match the installed release (`Alpha` for `-alpha.*`, `Beta` for `-beta.*`, `Stable` for `X.Y.Z`) in `DownloadAndNotify` mode against `https://alvstw.github.io/SwitchBoard-releases`.
- Generates a per-Mac local Root CA scoped exclusively to `switchboard.localhost` and an HTTPS certificate for `https://switchboard.localhost:7780`.
- Registers and starts the background services (`com.switchboard.root` and `com.switchboard.daemon`), verifies that both respond cleanly with the expected certificate, and commits the installation record.

## 5. Enable browser trust for your desktop account

Skip this step if you installed with `--trust-system-ca`.

Sign in to your desktop user account (listed as an operator in Step 4). If that account was just added to `_switchboard_ops`, start a fresh login session so macOS applies the updated group membership. Then run without `sudo`:

```sh
switchboard trust-ca
```

This adds the public SwitchBoard certificate (`/Library/Application Support/SwitchBoard/tls/public/ca.pem`) to your user login keychain, limited to HTTPS connections to `switchboard.localhost`. macOS prompts for your login password or Touch ID to confirm.

## 6. Confirm that SwitchBoard is running

Run these read-only checks to confirm every service is healthy:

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

- `ops list` displays your authorized operator accounts.
- `update-policy show` prints `<Channel> DownloadAndNotify https://alvstw.github.io/SwitchBoard-releases`.
- Both `com.switchboard.root` and `com.switchboard.daemon` report `state = running`.
- `switchboard status` reports `Engine Stopped  active revision 0  guard Open ...`.
- `curl` returns `{"status":"ok"}`.

Continue to [OPERATING.md](OPERATING.md) to import your network configuration, open the dashboard, and approve your Mac security baseline.

## Upgrade, repair, rollback, and uninstall

### Upgrade to a newer signed release

Download and verify the new release files as in Step 1, review the upgrade plan, and apply:

```sh
./unpacked/bin/switchboard-installer plan upgrade
sudo ./unpacked/bin/switchboard-installer upgrade \
	--source ./unpacked \
	--manifest ./release-manifest.json \
	--signature ./release-manifest.sig
```

Before switching versions, the installer validates your active network configuration offline against the new engine binary inside a zero-network sandbox. If validation or health checks fail, SwitchBoard automatically restores the previous version.

### Repair permissions or service definitions

```sh
sudo switchboard-installer repair
```

### Roll back to the previous release

```sh
sudo switchboard-installer rollback
```

Rollback restores the saved release binaries, engine selection, and service jobs while keeping the signed update sequence floor intact.

### Uninstall SwitchBoard 1.0

1. In each desktop user account that ran `switchboard trust-ca`, remove the local browser trust entry while `switchboard` is still installed:

```sh
switchboard untrust-ca
```

2. From an administrator account, remove SwitchBoard:

```sh
sudo switchboard-installer uninstall
```

Uninstalling safely releases the network guard and restores any SwitchBoard-managed macOS proxy settings, stops and removes the `com.switchboard.*` background services, removes System Keychain trust if `--trust-system-ca` was used, deletes `/Library/Application Support/SwitchBoard`, and cleans up the `/usr/local/bin` links. Service accounts (`_switchboard`), operator group membership (`_switchboard_ops`), and shared macOS directories remain intact.

## Reference: Installed files and permissions

| Path | Owner and mode | Purpose |
| --- | --- | --- |
| `/Library/Application Support/SwitchBoard/releases/<VERSION>/` | `root:wheel` `0755` | Immutable release slot (`bin/`, `engine/mihomo`, `dashboard/`, `launchd/`) |
| `/Library/Application Support/SwitchBoard/current` | symlink | Active release slot |
| `/Library/Application Support/SwitchBoard/state/` | `root:_switchboard` `0750` | Release and update policy records (`0640`); private supervisor and installer state (`0600 root:wheel`) |
| `/Library/Application Support/SwitchBoard/data/` | `_switchboard:_switchboard` `0700` | Encrypted-secret and audit SQLite database (`switchboard-3.db`, `0600`) |
| `/Library/Application Support/SwitchBoard/tls/ca/` | `root:wheel` `0700` | Private Root CA key and certificate (`0600`) |
| `/Library/Application Support/SwitchBoard/tls/leaf/` | `root:_switchboard` `0750` | HTTPS leaf key and certificate |
| `/Library/Application Support/SwitchBoard/tls/public/ca.pem` | `root:wheel` `0644` | Public Root CA certificate for `switchboard trust-ca` |
| `/Library/Application Support/SwitchBoard/run/` | `root:wheel` `0755` | Local Unix sockets for internal communication |
| `/Library/Application Support/SwitchBoard/anchors/` | `root:wheel` `0700` | Root-owned verification checkpoints for the audit log and tampering baseline |
| `/Library/Application Support/SwitchBoard/engine/` | `root:wheel` `0700` | Compiled configuration revisions, active snapshot, geodata, and providers |
| `/Library/LaunchDaemons/com.switchboard.{root,daemon}.plist` | `root:wheel` `0644` | macOS system service definitions |
| `/usr/local/bin/switchboard`, `/usr/local/bin/switchboard-installer` | symlinks | Command entrypoints pointing through `current/bin/` |
