# Install SwitchBoard

This guide covers installing, verifying, upgrading, repairing, rolling back, and uninstalling SwitchBoard 1.0 on macOS. Installation requires no extra runtimes, and any failure before completion automatically restores the previous state.

## Prerequisites

- **macOS** on Apple silicon (`arm64` / `osx-arm64`) or Intel (`x86_64` / `osx-x64`).
- **Administrator access** (`sudo`) for installation and upgrades. Everyday `switchboard` commands run without `sudo`.
- **No legacy SwitchBoard 0.3.x services:** If `local.switchboard.*` services exist on this Mac, remove them first with [LEGACY-UNINSTALL.md](LEGACY-UNINSTALL.md).
- **Local port `7780` free** on `127.0.0.1` and `[::1]`.

## Option 1: Online install (one command)

Run as your normal macOS user (not with `sudo`). The script detects your Mac architecture, verifies the `ECDSA-P384-SHA384` signature and expiration of the channel feed against its pinned `sb-rel-2026-01` public key, checks the release archive and installer SHA-256 digests, and invokes `sudo` only for the verified installer:

```sh
# Current alpha channel (omit '--channel alpha' for Stable once released):
curl -fsSL https://alvstw.github.io/SwitchBoard-releases/install.sh | sh -s -- --channel alpha
```

Pass `--operator <user>` (repeatable) if you want to specify operator accounts explicitly during a fresh install, or `--trust-system-ca` to trust the local dashboard certificate for all accounts on this Mac. When `--operator` is omitted, SwitchBoard automatically authorizes both your `sudo` user and the active macOS desktop user. Re-running `install.sh` on an already-installed Mac automatically runs `upgrade` instead of `install` (and refuses `--operator`; use `sudo switchboard-installer ops add <user>` after installing).

## Option 2: Offline or manual install (single archive)

Every release archive (`switchboard-<VERSION>-<RID>.zip`) is self-contained: it carries the four SwitchBoard executables, the pinned `mihomo` engine, the dashboard, its signed manifest (`manifest.json` + `manifest.sig`), and the user guides under `documents/`.

1. Download `switchboard-<VERSION>-<RID>.zip` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/alvstw/SwitchBoard-releases/releases).
2. Verify the archive checksum (and optionally its GitHub SLSA build provenance and immutable release attestation) and unpack it:

```sh
grep <RID> SHA256SUMS.txt | shasum -a 256 -c -
# Optional (requires GitHub CLI): verify build provenance from alvstw/SwitchBoard and immutable release freeze
gh attestation verify switchboard-<VERSION>-<RID>.zip --repo alvstw/SwitchBoard
gh release verify-asset v<VERSION> switchboard-<VERSION>-<RID>.zip --repo alvstw/SwitchBoard-releases
unzip -q switchboard-<VERSION>-<RID>.zip
```

If macOS attached a browser quarantine mark, clear it only after `shasum -a 256 -c` prints `OK`:

```sh
xattr -dr com.apple.quarantine ./switchboard-<VERSION>-<RID>
```

3. Install (with zero path flags — the installer reads its own verified bundle directory automatically):

```sh
sudo ./switchboard-<VERSION>-<RID>/bin/switchboard-installer install
```

You can also pass a signed `.zip` archive directly to `install` or `upgrade`, for example:

```sh
sudo ./switchboard-<VERSION>-<RID>/bin/switchboard-installer install ./switchboard-<VERSION>-<RID>.zip
```

> **Preview or dry-run without changing this Mac:** Run `./switchboard-<VERSION>-<RID>/bin/switchboard-installer plan install` to list every step, or test full verification and staging in an isolated temporary folder without `sudo`:
>
> ```sh
> SBX=$(mktemp -d /private/tmp/sb-rehearsal-XXXXXX)
> ./switchboard-<VERSION>-<RID>/bin/switchboard-installer --sandbox-root "$SBX" install ./switchboard-<VERSION>-<RID>.zip
> ./switchboard-<VERSION>-<RID>/bin/switchboard-installer --sandbox-root "$SBX" uninstall
> rm -rf "$SBX"
> ```

## First run and verification

When installation finishes, it prints the installed version, verified services, and authorized operator accounts. If your desktop account was newly added to `_switchboard_ops`, start a fresh terminal or login session so macOS applies the group change, then run without `sudo`:

```sh
switchboard ui
switchboard doctor
```

- `switchboard ui` checks whether your account already trusts the local `switchboard.localhost` certificate. If not, it runs `switchboard trust-ca` automatically (macOS prompts once for Touch ID or your login password) and opens the dashboard at `https://switchboard.localhost:7780`. Pass `--no-trust` to skip automatic trust setup or `--no-open` to print the one-time login URL only.
- `switchboard doctor` checks the root supervisor, daemon, local HTTPS `/health` over TLS, CA trust, tampering baseline, and update status in a single command.

Continue to [OPERATING.md](OPERATING.md) to import your network configuration and approve your Mac security baseline.

## Upgrade, repair, rollback, and uninstall

### Upgrade

Run `switchboard upgrade` as your normal macOS user (not with `sudo`). It downloads and verifies the latest signed release archive for your subscribed update channel (or reuses an already verified cached archive), shows the version transition and checksum, invokes macOS authentication for the already-installed root-owned `switchboard-installer`, and cleans up the archive after a successful upgrade:

```sh
switchboard upgrade
```

Useful options: `--channel Stable|Beta|Alpha`, `--output DIR`, `--keep-archive`, `--download-only`, `--trust-system-ca`, `--reset-engine-binary`, and `--non-interactive`.

To upgrade from a non-admin desktop account or apply a downloaded archive manually, run:

```sh
switchboard update download
sudo switchboard-installer upgrade <printed-zip-path>
```

Running bare `sudo switchboard-installer upgrade` without a path does not download updates; run `switchboard upgrade` as your normal user, or pass a verified `.zip` path explicitly.

Re-running the online `install.sh` command above detects the existing installation, verifies the new archive, and runs the new release's `switchboard-installer` directly in upgrade mode (it refuses `--operator`; add operators after install with `sudo switchboard-installer ops add <user>`).

> **Upgrading from `1.0.0-alpha.9` through `1.0.0-alpha.12`:** The `switchboard-installer` bundled in `1.0.0-alpha.9` and `1.0.0-alpha.10` fails live release pruning and hashing with `Release file shrank while hashing`, and `1.0.0-alpha.9` through `1.0.0-alpha.12` refuse upgrades after a Mac reboot with a release directory identity mismatch. Upgrade to `1.0.0-alpha.13` or later either by re-running the online `install.sh` command above or by unpacking the new archive and running its bundled installer directly:
>
> ```sh
> sudo ./switchboard-<VERSION>-<RID>/bin/switchboard-installer upgrade ./switchboard-<VERSION>-<RID>.zip
> ```
>
> Once `1.0.0-alpha.13` or later is installed, use `switchboard upgrade` for future releases.

Before cutover, the installer verifies the archive's signature against its compiled-in key and validates your active network configuration offline against the new engine inside a zero-network sandbox. If validation or health checks fail, SwitchBoard automatically restores the previous version.

### Repair or roll back

```sh
sudo switchboard-installer repair
sudo switchboard-installer rollback
```

`repair` reconciles permissions, local certificates, and service definitions without touching your configuration or data. `rollback` restores the previous release slot, engine selection, and service jobs while keeping the signed update sequence floor intact.

### Uninstall

1. In each desktop user account that trusted the local CA, remove the user keychain entry while `switchboard` is still installed:

```sh
switchboard untrust-ca
```

2. Remove SwitchBoard from an administrator account:

```sh
sudo switchboard-installer uninstall
```

Uninstalling safely releases the network guard and restores SwitchBoard-managed macOS proxy settings, stops and removes `com.switchboard.root` and `com.switchboard.daemon`, removes System Keychain trust if `--trust-system-ca` was used, deletes `/Library/Application Support/SwitchBoard`, and removes `/usr/local/bin/switchboard` and `/usr/local/bin/switchboard-installer`. Service accounts (`_switchboard`), operator group membership (`_switchboard_ops`), and shared system directories remain intact.

## Reference: Installed files and permissions

| Path | Owner and mode | Purpose |
| --- | --- | --- |
| `/Library/Application Support/SwitchBoard/releases/<VERSION>/` | `root:wheel` `0755` | Immutable release slot (`bin/`, `engine/mihomo`, `dashboard/`, `launchd/`) |
| `/Library/Application Support/SwitchBoard/current` | symlink | Active release slot |
| `/Library/Application Support/SwitchBoard/state/` | `root:_switchboard` `0750` | Release and update policy records (`0640`); private supervisor and installer state (`0600 root:wheel`) |
| `/Library/Application Support/SwitchBoard/data/` | `_switchboard:_switchboard` `0700` | Encrypted-secret and audit SQLite database (`switchboard-3.db`, `0600`) |
| `/Library/Application Support/SwitchBoard/tls/ca/` | `root:wheel` `0700` | Private Root CA key and certificate (`0600`) |
| `/Library/Application Support/SwitchBoard/tls/leaf/` | `root:_switchboard` `0750` | HTTPS leaf key and certificate |
| `/Library/Application Support/SwitchBoard/tls/public/ca.pem` | `root:wheel` `0644` | Public Root CA certificate for `switchboard ui` / `switchboard trust-ca` |
| `/Library/Application Support/SwitchBoard/run/` | `root:wheel` `0755` | Local Unix sockets for internal communication |
| `/Library/Application Support/SwitchBoard/anchors/` | `root:wheel` `0700` | Root-owned verification checkpoints for the audit log and tampering baseline |
| `/Library/Application Support/SwitchBoard/engine/` | `root:wheel` `0700` | Compiled configuration revisions, active snapshot, geodata, and providers |
| `/Library/LaunchDaemons/com.switchboard.{root,daemon}.plist` | `root:wheel` `0644` | macOS system service definitions |
| `/usr/local/bin/switchboard`, `/usr/local/bin/switchboard-installer` | symlinks | Command entrypoints pointing through `current/bin/` |
