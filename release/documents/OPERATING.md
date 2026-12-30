# Operate SwitchBoard

This guide covers everyday use of SwitchBoard 1.0 after installation, from opening the local dashboard to managing network configurations, security checks, access tokens, updates, and emergency recovery.

## Roles and permissions

Everyday tasks never require `sudo`.

| Role | Who runs it | Commands |
| --- | --- | --- |
| **Desktop operator** | Any user in `_switchboard_ops` (no `sudo`) | `switchboard` (dashboard launch, network configuration, engine control, security posture, tampering approvals, tokens, audit log, break-glass recovery) |
| **Administrator** | macOS admin account (`sudo`) | `switchboard-installer` (upgrades, repairs, operator membership, update policy, engine overrides, uninstall) |

Add `--json` before any `switchboard` subcommand (for example `switchboard --json status`) when scripting or feeding output into automation tools.

## 1. Open the local dashboard and check health

The dashboard runs locally at `https://switchboard.localhost:7780`. For security, each browser sign-in uses a single-use 30-second link generated locally rather than a static password.

1. Open the dashboard in your default browser:

```sh
switchboard ui
```

On first run, if your account does not yet trust `/Library/Application Support/SwitchBoard/tls/public/ca.pem` (and `--trust-system-ca` was not used during install), `switchboard ui` automatically runs `switchboard trust-ca` (macOS prompts once for Touch ID or your login password) before opening the browser. Use `switchboard ui --no-trust` to skip automatic trust or `switchboard ui --no-open` to print the one-time login URL without opening a browser.

2. Check overall health at any time:

```sh
switchboard doctor
```

`switchboard doctor` verifies the root supervisor, daemon, local HTTPS `/health` endpoint over TLS, CA trust, tampering baseline, and update status in one command.

## 2. Import and manage your Managed Network configuration

SwitchBoard tracks every network configuration change as a numbered revision so you can review history and roll back cleanly. During import, legacy remote-controller settings are removed automatically, proxy credentials are stored separately from readable snapshots, and unsafe parameters are blocked before the engine sees them.

1. Preview an existing `mihomo` YAML configuration without changing anything:

```sh
switchboard network config import ~/switchboard-legacy-backup/config.yaml
```

Confirm that the preview reports `valid: true` and review any warnings, stripped keys, or extracted credential counts.

2. Import, validate offline in a zero-network sandbox, start the engine, live-verify, and commit Revision 1 in one step (add `--summary` if you want a custom description):

```sh
switchboard network config import ~/switchboard-legacy-backup/config.yaml --apply --start
```

Applying a revision always starts or reloads the engine and live-verifies it before committing; `--start` confirms the engine is running afterward and starts it if it is stopped.

3. Verify the active revision summary:

```sh
switchboard network config show
```

### Work with revisions

| Task | Command |
| --- | --- |
| View recent revision history | `switchboard network config revisions --limit 10` |
| Export a secret-free configuration snapshot | `switchboard network config export` |
| Validate an edited snapshot before applying | `switchboard network config validate candidate.json` |
| Apply an edited snapshot with revision locking | `switchboard network config apply candidate.json --summary "Update rules" --expected-revision 1` |
| Roll back to an earlier committed revision | `switchboard network config rollback --revision 1 --expected-revision 2` |

Once Revision 1 is running as expected, remove any temporary plaintext backup file if you no longer need it.

## 3. Control the engine and routing

Check status or start, reload, restart, and stop the network engine:

```sh
switchboard status
switchboard network engine start
switchboard network engine reload
switchboard network engine restart
switchboard network engine stop
```

`switchboard status` shows the engine state, active revision, guard state, health status, and recovery mode on a single line.

### View proxy groups and change routes

```sh
switchboard network routing groups
switchboard network routing select "<GROUP>" "<PROXY>"
switchboard network routing global show
switchboard network routing global select "<TARGET>"
```

### Check network guard, live macOS routes, and leak audit

```sh
switchboard network guard status
switchboard network routes
switchboard network leak-audit
```

### Configure automatic recovery mode

Recovery mode determines how SwitchBoard responds when connectivity checks detect sustained failures:

- `Off`: No automatic recovery actions run.
- `Watch`: SwitchBoard monitors probes and records diagnoses without taking action.
- `Auto`: SwitchBoard runs bounded automatic recovery protected by a circuit breaker.

```sh
switchboard network recovery status
switchboard network recovery mode set Watch
switchboard network recovery reset-circuit
```

## 4. Update geodata and rule or proxy providers

For least privilege, the root network engine never downloads files from the internet. Instead, the unprivileged daemon downloads or imports files against an explicit SHA-256 checksum you provide, and the supervisor validates them offline inside a zero-network sandbox before activation.

```sh
switchboard network geodata status
switchboard network geodata fetch GeoIp https://example.org/geoip.dat --sha256 <64-hex>
switchboard network geodata import CountryMmdb /path/to/Country.mmdb --sha256 <64-hex>
switchboard network providers status
switchboard network providers sync RuleProvider <NAME> https://example.org/rules.yaml --sha256 <64-hex>
```

Supported geodata kinds are `GeoIp`, `GeoSite`, `CountryMmdb`, and `AsnMmdb`. Supported provider kinds are `ProxyProvider` and `RuleProvider`.

## 5. Monitor Mac security posture and tampering baseline

### Security posture

Inspect all 18 read-only macOS security protections:

```sh
switchboard machine posture show
switchboard machine posture scan
```

### Tampering baseline approval

SwitchBoard monitors 8 sensitive macOS system sets (including launch items, administrator accounts, and DNS configuration). Approving a baseline scans this Mac, shows every watched set and the exact SHA-256 inventory digest, and pins the confirmed digest in a root-owned verification checkpoint. In the dashboard under **Mac Security**, administrators can expand each watched set to inspect its current members (identifier, fingerprint, and safe summary details) with filtering and pagination before approving.

1. Run an interactive scan and approval:

```sh
switchboard machine tampering approve
```

Review the watched sets and digest, then enter `y` to pin the baseline. For scripts or `--json` output, scan first and pass `--seen-digest` explicitly:

```sh
switchboard --json machine tampering scan
switchboard machine tampering approve --seen-digest <64-hex-observedInventoryDigest>
```

2. Verify that `anchorStatus` reports `Matched`:

```sh
switchboard machine tampering show
```

## 6. Manage API tokens, audit logs, updates, and operators

### Scoped API tokens

Issue Bearer tokens for scripts, monitoring, or automation tools. Each token grants exactly one level of access:

- `Observe`: Read-only summaries and health checks.
- `Operate`: Routine operational actions (engine start/stop/reload, route selection, guard unseal, posture scan).
- `Administer`: Full configuration, tampering, token, audit verification, and update checks.

Tokens are issued only locally over the CLI and the secret value is shown once.

```sh
switchboard platform token issue monitoring-ro --permission Observe --expires-in-days 30
switchboard platform token list
switchboard platform token revoke <TOKEN-UUID>
```

Never send both a browser session cookie and an `Authorization: Bearer` header in the same request; the API rejects mixed credentials with HTTP `400`.

### Verify the audit log

Every control change appends a hash-chained audit entry verified against a root-owned checkpoint.

```sh
switchboard platform audit show --limit 50
switchboard platform audit verify
```

Confirm `chainValid: true` and `anchorMatched: true`. In the dashboard under **Audit**, **Audit Trail** opens on the latest entries with inline action details (and folded digest metadata), and **State Transitions** defaults to state changes and refused transitions with an option to show all events. Managed Network configuration and revisions live under **Routing**. Display preferences (such as timezone), **Session & Access**, and **Release Updates** live under **Settings**.

### Manage display preferences

Display timestamps default to `Local` (system local time) and can be switched to `UTC` or any canonical IANA timezone. Storage, API payloads, CLI output, and audit digests remain strictly in UTC.

```sh
switchboard platform preferences show
switchboard platform preferences set --timezone Asia/Taipei
switchboard platform preferences set --timezone UTC
switchboard platform preferences set --timezone Local
```

### Check for and apply signed updates

Check cached status, query the signed release channel, or upgrade in one command without running the download as `root`:

```sh
switchboard platform update status
switchboard platform update check
switchboard upgrade
```

`switchboard upgrade` downloads and verifies the signed channel feed, archive SHA-256, and inner bundle manifest as your normal user (reusing a valid cached `.zip` when present), prints the version transition and checksum, hands off directly to the installed root-owned `switchboard-installer` via `sudo`, and deletes the cached archive once the upgrade succeeds. Pass `--keep-archive` to keep the `.zip`, `--download-only` to download without installing (also supports `--json`), or use `switchboard update download` when preparing an archive for a separate administrator account:

```sh
switchboard update download
sudo switchboard-installer upgrade <printed-zip-path>
```

Adjust update channel (`Stable`, `Beta`, `Alpha`) or mode (`Disabled`, `NotifyOnly`, `DownloadAndNotify`, `AutoApply`) with `sudo`:

```sh
sudo switchboard-installer update-policy show
sudo switchboard-installer update-policy set --channel Alpha --mode DownloadAndNotify
sudo switchboard-installer update-policy set --channel Stable --mode NotifyOnly
```

### Manage authorized operators and engine binaries

Grant or revoke `_switchboard_ops` membership:

```sh
sudo switchboard-installer ops list
sudo switchboard-installer ops add <user>
sudo switchboard-installer ops remove <user>
```

Pin an administrator-supplied `mihomo` binary by its lowercase SHA-256 digest, or switch back to the bundled engine:

```sh
sudo switchboard-installer engine set-binary /path/to/mihomo --sha256 <64-hex>
sudo switchboard-installer engine reset-binary
```

## 7. Emergency and break-glass recovery

If the SwitchBoard web service stops or becomes unreachable, recovery commands communicate directly with the root supervisor without depending on the daemon:

| Need | Command |
| --- | --- |
| Release the network guard and restore macOS proxy settings immediately | `switchboard unseal` |
| Inspect root supervisor state directly | `switchboard root status` |
| Stop the network engine directly | `switchboard root engine stop` |
| Restart the network engine directly | `switchboard root engine restart` |
| Roll back directly to an earlier committed configuration revision | `switchboard root config rollback --revision <N>` |

If you ever need to stop the root supervisor completely, run:

```sh
sudo launchctl bootout system/com.switchboard.root
```

When `switchboard-root` stops, macOS automatically removes its virtual guard interface, its routes, and its temporary session DNS entry. SwitchBoard never alters `/etc/pf.conf` or persistent DHCP DNS settings.
