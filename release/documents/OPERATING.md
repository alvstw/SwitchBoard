# Operate SwitchBoard

This guide covers day-to-day operation of SwitchBoard 1.0 after installation.

All `switchboard` commands run as any user in the `_switchboard_ops` group without `sudo`. Add `--json` before a subcommand (for example `switchboard --json status`) for machine-readable output. Only `switchboard-installer` commands require `sudo`.

## System overview

SwitchBoard runs two background services at boot:

- **`switchboard-root` (runs as `root`):** Supervises the pinned `mihomo` engine, compiles and validates configuration inside a zero-network Seatbelt sandbox, manages the Guard tunnel, split routes, ephemeral session DNS, and System Proxy journal, and holds monotonic audit and tampering anchors.
- **`switchboard-daemon` (runs as `_switchboard`):** Serves the HTTPS API and dashboard at `https://switchboard.localhost:7780` on `127.0.0.1` and `[::1]`, owns the SQLite database (`cfg_secrets`, revisions, access tokens, and chained audit log), and fetches signed update manifests, geodata, and remote providers.

## 1. Open the dashboard

The dashboard is served at `https://switchboard.localhost:7780`. Browser access uses a single-use 30-second login nonce issued over the local Unix socket, never a reusable URL or embedded secret.

1. Make sure your desktop account trusts the local CA (if you installed without `--trust-system-ca`):

```sh
switchboard trust-ca
```

2. Open the dashboard in your default browser:

```sh
switchboard ui
```

To print the one-time login URL without launching a browser, run `switchboard ui --no-open`. The browser exchanges the fragment nonce for an `HttpOnly`, `Secure`, `SameSite=Strict` `__Host-sb_session` cookie and an in-memory CSRF token.

## 2. Import and apply your Managed Network configuration

SwitchBoard owns the engine configuration through immutable, numbered revisions. Legacy controller parameters (`external-controller`, `secret`, `external-controller-unix`, `external-ui`) are stripped automatically, proxy credentials are extracted into isolated secret storage, and unsafe parameters such as `tproxy-port` or `redir-port` are refused.

1. Preview a legacy `mihomo` YAML file without changing anything:

```sh
switchboard network config import ~/switchboard-legacy-backup/config.yaml
```

Review the output for `valid: true`, stripped keys, extracted secret count, and any warnings or errors.

2. Import, compile, validate offline inside Seatbelt, and commit Revision 1:

```sh
switchboard network config import ~/switchboard-legacy-backup/config.yaml \
	--apply \
	--summary "Initial import"
```

3. Confirm the active revision:

```sh
switchboard network config show
```

### Manage revisions afterwards

| Task | Command |
| --- | --- |
| List recent revisions | `switchboard network config revisions --limit 10` |
| Export redacted canonical JSON (contains no secret values) | `switchboard network config export` |
| Validate a candidate canonical JSON file | `switchboard network config validate candidate.json` |
| Apply a candidate canonical JSON file with optimistic locking | `switchboard network config apply candidate.json --summary "Update rules" --expected-revision 1` |
| Roll back to an earlier committed revision | `switchboard network config rollback --revision 1 --expected-revision 2` |

After you confirm Revision 1 is committed and running, shred or remove your temporary plaintext backup file if you no longer need it.

## 3. Control the engine and Managed Network

Start, reload, restart, or stop the engine:

```sh
switchboard status
switchboard network engine start
switchboard network engine reload
switchboard network engine restart
switchboard network engine stop
```

`switchboard status` prints the engine phase, active revision, guard phase, health phase, and recovery mode on one line.

### Inspect routing groups and switch exits

```sh
switchboard network routing groups
switchboard network routing select "<GROUP>" "<PROXY>"
```

### Check the network guard, live macOS routes, and leak audit

```sh
switchboard network guard status
switchboard network routes
switchboard network leak-audit
```

### Configure automatic recovery mode

Recovery mode controls how the network monitor reacts to sustained faults:

- `Off`: Monitor does not run recovery actions.
- `Watch`: Monitor observes probes and records diagnoses without taking action.
- `Auto`: Monitor executes bounded automatic recovery with a circuit breaker.

```sh
switchboard network recovery status
switchboard network recovery mode set Watch
switchboard network recovery reset-circuit
```

## 4. Manage geodata and remote providers

SwitchBoard never allows `mihomo` or `switchboard-root` to download files from the internet. All geodata and provider updates are fetched by unprivileged `switchboard-daemon` or imported from a local file with an explicit SHA-256 digest pin, then verified offline inside a zero-network Seatbelt sandbox before atomic promotion.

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

Read all 18 macOS security protections (read-only, zero elevated privileges):

```sh
switchboard machine posture show
switchboard machine posture scan
```

### Tampering baseline (Root-pinned anchor)

SwitchBoard hashes 8 watched macOS system sets (such as launch items, administrators, and name resolution). Approving a baseline requires an operator to confirm the exact SHA-256 digest from a fresh scan; the CLI then pins that digest directly in `switchboard-root` over `local.sock`.

1. Run a fresh scan and read `observedInventoryDigest`:

```sh
switchboard --json machine tampering scan
```

2. Approve and pin the digest you inspected:

```sh
switchboard machine tampering approve --seen-digest <64-hex-observedInventoryDigest>
```

3. Confirm `anchorStatus` is `Matched`:

```sh
switchboard machine tampering show
```

## 6. Access tokens, audit log, and updates

### Automation bearer tokens

Access tokens authenticate HTTPS API clients using `Authorization: Bearer <TOKEN>`. Tokens are issued only over `control.sock`, never over HTTPS. Each token has one permission level: `Observe`, `Operate`, or `Administer`. The plaintext secret is printed once at issuance and cannot be recovered later.

```sh
switchboard platform token issue scripts-ro --permission Observe --expires-in-days 30
switchboard platform token list
switchboard platform token revoke <TOKEN-UUID>
```

Do not mix a browser session cookie and a Bearer header in the same HTTP request; the daemon rejects mixed authentication with HTTP `400`.

### Chained audit trail

Every mutating action writes a SHA-256 hash-chained audit entry whose tip is anchored monotonically on `switchboard-root`.

```sh
switchboard platform audit show --limit 50
switchboard platform audit verify
```

`platform audit verify` streams the full chain and confirms `chainValid: true` and `anchorMatched: true`.

### Signed updates and policy

Inspect the cached update status or run a live signature-verified check against the signed channel feed:

```sh
switchboard platform update status
switchboard platform update check
```

Change the update channel, mode, or feed URL with `sudo switchboard-installer`:

```sh
sudo switchboard-installer update-policy show
sudo switchboard-installer update-policy set --channel Alpha --mode DownloadAndNotify
sudo switchboard-installer update-policy set --channel Stable --mode NotifyOnly
```

Supported channels are `Stable`, `Beta`, and `Alpha`. Supported modes are `Disabled`, `NotifyOnly`, `DownloadAndNotify`, and `AutoApply`.

### Operators and engine binary overrides

Add or remove `_switchboard_ops` members:

```sh
sudo switchboard-installer ops list
sudo switchboard-installer ops add <user>
sudo switchboard-installer ops remove <user>
```

Pin a custom `mihomo` binary with an explicit lowercase SHA-256 digest, or return to the bundled engine:

```sh
sudo switchboard-installer engine set-binary /path/to/mihomo --sha256 <64-hex>
sudo switchboard-installer engine reset-binary
```

## 7. Emergency and break-glass recovery

If `switchboard-daemon` stops or becomes unresponsive, direct recovery commands communicate with `switchboard-root` over `local.sock` without touching the daemon:

| Situation | Command |
| --- | --- |
| Release the Guard tunnel and restore System Proxy immediately | `switchboard unseal` |
| Inspect Root supervisor state directly | `switchboard root status` |
| Stop the engine directly | `switchboard root engine stop` |
| Restart the engine directly | `switchboard root engine restart` |
| Roll back to a known-good config revision directly | `switchboard root config rollback --revision <N>` |

If `switchboard-root` itself must be stopped completely, run:

```sh
sudo launchctl bootout system/com.switchboard.root
```

When `switchboard-root` exits, macOS automatically drops the Guard `utun` interface, its routes, and the ephemeral session DNS resolver. SwitchBoard never modifies `pf` or `/etc/pf.conf`.
