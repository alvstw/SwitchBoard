# SwitchBoard

SwitchBoard is a local macOS management service for teams and individuals who need controlled network routing alongside clear visibility into Mac security health. It provides a local encrypted web dashboard and a command-line interface, backed by a signed, self-contained installation with no external runtime dependencies.

## Key capabilities

- **Managed Network:** Control network routing rules, switch outbound routes, and store every configuration change as a numbered revision you can inspect or roll back at any time. Proxy credentials stay separate from day-to-day views and exports.
- **Mac security posture:** Continuously read 18 built-in macOS security protections without requiring administrator privileges, reporting clear status summaries and noting any item that could not be read.
- **Tampering detection:** Track 8 critical macOS system areas against an operator-approved baseline verified against a root-owned checkpoint so unexpected changes surface quickly.
- **Role-based access and auditability:** Separate read-only observers (`Observe`), day-to-day operators (`Operate`), and administrators (`Administer`). Every control action is recorded in a tamper-evident audit trail that can be verified on demand.
- **Safe updates and clean recovery:** Signed release feeds notify you when verified updates are available. Built-in safeguards protect connectivity without editing macOS firewall files, and a dedicated break-glass command restores normal network access immediately even if the web service is unavailable.

## How SwitchBoard protects your Mac

- **Least privilege by design:** The dashboard, API, database, and outbound update checks run under a dedicated unprivileged service account (`_switchboard`). Only the minimal network supervisor (`switchboard-root`) runs with elevated privileges, and it never downloads files from the internet.
- **Validated changes before cutover:** Every network configuration is checked against a strict parameter allowlist and validated offline in a zero-network macOS sandbox before taking effect.
- **Local-only encrypted access:** The dashboard and API listen only on this Mac (`https://switchboard.localhost:7780`), protected by a per-Mac certificate scoped strictly to `switchboard.localhost` and single-use login links.
- **Self-contained native binaries:** Each release includes native executables for Apple silicon (`osx-arm64`) and Intel (`osx-x64`), the pinned `mihomo` network engine, and the local dashboard.

## Getting started

1. Download the four files for your Mac architecture (`switchboard-<VERSION>-<RID>.zip`, `release-manifest.json`, `release-manifest.sig`, and `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/alvstw/SwitchBoard-releases/releases).
2. Confirm file integrity before unpacking:

```sh
grep -E "(osx-arm64|release-manifest)" SHA256SUMS.txt | shasum -a 256 -c -
```

3. If this Mac currently runs legacy SwitchBoard 0.3.x, remove it first using [Remove legacy SwitchBoard 0.3.x](docs/LEGACY-UNINSTALL.md).
4. Install SwitchBoard using [Install SwitchBoard](docs/INSTALL.md).
5. Open the dashboard with `switchboard ui` and manage daily tasks using [Operate SwitchBoard](docs/OPERATING.md).

## Documentation

| Guide | What it covers |
| --- | --- |
| [Remove legacy SwitchBoard 0.3.x](docs/LEGACY-UNINSTALL.md) | Back up your existing network configuration, clear legacy 0.3.x services, and confirm your Mac is ready for 1.0 |
| [Install SwitchBoard](docs/INSTALL.md) | Verify downloads, run an optional no-change rehearsal, install on macOS, enable browser trust, upgrade, repair, roll back, or uninstall |
| [Operate SwitchBoard](docs/OPERATING.md) | Open the dashboard, import and manage network configurations, monitor Mac security health, manage access and audit logs, and run emergency recovery |
| [Engine configuration policy (`mihomo v1.19.35`)](docs/ENGINE-POLICY.md) | Reference list of permitted and blocked network engine settings on macOS and the security reason for each rule |
| [Third-party licenses](docs/THIRD-PARTY-LICENSES.md) | Software notices for bundled dependencies and the pinned network engine |

## Release verification and update channels

Every release provides two independent authenticity checks:

1. **Built-in release signature:** Release manifests (`release-manifest.sig`) and channel metadata at `https://alvstw.github.io/SwitchBoard-releases/channels/` (`stable`, `beta`, `alpha`) are cryptographically signed (ECDSA P-384) and verified automatically by SwitchBoard against its compiled-in public key.
2. **GitHub Immutable Release Attestation:** Published releases are permanently frozen by GitHub Immutable Releases and include a GitHub Sigstore release attestation binding the tag and all five asset checksums. Security and IT teams can verify any release with the GitHub CLI:

```sh
gh release verify v<VERSION> --repo alvstw/SwitchBoard-releases
gh release verify-asset v<VERSION> switchboard-<VERSION>-osx-arm64.zip --repo alvstw/SwitchBoard-releases
```

## Platform support and status

SwitchBoard 1.0 is currently available in alpha (`v1.0.0-alpha.*`) for macOS on Apple silicon (`osx-arm64`) and Intel (`osx-x64`). Other operating systems are not supported.
