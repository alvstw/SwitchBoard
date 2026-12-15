# SwitchBoard

SwitchBoard is a local management service for macOS. It gives engineers a guarded control plane, a local HTTPS dashboard, and a scriptable CLI for **Managed Network** tunnelling on top of `mihomo`, together with read-only macOS security posture and tampering monitoring.

SwitchBoard ships as signed, self-contained native macOS binaries for Apple silicon (`osx-arm64`) and Intel (`osx-x64`) with a pinned `mihomo` engine and bundled dashboard. No .NET runtime or external package manager is required.

## What SwitchBoard does

- **Managed Network:** Imports existing `mihomo` YAML configurations, stores revisions as immutable numbered snapshots, isolates proxy credentials from public reads, switches exits and proxy groups, runs live macOS routing and leak audits, and monitors connectivity with configurable recovery modes (`Off`, `Watch`, `Auto`).
- **Mac security posture:** Reads 18 macOS security protections without elevated privileges or child processes, reporting exact observed states and unread reasons.
- **Tampering baseline:** Hashes 8 watched macOS system sets and pins operator-approved baselines to a root-owned anchor so drift is detected across scans.
- **Chained audit trail and scoped access:** Records every control action in a SHA-256 hash-chained audit log anchored on the root supervisor, and separates browser sessions from `Observe`, `Operate`, and `Administer` Bearer tokens.

## Security model

- **Privilege separation:** The unprivileged daemon (`_switchboard`) serves the HTTPS API and dashboard, owns the SQLite database, and performs all outbound fetches (geodata, remote providers, and signed update feeds). A minimal root supervisor (`switchboard-root`) manages only the pinned engine process, macOS routes, ephemeral session DNS, and monotonic anchors, with zero outbound downloads.
- **Closed engine configuration:** Every compiled engine revision passes a strict allowlist that strips legacy controller endpoints, forbids privileged downloads and arbitrary root file reads, and validates offline with `mihomo -t` inside a zero-network macOS Seatbelt sandbox before cutover.
- **Zero-`pf` guard and independent break-glass:** SwitchBoard never edits `pf` or `/etc/pf.conf`. Guard routes and ephemeral `SCDynamicStore` session DNS clear automatically when `switchboard-root` stops, and `switchboard unseal` talks directly to `switchboard-root` even if the daemon is down.
- **Loopback-only Name-Constrained HTTPS:** The dashboard and API bind only to `127.0.0.1:7780` and `[::1]:7780` at `https://switchboard.localhost:7780`, backed by a per-Mac local Root CA constrained to `DNS:switchboard.localhost` and single-use 30-second CLI login nonces.

## Quick start

1. Download the four files for your Mac (`switchboard-<VERSION>-<RID>.zip`, `release-manifest.json`, `release-manifest.sig`, and `SHA256SUMS.txt`) from [GitHub Releases](https://github.com/alvstw/SwitchBoard-releases/releases).
2. Verify the SHA-256 checksums before unpacking:

```sh
grep -E "(osx-arm64|release-manifest)" SHA256SUMS.txt | shasum -a 256 -c -
```

3. If this Mac runs legacy SwitchBoard 0.3.x, follow [Remove legacy SwitchBoard 0.3.x](docs/LEGACY-UNINSTALL.md) first.
4. Install SwitchBoard following [Install SwitchBoard](docs/INSTALL.md).
5. Import your configuration, open the dashboard with `switchboard ui`, and manage daily operations with [Operate SwitchBoard](docs/OPERATING.md).

## Documentation

| Guide | Purpose |
| --- | --- |
| [Remove legacy SwitchBoard 0.3.x](docs/LEGACY-UNINSTALL.md) | Back up legacy configuration, remove legacy browser trust and `local.switchboard.*` services, and confirm a clean host before installing 1.0 |
| [Install SwitchBoard](docs/INSTALL.md) | Verify signed downloads, rehearse in a sandbox, install on macOS, trust the local CA, upgrade, repair, roll back, or uninstall |
| [Operate SwitchBoard](docs/OPERATING.md) | Open the dashboard, import and manage configuration revisions, control the engine, inspect posture and tampering, manage tokens and audit logs, and run break-glass recovery |
| [Engine configuration projection (`mihomo v1.19.35`)](docs/ENGINE-PROJECTION.md) | Exact allowlist of permitted and forbidden `mihomo` parameters on macOS and the security reason for each rule |
| [Third-party licenses](docs/THIRD-PARTY-LICENSES.md) | License notices for bundled libraries and the pinned `mihomo` engine |

## Release verification and update channels

Every published release carries two independent cryptographic checks:

1. **SwitchBoard ECDSA P-384 signature:** `release-manifest.sig` and the signed channel manifests under `https://alvstw.github.io/SwitchBoard-releases/channels/` (`stable`, `beta`, `alpha`) are signed with ECDSA P-384 / SHA-384 (IEEE P1363) and verified automatically against the public key compiled into `switchboard-installer` and `switchboard-daemon`.
2. **GitHub Immutable Release Attestation:** Each published release is frozen permanently by GitHub Immutable Releases and carries a GitHub Sigstore release attestation (`in-toto/attestation/release/v0.2`) binding the tag and all five asset SHA-256 digests. Verify any release with the GitHub CLI:

```sh
gh release verify v<VERSION> --repo alvstw/SwitchBoard-releases
gh release verify-asset v<VERSION> switchboard-<VERSION>-osx-arm64.zip --repo alvstw/SwitchBoard-releases
```

## Status and platform support

SwitchBoard 1.0 is currently in alpha (`v1.0.0-alpha.*`) for macOS on Apple silicon (`osx-arm64`) and Intel (`osx-x64`). Other operating systems are not supported.
