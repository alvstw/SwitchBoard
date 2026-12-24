# SwitchBoard

SwitchBoard is a local macOS management service for teams and individuals who need controlled network routing alongside clear visibility into Mac security health. It provides a local encrypted web dashboard and a command-line interface, backed by a signed, self-contained installation with no external runtime dependencies.

## Key capabilities

- **Managed Network:** Control network routing rules, switch outbound routes, and store every configuration change as a numbered revision you can inspect or roll back at any time. Proxy credentials stay separate from day-to-day views and exports.
- **Mac security posture:** Continuously read 18 built-in macOS security protections without requiring administrator privileges, reporting clear status summaries and noting any item that could not be read.
- **Tampering detection:** Track 8 critical macOS system areas against an operator-approved baseline verified against a root-owned checkpoint so unexpected changes surface quickly.
- **Role-based access and auditability:** Separate read-only observers (`Observe`), day-to-day operators (`Operate`), and administrators (`Administer`). Every control action is recorded in a tamper-evident audit trail that can be verified on demand.
- **Safe updates and clean recovery:** Signed release feeds notify you when verified updates are available, and `switchboard upgrade` downloads and checks the release archive as your normal user before invoking the installed installer via `sudo`. Built-in safeguards protect connectivity without editing macOS firewall files, and `switchboard unseal` restores normal network access immediately even if the web service is unavailable.

## How SwitchBoard protects your Mac

- **Least privilege by design:** The dashboard, API, database, and outbound update checks run under a dedicated unprivileged service account (`_switchboard`). Only the minimal network supervisor (`switchboard-root`) runs with elevated privileges, and it never downloads files from the internet.
- **Validated changes before cutover:** Every network configuration is checked against a strict parameter allowlist and validated offline in a zero-network macOS sandbox before taking effect.
- **Local-only encrypted access:** The dashboard and API listen only on this Mac (`https://switchboard.localhost:7780`), protected by a per-Mac certificate scoped strictly to `switchboard.localhost` and single-use login links.
- **Self-contained native binaries:** Each release archive (`switchboard-<VERSION>-<RID>.zip`) is complete on its own — containing native executables for Apple silicon (`osx-arm64`) or Intel (`osx-x64`), the pinned `mihomo` network engine, the local dashboard, its signed bundle manifest, and all user guides.

## Quick start

### Online install (recommended)

Run as your normal macOS user (not with `sudo`; administrator password is requested only for the verified installer):

```sh
# Install the latest alpha release (or omit '--channel alpha' for Stable once released):
curl -fsSL https://alvstw.github.io/SwitchBoard-releases/install.sh | sh -s -- --channel alpha
```

Re-running the same command on an already-installed Mac upgrades in place, and once installed you can update directly with `switchboard upgrade`.

### Offline or manual install

1. Download the single archive for your Mac (`switchboard-<VERSION>-osx-arm64.zip` for Apple silicon or `switchboard-<VERSION>-osx-x64.zip` for Intel) and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/alvstw/SwitchBoard-releases/releases).
2. Verify integrity, unpack, and install:

```sh
grep osx-arm64 SHA256SUMS.txt | shasum -a 256 -c -
unzip -q switchboard-<VERSION>-osx-arm64.zip
sudo ./switchboard-<VERSION>-osx-arm64/bin/switchboard-installer install
```

3. Open the dashboard (sets up local browser trust automatically on first run) and check health:

```sh
switchboard ui
switchboard doctor
```

If this Mac currently runs legacy SwitchBoard 0.3.x, remove it first using [Remove legacy SwitchBoard 0.3.x](docs/LEGACY-UNINSTALL.md).

## Documentation

The same guides are also bundled inside every release `.zip` under `documents/`.

| Guide | What it covers |
| --- | --- |
| [Install SwitchBoard](docs/INSTALL.md) | One-command online install, single-file offline install, health checks, upgrades, repair, rollback, and uninstall |
| [Operate SwitchBoard](docs/OPERATING.md) | Open the dashboard, import and start network configurations, monitor Mac security health, approve tampering baselines, manage tokens and updates, and run emergency recovery |
| [Remove legacy SwitchBoard 0.3.x](docs/LEGACY-UNINSTALL.md) | Back up your existing network configuration, clear legacy 0.3.x services, and confirm your Mac is ready for 1.0 |
| [Engine configuration policy (`mihomo v1.19.35`)](docs/ENGINE-POLICY.md) | Reference list of permitted and blocked network engine settings on macOS and the security reason for each rule |
| [Third-party licenses](docs/THIRD-PARTY-LICENSES.md) | Software notices for bundled dependencies and the pinned network engine |

## Release verification and update channels

Every release provides three independent authenticity checks:

1. **Built-in release signature (`ECDSA-P384-SHA384`):** Every release archive contains a signed manifest (`manifest.json` + `manifest.sig`), and channel metadata at `https://alvstw.github.io/SwitchBoard-releases/channels/` (`stable`, `beta`, `alpha`) is independently signed. Both `install.sh` and SwitchBoard verify these automatically against the pinned public key (`sb-rel-2026-01`):

```text
-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEMJXSt7tseXwVAQMxLlNx1HCigwOiQ7XH
v2XMuMcld0lo3KXbry0pdyAHY27miMiLtSNpYTtGfd24oAg41UoWm0deOrW8eflQ
ksv4TyuhiKUxo2yC87HT5dvq9wyw3cJ3
-----END PUBLIC KEY-----
```

2. **GitHub SLSA Build Provenance Attestation:** Published release archives, `SHA256SUMS.txt`, channel manifests, and `install.sh` are attested directly by GitHub Actions in the source repository (`alvstw/SwitchBoard`), cryptographically binding each artifact's SHA-256 digest to the exact source commit and workflow run:

```sh
gh attestation verify switchboard-<VERSION>-osx-arm64.zip --repo alvstw/SwitchBoard
```

3. **GitHub Immutable Release Attestation:** Published releases are permanently frozen by GitHub Immutable Releases and include a GitHub Sigstore release attestation binding the tag and all release checksums. Security and IT teams can verify any release with the GitHub CLI:

```sh
gh release verify v<VERSION> --repo alvstw/SwitchBoard-releases
gh release verify-asset v<VERSION> switchboard-<VERSION>-osx-arm64.zip --repo alvstw/SwitchBoard-releases
```

## Platform support and status

SwitchBoard 1.0 is currently available in alpha (`v1.0.0-alpha.*`) for macOS on Apple silicon (`osx-arm64`) and Intel (`osx-x64`). Other operating systems are not supported.

## License

SwitchBoard is licensed under the [Apache License, Version 2.0](LICENSE) (see also [NOTICE](NOTICE)). Inside a release `.zip`, both files are bundled under `documents/LICENSE.md` and `documents/NOTICE.md`. Bundled third-party components, including the unmodified `mihomo` network engine (GPL-3.0, run as a separate operating system process), are covered in [Third-party licenses](docs/THIRD-PARTY-LICENSES.md).
