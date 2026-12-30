# SwitchBoard

SwitchBoard is a local VPN and proxy tunnel manager for macOS with leak checks, routing rules, and Mac security monitoring. It provides a local encrypted dashboard and an operator CLI, distributed as signed Native AOT binaries for Apple silicon (`osx-arm64`) and Intel (`osx-x64`).

SwitchBoard 1.0 is in alpha (`v1.0.0-alpha.*`) and supports macOS only.

## Capabilities

- **Managed Network.** Import, validate, and apply `mihomo` (`v1.19.35`) configurations as numbered revisions with rollback. Every candidate configuration is checked against a strict parameter allowlist in a zero-network sandbox before cutover, and proxy credentials stay separate from readable snapshots and exports.
- **Mac security posture.** Read 18 built-in macOS security protections without administrator privileges. Each check reports its status and flags items that could not be read.
- **Tampering detection.** Track 8 macOS system areas against an operator-approved baseline anchored by a root-owned checkpoint.
- **Access control and audit trail.** Separate `Observe`, `Operate`, and `Administer` permissions. Every control action is appended to a tamper-evident hash-chained audit trail.
- **Signed updates and emergency recovery.** Verify signed release channels before upgrading with `switchboard upgrade`, and restore direct network access with `switchboard unseal` even when the daemon is unavailable.

## Install

Run as your normal macOS user, not with `sudo`. The installer requests your administrator password only after verifying the signed release feed and archive checksums.

```sh
curl -fsSL https://alvstw.github.io/SwitchBoard-releases/install.sh | sh -s -- --channel alpha
```

After installing, open the local dashboard at `https://switchboard.localhost:7780` and verify service health.

```sh
switchboard ui
switchboard doctor
```

For single-archive offline installs, dry-run sandbox rehearsals, upgrades, rollback, and uninstall, see [release/documents/INSTALL.md](release/documents/INSTALL.md) and [GitHub Releases](https://github.com/alvstw/SwitchBoard-releases/releases).

## Architecture

SwitchBoard separates unprivileged daily operations from root network supervision across four Native AOT executables built on .NET 11 with zero third-party NuGet dependencies in `src/`.

| Executable | Account | Role |
| --- | --- | --- |
| `switchboard-daemon` | `_switchboard` | Local HTTPS API, dashboard host, SQLite store, posture and tampering readers, network monitor, and signed update checks |
| `switchboard` | Desktop operator | Thin unprivileged CLI for daily operations and `switchboard upgrade` |
| `switchboard-root` | `root` | Minimal network supervisor for the `mihomo` engine, tunnel lifecycle, and root baseline checkpoint |
| `switchboard-installer` | `root` | Signed bundle verification, install, upgrade, repair, rollback, uninstall, and `--sandbox-root` dry runs |

### Repository layout

| Path | Contents |
| --- | --- |
| `src/foundation/` | Shared kernel, transport, and release verification types |
| `src/platform/` | Access control, tamper-evident audit trail, and SQLite persistence |
| `src/modules/Network/` | Managed Network domain, `mihomo` adapters, and macOS network readers |
| `src/modules/Machine/` | macOS security posture and tampering readers |
| `src/composition/` | Dependency wiring for the unprivileged daemon |
| `src/executables/` | Unprivileged executables (`SwitchBoard.Daemon`, `SwitchBoard.Cli`) |
| `src/executables-rootful/` | Rootful executables and macOS root adapter (`SwitchBoard.Root`, `SwitchBoard.Root.MacOS`, `SwitchBoard.Installer`) |
| `dashboard/` | React 19, TypeScript, and Vite dashboard ([dashboard/README.md](dashboard/README.md)) |
| `tests/` | Architecture, unit, persistence, daemon, CLI, root, and installer test suites |
| `tools/` | Verification script (`tools/check.cs`) and offline release bundler and verifier (`tools/release.cs`) |
| `release/` | Shipped user guides (`release/documents/`) and bootstrap script (`release/install.sh`) |

## Build and test from source

Building requires macOS, .NET SDK `11.0.101` (pinned in [global.json](global.json)), and Node `26.8.2` (pinned in [dashboard/.node-version](dashboard/.node-version)).

Run the full verification suite from the repository root:

```sh
dotnet run --file tools/check.cs
```

`tools/check.cs` runs locked package restore, zero-warning build, all .NET test suites, formatting checks, source hygiene checks, license notice checks, and the dashboard build, lint, typecheck, and tests. Warnings are errors across .NET, NuGet audit, TypeScript, ESLint, and Vite.

## Documentation

User guides ship inside every release archive and live in `release/documents/`:

| Guide | Covers |
| --- | --- |
| [Install](release/documents/INSTALL.md) | Online and offline install, sandbox dry runs, upgrades, rollback, and uninstall |
| [Operate](release/documents/OPERATING.md) | Dashboard login, configuration revisions, engine control, Mac security checks, tokens, updates, and `switchboard unseal` |
| [Engine policy](release/documents/ENGINE-POLICY.md) | Permitted and blocked `mihomo v1.19.35` settings on macOS |
| [Legacy 0.3.x removal](release/documents/LEGACY-UNINSTALL.md) | Backing up configuration and removing legacy 0.3.x services before installing 1.0 |
| [Third-party licenses](release/documents/THIRD-PARTY-LICENSES.md) | Notices for bundled dependencies and `mihomo` |

Signed release archives, channel manifests, the pinned `ECDSA-P384-SHA384` public key, and SLSA and Immutable Release verification commands are published in [release/documents/README.md](release/documents/README.md) and [alvstw/SwitchBoard-releases](https://github.com/alvstw/SwitchBoard-releases).

## License

SwitchBoard is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) and [release/documents/THIRD-PARTY-LICENSES.md](release/documents/THIRD-PARTY-LICENSES.md) for third-party notices, including the unmodified `mihomo` engine (GPL-3.0, run as a separate process).
