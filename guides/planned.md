# Designed, Not Built

Read this when your work comes near something that is designed or planned in `local/design/` and not yet implemented or not yet verified on a live installed Mac.

What is listed here is not in the running system today. Do not describe it as existing, and do not build workarounds around it. When an item is built and verified, move its rules into the guide of its kind and remove its entry here.

- **In-app self-update download, approval, and detached cutover (`ADR-012`, `ADR-016`, `local/design/release-spec.md`):**
  - Signed channel discovery (`switchboard platform update {status,check}`, `GET /v1/platform/update/status`, `POST /v1/platform/update/check`), offline `DetachedUpdaterVerifier`, and `LaunchdJobRenderer.RenderDetachedUpdaterPlist` (`com.switchboard.updater`) exist today.
  - Still deferred past initial alpha (`POST /v1/platform/update/apply` returns `404`): unprivileged bounded archive download in Daemon (hard cap `256 MiB`, matching `ReleaseManifest.MaxArchiveDownloadBytes`), the explicit `DownloadAndNotify` approval protocol (intended to require direct local-operator approval over `local.sock` so neither HTTPS nor a compromised Daemon can authorize root cutover), live Root handoff and observation of `com.switchboard.updater`, and the proposed `UpdateFsm`.
  - Until built, users upgrade via `switchboard upgrade` (which downloads and verifies unprivileged, then hands off to the root-owned `switchboard-installer`).

- **Audited macOS-safe `mihomo v1.19.35` Bucket C parameters (`guides/engine-projection.md` Section 3):**
  - Additional upstream `mihomo` fields audited safe on macOS (such as `lan-allowed-ips`/`lan-disallowed-ips`, `hosts`, `nameserver-policy`, `dialer-proxy`, `tolerance`, `recvmsgx`, `udp-timeout`, `find-process-mode`, `DOMAIN-WILDCARD`, `PROCESS-PATH`) remain deliberately rejected by `MihomoConfigVerifier` to preserve strict 1:1 compiler/whitelist parity until modeled in `NetworkConfiguration` and projected by `MihomoConfigCompiler`.

- **Binary `.mrs` rule providers (`ADR-017`, `guides/engine-projection.md`):**
  - Suspended for alpha because upstream `mihomo v1.19.35`'s `mrs_reader.go` decompresses Zstandard and allocates from embedded lengths without an allocation bound. Only closed-validated `.yaml` and `.txt` rule providers are admitted until a zero-NuGet bounded Zstd + MRS structural verifier is implemented in `SwitchBoard.Network.Mihomo`.

- **Post-alpha `Machine` expansions (`local/design/machine.md`):**
  - All 18 Posture readers and all 8 Tampering readers plus deterministic Root baseline anchoring exist today.
  - Still unbuilt: comparing macOS and XProtect versions against an external currency feed, and an inventory of listening processes on this Mac. If added later, both remain strictly read-only with zero automatic remediation.

- **Optional Telemetry store (`local/design/telemetry.md`):**
  - Not built (and separate from the chained audit trail and bounded FSM transition log). If ever added, it must enforce a mandatory size cap, retention period, and rolling window that cannot be disabled, and must never sample or absorb audit entries.

- **Live root macOS & CI release proofs (implemented in code, not yet observed live):**
  - Headless `login admin` `sudo switchboard-installer install --source ... --operator <user>` proving `launchd` dual-loopback socket handover (`127.0.0.1:7780` + `[::1]:7780`), live `0750`/`0640`/`0600` ownership, and clean `uninstall`.
  - Per-user `switchboard trust-ca` / `untrust-ca` against a desktop user's `~/Library/Keychains/login.keychain-db` and browser HTTPS access to `https://switchboard.localhost:7780` under active `GuardTunnel`.
  - Live root `switchboard-root` + `mihomo v1.19.35` two-`utun` (`utunG` + `utunM`) startup, `/(k+1)` split-route attachment, hot reload, crash failover back to `utunG`, user-exclusion physical routing, live `SCPreferences` SystemProxy cutover/rollback, and daemon-down `switchboard unseal`.
  - First dual-RID (`osx-arm64` + `osx-x64`) signed GitHub Actions release on `macos-26` to `alvstw/SwitchBoard-releases` with `COMPANION_RELEASES_TOKEN`. (`actions/attest-build-provenance` is deferred until `alvstw/SwitchBoard` is public or hosted under a GitHub Enterprise Cloud organization, because GitHub rejects Artifact Attestations on personal private repositories.)
