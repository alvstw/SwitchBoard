# Verified Commands

Read this when you are about to build, test, run a tool, or start a program.

## Verification & Development

- `dotnet run --file tools/check.cs`: the one command for "before saying it is done" (locked restore, zero-warning build, all unit/integration/architecture tests, formatting check, source hygiene, release notice check, and dashboard build/tests/lint/typecheck).
- `dotnet restore SwitchBoard.slnx --locked-mode`
- `dotnet build SwitchBoard.slnx --no-restore`
- `dotnet test SwitchBoard.slnx --no-restore`
- `dotnet format SwitchBoard.slnx --verify-no-changes`
- `npm ci && npm run check` in `dashboard`
- `npm run dev` in `dashboard`

## Native AOT & Offline Release Tooling (`tools/release.cs`)

Always ensure lock files remain clean (`dotnet restore SwitchBoard.slnx --locked-mode`); never run `dotnet publish` against a single RID without `--no-restore` unless lock-file updates are intended.

- `dotnet run --file tools/release.cs -- generate-dev-keypair --out-dir DIR`: creates disposable NIST P-384 `private.pem` (`0600`) and `public.pem` (SPKI) for local rehearsals.
- `dotnet run --file tools/release.cs -- stage-bundle --version VERSION --channel Stable|Beta|Alpha --oldest-upgradable VERSION --rid osx-arm64|osx-x64 --engine-binary PATH --engine-archive-sha256 HEX --out-dir DIR [--notes TEXT]`: builds all four Native AOT executables, dashboard, user docs (`README.md` + `documents/*.md`), and unsigned `manifest.json` for one RID.
- `dotnet run --file tools/release.cs -- seal-release --arm64-dir DIR --x64-dir DIR --download-url-base URL --sequence N --ttl-hours H --private-key-pem FILE --key-id ID --out-dir DIR`: validates both RID stages atomically, signs inner `manifest.json`/`manifest.sig`, packs self-contained `.zip` archives, signs `channels/<channel>.{json,sig}`, and writes `SHA256SUMS.txt`.
- `dotnet run --file tools/release.cs -- sign-bundle --bundle-dir DIR --private-key-pem FILE --key-id ID --out-zip FILE [--sequence N]`: signs a single staged bundle directory into a self-contained `.zip`.
- `dotnet run --file tools/release.cs -- verify-bundle --path ZIP_OR_DIR (--compiled-trust | --public-key-pem FILE)`: verifies a signed `.zip` or unpacked bundle directory and every binary/engine/dashboard SHA-256.
- `dotnet run --file tools/release.cs -- verify-channel --manifest FILE --signature FILE (--compiled-trust | --public-key-pem FILE) [--required-download-prefix URL]`: verifies an external channel manifest, detached signature, expiry, and download URL origin pin.

## Installed Programs & Sandbox Rehearsals

- `switchboard-installer plan [install|upgrade|repair|rollback|uninstall]`
- `switchboard-installer --sandbox-root DIR install [ZIP_OR_DIR]` / `uninstall`: zero-host-effect rehearsal inside `DIR`.
- `sudo switchboard-installer install [ZIP_OR_DIR] [--operator USER]... [--trust-system-ca]` (defaults to own bundle directory when path is omitted; auto-detects `SUDO_USER` + active console user when `--operator` is omitted).
- `sudo switchboard-installer upgrade [ZIP_OR_DIR] [--trust-system-ca] [--reset-engine-binary]` (when invoked from `/usr/local/bin/switchboard-installer` without a path, exits `2` and points to `switchboard upgrade`)
- `sudo switchboard-installer repair | rollback | uninstall`
- `switchboard doctor [--port N]`
- `switchboard ui [--no-open] [--no-trust] [--port N]`
- `switchboard upgrade [--channel Stable|Beta|Alpha] [--output DIR] [--download-only] [--keep-archive] [--trust-system-ca] [--reset-engine-binary] [--non-interactive]` (aliases: `switchboard update apply`, `switchboard platform update apply`)
- `switchboard update download [--channel Stable|Beta|Alpha] [--output DIR]`
- `switchboard network config import FILE [--apply] [--start] [--summary TEXT] [--expected-revision N]`
- `switchboard machine tampering approve [--seen-digest HEX]`
- `switchboard unseal`
