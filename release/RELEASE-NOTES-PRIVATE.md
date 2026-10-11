# Release notes, private

Every release there has been, newest first: versions, betas, and alphas, each with when and where it was built
and what changed since the release before it. A build made to try something, a dev build, has no section
here. This file is in no release. What a user reads is `release/documents/RELEASE-NOTES.md`, which has the
versions only, and the beta being built while there is one.

## 0.3.0-beta.1

2026-10-12, commit `9e26f39`, tag `v0.3.0-beta.1`. Built on the owner's Mac.
`switchboard-0.3.0-beta.1-osx-arm64.zip`, SHA-256 `ddf4752dbd7f2b554977e6d41c5f10c028bf183584abb1c08847d276c2f33e5d`.
Installed on the owner's Mac the same day, over 0.2.1.

Since 0.2.1:

- TLS between every part, with keys the installer makes on the Mac; launchd holds the two ports; the dashboard
  is at `https://switchboard.localhost:7781`, and an account trusts its certificate for that one name.
- A store of its own, `switchboard-2.db`, with UUID v7 keys. 0.2.1's tokens and audit trail are not carried
  over, and the installer deletes the old file once this release is up.
- The Machine module: this Mac's posture, read every fifteen minutes and on request.
- The leak audit, and the watch on this Mac's routes and gateway.
- The network monitor, installed switched off.
- An audit trail whose entries are linked, with a window and a cap.
- No .NET runtime needed on the Mac: the daemon and the command carry it; the installer and the web gateway
  are native. The zip went from 17 MB to 132 MB.
- The installer follows no link, runs only root's own copy of the engine, keeps the current release and the
  one before, and installs no older release over a newer one.
- The source laid out by owner: foundation, platform, modules, composition, executables.
- One release tool, `tools/release.cs`, with the version in `VERSION`.

Known when it was released: its installer still treats a beta and the version it leads to as the same place
in the order. The tag names no SHA-256, because it was made when GitHub was to build the release. Chrome
keeps its certificate warning, since it ignores a trust limited to one name. The `switchboard` command asks
for an administrator for every word but three.

## 0.2.1

2026-10-10, commit `d6b6d85`, tag `v0.2.1`. Built on the owner's Mac.
`switchboard-0.2.1-osx-arm64.zip`, SHA-256 `f1a199319ff7d43ab0f2ca4b09ddcdded81c979b06c34d5edc7af18023ba5041`.
Installed on the owner's Mac; the release every later one can be reached from with `upgrade`.

Since 0.2.0: the installer adopts a configuration whose lists start in the first column, which 0.2.0 refused,
and switches a controller setting off whole.

## 0.2.0

2026-10-10, commit `2d48ed8`, tag `v0.2.0`. Built on the owner's Mac.
`switchboard-0.2.0-osx-arm64.zip`, SHA-256 `630dfc553ad68f0e30b486124dd83ece4d458cedb76c032050e9fdb91bfb361f`.
Superseded by 0.2.1 the same day.

Since 0.1.0: a release is one zip that unpacks into five parts, and each program in it is one executable. The
commands in the documents are written out in full. `upgrade` from 0.1.0 is refused: the two lay their
programs out differently.

## 0.1.0

2026-10-10. Built on the owner's Mac; no commit and no tag, since its source was not kept.
`switchboard-0.1.0.tar.gz`, SHA-256 `9111fbd6dc27058cee5c3e55e9441308593d519a15e1817b2c7a658738a859c0`.

The first release. Not to be used: the commands in its documents cannot be run as written.
