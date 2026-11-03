# Release notes

What changed in each release, newest first, and how to move to it from the one before. The release you are
holding is the first one below.

Upgrading in place is supported from release 0.2.1 onwards: every later release can be reached from it, and
from any release after it, with `upgrade`.

## @VERSION@

**New**

- **Your Mac's own protections, on one page.** Whether system integrity protection, Gatekeeper, automatic
  updates, the sharing services, automatic login and the guest account are as they should be, and who
  administers the Mac. In the dashboard under Machine, Posture, and with `switchboard machine posture show`.
- **A leak audit.** Where the engine, as it is running now, lets traffic leave another way than your rules
  say, or lets something reach this Mac; and what it could not check. In the dashboard under Network, Leaks.
- **A watch on this Mac's routes.** It says when a network pushes routes around the tunnel, calls a public
  range its own, or when the gateway is no longer the machine it was. In the dashboard under Network, Routes.
- **A network monitor**, installed switched off. Switched to `Watch`, it says where the network is not working
  and what that would call for. It changes nothing.
- **An audit trail that shows tampering.** Every entry is linked to the one before it, and
  `switchboard platform audit verify` checks the chain. Once a day the trail is trimmed to the last year and
  to its newest 100,000 entries.

All of these only read. Nothing on your Mac, and nothing in the engine, is changed because of what they find.

**Changed**

- **The audit trail distinguishes pending and unconfirmed operations.** `Accepted` and `Uncertain` have
  their own filters, and entries show related request and operation identifiers. Engine restart through
  the API remains unavailable. `OPERATING.md` describes the reservation and submission calls.
- **Rollback keeps the current database.** Earlier audit verifiers cannot read the new encoding. Keep
  this release's verifier available when going back to beta.4; `OPERATING.md` has the steps. Restoring an
  older database instead can undo token revocations.

- **A beta is no longer installed over the version it led to.** Releases are in one order: each alpha, each
  beta, then the version itself, as in `0.3.0-beta.1`, `0.3.0-beta.2`, `0.3.0`. `upgrade` goes forward in that
  order and refuses to go back. `rollback` is as it was.
- **The dashboard and the API are served over HTTPS now.** The dashboard is at
  `https://switchboard.localhost:7781`. Run `switchboard platform dashboard trust` once in each account that
  opens it, or the browser warns about the certificate. Safari then accepts it; Chrome keeps its warning. A
  script of your own names the daemon's certificate; `OPERATING.md` shows the one line. mihomo's own web
  interface, when you open it through SwitchBoard, is still plain HTTP, on this Mac only.
- **Addresses and command words say whose they are.** `/v1/engine` is now `/v1/network/engine`,
  `/v1/admin/control-audit` is `/v1/platform/audit`, and `switchboard token …` is
  `switchboard platform access token …`. The old ones are gone. `OPERATING.md` has the full list.
- **`switchboard` asks for a password only where one is needed.** Help, the version,
  `switchboard machine posture show`, and the three words about the dashboard's certificate run as your own
  account. Every other word reads or changes what SwitchBoard keeps: it says so, then asks for an
  administrator's password, every time, and no longer rides on one `sudo` was given earlier.
- **`switchboard db migrate` is gone.** The database is brought up to date by whichever program opens it:
  the daemon when it starts, and the command before any word that needs it.
- **mihomo's own web interface can change less through SwitchBoard.** Of the engine's settings, the routing
  mode and nothing else. It can still choose a proxy in a group, close connections, and flush the engine's
  caches.
- **The installer is stricter.** It follows no symbolic link, runs the engine only as its own copy, keeps the
  current release and the one before, and never installs an older release over a newer one; `rollback` is the
  way back. A takeover that is not accepted no longer starts your old engine again: it prints the command that
  does.
- **Nothing of SwitchBoard needs a .NET runtime on the Mac any more.** Each program carries what it needs, and
  the download is larger for it, about 130 MB. The installer's option `--dotnet-root` is gone.

**Moving from 0.2.1.** Unzip this release next to the old folder. From the new folder run
`sudo ./installer/switchboard-install plan`, which shows what will be added and deleted, and then
`sudo ./installer/switchboard-install upgrade`. The engine is not restarted and the network is not
interrupted. Leave the .NET 10 runtime where it is for as long as you might go back to 0.2.1, which still
runs on it.

**Your access tokens and the audit trail are not carried over.** This release starts a new database and
deletes the old one once it is up. Issue your tokens again with `switchboard platform access token issue`. If
the upgrade does not come up, it goes back to 0.2.1 by itself and nothing is deleted. `rollback` also returns
to 0.2.1, which then starts with an empty database of its own.

From anything older than 0.2.1, remove the old release with its own installer, then install this one.

## 0.2.1

- The installer adopts a configuration whose lists start in the first column, such as rules written directly
  under `rules:`. 0.2.0 refused such a file.
- A controller setting is switched off whole. A comment in the first column inside one no longer leaves the
  rest of it behind.

**Moving from 0.2.0.** If 0.2.0 only ever ran `plan`, there is nothing to move: install this one. Otherwise
`upgrade`, as above.

## 0.2.0

- A release is a zip that unpacks into five parts, and each program in it is one executable, run directly.
- Every command in the documents is written out in full, so that it can be copied as it stands.
- `INSTALL.md` says what to do when macOS will not run a program from a release.
- The daemon watches only the controller address it is told to watch.

**Moving from 0.1.0.** `upgrade` refuses, because the two releases lay their programs out differently. Remove
0.1.0 with its own installer, then install this one. `OPERATING.md` has the steps.

## 0.1.0

The first release. Do not use it: the commands in its documents cannot be run as written.
