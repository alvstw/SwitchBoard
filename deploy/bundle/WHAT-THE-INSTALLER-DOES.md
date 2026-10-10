# What the installer does

The installer is `installer/switchboard-install` in this folder. It is the only part of SwitchBoard that ever
runs as root. This page lists everything it reads, everything it changes, every program it starts, and what it
never does, so that you can decide whether to run it and check afterwards that it did what it said.

It has seven commands. Two of them change nothing at all.

| Command | Changes the machine? | In one line |
| --- | --- | --- |
| `plan` | no | Shows what `stage` would do |
| `stage` | yes, on disk only | Puts a complete installation in place without touching anything that runs |
| `cutover` | yes, what is running | Replaces your hand-started engine with the installed one, then starts the daemon and the web gateway |
| `verify` | no | Checks an installation on disk and as it runs |
| `upgrade` | yes | Installs a newer release beside the current one and restarts the daemon and the web gateway |
| `rollback` | yes | Goes back to the release that was installed before |
| `uninstall` | yes | Stops and removes the jobs; with `--purge`, everything else too |

## How it works, in general

- **Every change is a step that can tell whether it is already done.** `plan` asks each step and prints the
  answers. `stage` does only the steps that are not done yet, in order, and stops at the first that cannot be.
  Running `stage` twice changes nothing the second time. A run that was interrupted is finished by running it
  again.
- **It checks each step after doing it** and stops if the step did not take effect.
- **It talks to this machine only.** The installer itself never downloads anything and never contacts another
  computer. One thing it starts might: when the copied engine is asked to check the configuration, it may fetch
  a data file your configuration needs if there was none to copy, exactly as it would when started normally.
- **It starts other programs by their full path, with a fixed list of arguments, without a shell,** and with an
  environment that holds nothing but a standard search path. Nothing you pass to it can become a command.
- **It refuses settings that are not plain text.** A path, a name, or a port with quotes, line breaks, or shell
  characters in it stops the installation before anything is written.

## What it reads

| What | How | Why |
| --- | --- | --- |
| Which engine is running | `ps -axo pid=,comm=` and `ps -o command= -p <pid>` | To find your engine without being told |
| The file that engine was started from, and its directory | `lsof -a -p <pid> -d txt` and `-d cwd` | To copy the binary, and to find `config.yaml` |
| Your engine binary | reads the file | To install a copy of it |
| Your `config.yaml`, and the engine's state files beside it | reads the files | To install a copy; your files are not modified |
| Your running engine's settings | one request to the engine's own control port, on this machine | To compare with the installed engine after the takeover |
| Which accounts and ids exist | `dscl . -read`, `dscl . -list` | To create the two accounts without colliding |
| Who owns the directories it will install into | `stat` | To refuse a location someone else could tamper with |
| Which .NET runtimes are installed | `dotnet --list-runtimes` | The daemon needs version 10 |
| This folder | reads every file and hashes it | To install only what the manifest lists |

If your engine's control port asks for a secret, the installer reads that secret from your configuration and
uses it for that one request. It does not print it, and it does not store it anywhere.

## What `stage` does, in order

Nothing that is running is touched by any of this.

**1. Checks, before anything is written**

1. It is running as root.
2. The settings are plain text.
3. Every directory above the places it installs into is a real directory, belongs to root, and cannot be
   written by anyone else. The `dotnet` program it is about to run is held to the same rule.
4. The .NET 10 runtime and the ASP.NET Core 10 runtime are present.
5. This folder is exactly what `manifest.json` says: every listed file present with the right SHA-256, and no
   file that is not listed. A listed name that is anything but a plain relative path is refused. The one
   exception is `.DS_Store`, which Finder adds to any folder it shows; it is ignored and never installed.

**2. Accounts**

Two accounts and two groups of the same names, created through the directory service (`dscl`):

| Account | Used by | Shell | Home | Shown at login? |
| --- | --- | --- | --- | --- |
| `_switchboard` | the daemon | `/usr/bin/false` | `/var/empty` | no |
| `_switchboard_web` | the web gateway | `/usr/bin/false` | `/var/empty` | no |

Neither has a password and neither can log in. Each gets the first id between 300 and 400 that no account or
group uses. No person is added to either group. If only one of an account and its group already exists, the
installer stops instead of guessing.

**3. Directories and files**

`…` stands for `/Library/Application Support/SwitchBoard`.

| Path | Owner | Mode | What it holds |
| --- | --- | --- | --- |
| `…` | `root:wheel` | `755` | Everything below |
| `…/releases` | `root:wheel` | `755` | One directory per installed release, never modified afterwards |
| `…/engine` | `root:wheel` | `755` | The engine binary |
| `…/engine/versions` | `root:wheel` | `755` | One directory per engine binary, named after its own SHA-256 |
| `…/config` | `root:wheel` | `700` | Configuration. Root only |
| `…/config/engine` | `root:wheel` | `700` | The copy of your `config.yaml`, mode `600`. It holds your keys |
| `…/engine-home` | `root:wheel` | `700` | The engine's own state: what it remembers, its data files, its web interface files |
| `…/run` | `root:wheel` | `755` | Sockets |
| `…/run/engine` | `root:_switchboard` | `750` | The engine's control socket. Root writes here; the daemon's account may only enter |
| `…/data` | `_switchboard:_switchboard` | `700` | The daemon's database: tokens and the audit trail |
| `…/state` | `root:wheel` | `755` | What the installer recorded about this installation |
| `/Library/Logs/SwitchBoard` | `root:wheel` | `755` | Logs |
| `/Library/Logs/SwitchBoard/engine.log` | `root:admin` | `640` | The engine's output |
| `/Library/Logs/SwitchBoard/daemon.log` | `_switchboard:admin` | `640` | The daemon's output |
| `/Library/Logs/SwitchBoard/web.log` | `_switchboard_web:admin` | `640` | The web gateway's output |

Files are created with their final permissions, written under a temporary name, and moved into place, so
nothing is ever seen half written or briefly readable by the wrong account.

**4. The release**

`daemon/`, `cli/`, `web/`, and `dashboard/` from this folder are copied to `…/releases/@VERSION@`, owned by
root: the three programs and the library two of them load as runnable files (`755`), everything else readable
only (`644`). Each file is hashed again as it is copied. The directory appears under its final name only when
it is complete.

The copies are new files that the installer creates, so macOS does not treat them as downloaded, whatever it
thinks of the files in this folder. The installer does not copy itself: it stays in this folder, so keep the
folder.

**5. The engine binary**

Your engine binary is copied to `…/engine/versions/<first 16 characters of its SHA-256>/mihomo`, owned by root,
and `…/engine/current` is made a link to that directory. The engine will run from this copy, so that the file
root runs at every boot cannot be replaced by anyone but root. Your original binary is left where it is.

**6. Your configuration**

`config.yaml` is copied to `…/config/engine/config.yaml`, with one kind of change: every top-level setting
through which the file could open a control port is turned into a comment. The lines are printed as they are
switched off. `HOW-IT-WORKS.md` lists the settings and explains why. Nothing else in the file is altered, not
even spacing, and **your own file is not modified**.

Copied with it into `…/engine-home`, if they exist: `cache.db` (what the engine remembers, including which
proxies you selected), its data files (`Country.mmdb`, `geoip.metadb`, `GeoIP.dat`, `GeoSite.dat`, `ASN.mmdb`),
and the directory your configuration names as `external-ui`.

**7. The baseline**

The settings your running engine reports are saved to `…/state/baseline.json`: ports, mode, LAN sharing, log
level, and the tunnel's settings. No keys, no proxies, no rules. If the engine does not answer, staging goes on
without a baseline and says so.

**8. The engine checks the copy**

The copied engine is run once as `mihomo -t`, which only checks the copied configuration and exits. If it
rejects the configuration, staging stops here and no job definition is written.

**9. Job definitions and the command**

| File | Owner | Mode | What it is |
| --- | --- | --- | --- |
| `/Library/LaunchDaemons/local.switchboard.engine.plist` | `root:wheel` | `644` | Starts the engine at boot, as root |
| `/Library/LaunchDaemons/local.switchboard.daemon.plist` | `root:wheel` | `644` | Starts the daemon at boot, as `_switchboard` |
| `/Library/LaunchDaemons/local.switchboard.web.plist` | `root:wheel` | `644` | Starts the web gateway at boot, as `_switchboard_web` |
| `/usr/local/bin/switchboard` | `root:wheel` | `755` | A short script that runs the token commands as `_switchboard`, through `sudo` |

The job definitions are written but **not loaded**. `/Library/LaunchDaemons` and `/usr/local/bin` exist on a
normal Mac and are left as they are; they are created only if missing.

**10. The link and the record**

`…/current` is made a link to `…/releases/@VERSION@`. `…/state/install.json` notes the release, the engine binary's SHA-256, where your engine and its directory were,
and where its control port used to be.

## What `cutover` does, in order

This is the only command that interrupts your network.

| # | It does | If that fails |
| --- | --- | --- |
| 1 | Checks that staging is complete and that the copied configuration still opens no control port | Stops. Nothing has been touched |
| 2 | Sends your hand-started engine the ordinary request to stop (`kill -TERM`) and waits up to 15 seconds | Stops. Nothing else is changed |
| 3 | Copies `cache.db` again, so the engine's memory is as it was at that moment | Uses the copy from staging and says so |
| 4 | Loads the engine job: `launchctl bootstrap system …engine.plist` | Rolls back |
| 5 | Waits up to 30 seconds for the installed engine to answer on its socket | Rolls back |
| 6 | Compares the settings it reports with the baseline | Rolls back, and prints each difference |
| 7 | Connects to its proxy port | Rolls back |
| 8 | Asks the address where the control port used to be, with no secret, as any program could. Nothing may answer | Rolls back |
| 9 | Loads the daemon job and waits for it to answer | Unloads the daemon job. The engine keeps running |
| 10 | Loads the web gateway job and waits for it to serve the dashboard | Unloads the web gateway job. The engine and the daemon keep running |
| 11 | Notes the takeover in `…/state/install.json` | |

**Rolling back** means: the engine job is unloaded (`launchctl bootout`), and your old engine is started again
from its old binary and directory, exactly as recorded at staging. It runs without a terminal until the next
restart; start it your usual way when convenient.

After step 9 or 10 fails, running `cutover` again continues from there. It does not stop or restart the engine
a second time.

Two things the comparison at step 6 deliberately ignores, because they are not settings: the tunnel's device
name, which is assigned each time the engine starts, and the outbound interface while the engine picks it
itself.

## What the other commands do

**`verify`** repeats every check `stage` makes, without changing anything, then asks: are the three jobs loaded,
does the engine answer on its socket, does anything answer openly where the control port used to be, does the
daemon answer, and is the dashboard served.

**`upgrade`**, run from a newer release's folder, installs that release beside the current one, points
`…/current` at it, and restarts the daemon and then the web gateway (`launchctl kickstart -k`). If either does
not come up, it points `…/current` back and restarts both again. The engine is not touched, so the network is
not interrupted.

**`rollback`** points `…/current` at the release that was installed before and restarts the daemon and the web
gateway.

**`uninstall`** unloads the three jobs and deletes the three job definitions and `/usr/local/bin/switchboard`.
It notes in its record that the takeover is undone and discards the baseline, so that installing again later is
compared with the engine as it runs then. Everything else stays: the releases, the copied configuration, the
database with your tokens, the logs, and the accounts.

**`uninstall --purge`** then also deletes, by name: `…/current`, `…/releases`, `…/engine`, `…/config`,
`…/engine-home`, `…/run`, `…/data`, `…/state`, and the three log files; removes `…` and
`/Library/Logs/SwitchBoard` if they are then empty; and deletes both accounts and groups. It never deletes the
install location as a whole, and it deletes nothing at all from a location that holds no record of a SwitchBoard
installation.

## What it never does

- It never modifies your original `config.yaml`, your engine's directory, or your engine binary.
- It never changes your proxies, rules, DNS settings, or anything else in the configuration except the control
  port settings, and those only in its own copy.
- It never changes System Settings: no network service, DNS server, system proxy, firewall rule, or login item.
- It never edits `sudoers`, never installs a system or kernel extension, and never touches Homebrew.
- It never downloads or updates anything itself, and never contacts another machine.
- It never stores or prints the secret of your engine's control port.
- It never leaves a control port open: if anything still answers there after the takeover, it undoes the
  takeover.
- It never installs a file that is not in `manifest.json`.

## How to check what it did

```sh
sudo ./installer/switchboard-install verify          # everything, as the installer sees it
sudo diff /path/to/your/config.yaml "/Library/Application Support/SwitchBoard/config/engine/config.yaml"
sudo cat "/Library/Application Support/SwitchBoard/state/install.json"
sudo launchctl print system/local.switchboard.engine | head -20
dscl . -read /Users/_switchboard
ls -la "/Library/Application Support/SwitchBoard" /Library/Logs/SwitchBoard
```

The `diff` should show only the switched-off lines, each now beginning with
`# [switchboard: controller closed] `.
