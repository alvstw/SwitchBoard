# What the installer does

The installer is `installer/switchboard-install` in this folder. It is the only part of SwitchBoard that ever
runs as root. This page lists everything it reads, everything it changes, every program it starts, and what it
never does, so that you can decide whether to run it and check afterwards that it did what it said.

It has seven commands. `plan` and `verify` change nothing of the installation, but run the copied engine's own
check of the configuration; that can fetch a data file the configuration names if it is missing.

| Command | Changes the machine? | In one line |
| --- | --- | --- |
| `plan` | only the engine check above | Shows what `stage` would do |
| `stage` | yes, on disk only | Puts a complete installation in place without touching anything that runs |
| `cutover` | yes, what is running | Replaces your hand-started engine with the installed one, then starts the daemon and the web gateway |
| `verify` | only the engine check above | Checks an installation on disk and as it runs |
| `upgrade` | yes | Installs a newer release beside the current one and restarts the daemon and the web gateway. Never an older one. Run with the release that is installed, it renews a certificate that is about to run out |
| `rollback` | yes | Goes back to the release that was installed before, with the job definitions it was started with, and to nothing older |
| `uninstall` | yes | Stops and removes the jobs; with `--purge`, everything else too |

## How it works, in general

- **Every change is a step that can tell whether it is already done.** `plan` asks each step and prints the
  answers. `stage` does only the steps that are not done yet, in order, and stops at the first that cannot be.
  Running `stage` twice changes nothing the second time. A run that was interrupted is finished by running it
  again.
- **It checks each step after doing it** and stops if the step did not take effect.
- **It asks the controller only on this Mac.** It uses a loopback address or one that this Mac's interfaces
  hold at that moment; a wildcard means loopback, and any other address stops staging before anything is
  written or sent while adopting a configuration. The installer itself downloads nothing. When the copied
  engine checks the configuration, it may fetch a data file your configuration needs if there was none to
  copy, exactly as it would when started normally.
- **It starts other programs by their full path, with a fixed list of arguments, without a shell,** and with an
  environment that holds nothing but a standard search path. Nothing you pass to it can become a command.
- **It waits for every program it starts.** Nothing it starts keeps running: what runs after the installer has
  ended was started by launchd, from a job definition.
- **The engine it runs, and has launchd run, is its own copy, and nothing else.** Never the file your engine
  was found in. The copy is hashed when it is made and hashed again before it is run.
- **It makes two keys on this Mac, and they never leave it.** One for the daemon and one for the web gateway,
  each with a certificate. No key is in a release, in the installer's record, or in anything it prints.
- **It takes a program for up only by its key.** Whether the daemon or the web gateway is up is asked over TLS
  on this Mac's loopback, and the answer counts only from whoever holds the key of the certificate the
  installer made for that program. A name, the Mac's trust settings, and a date decide nothing. Something
  else that took the port, answering in plain HTTP or with a key of its own, is not the program, and is sent
  no request.
- **It never reads or changes anyone's trust settings.** Whether an account trusts the dashboard's
  certificate is that account's own business, done by that account with `switchboard platform dashboard trust`.
  Safari then accepts it; Chrome keeps its warning because it does not read a trust limited to one name.
- **It refuses settings that are not plain text.** A path, a name, or a port with quotes, line breaks, or shell
  characters in it stops the installation before anything is written.

## What it reads

| What | How | Why |
| --- | --- | --- |
| Which engine is running, and as which account | `ps -axo pid=,uid=,ruid=,user=,comm=` and `ps -o command= -p <pid>` | To find your engine without being told |
| The file that engine was started from, and its directory | `lsof -a -p <pid> -d txt` and `-d cwd` | To copy the binary, and to find `config.yaml` |
| Your engine binary | reads the file | To install a copy of it |
| Your `config.yaml`, and the engine's state files beside it | reads the files | To install a copy; your files are not modified |
| Your running engine's settings | one request to the engine's own control port, on this machine | To compare with the installed engine after the takeover |
| Which accounts and ids exist | `dscl . -read`, `dscl . -list` | To create the two accounts without colliding |
| Who owns the directories it will install into | `stat` | To refuse a location someone else could tamper with |
| This folder | reads every file and hashes it | To install only what the manifest lists |
| Whether a process still runs as one of the two accounts | `id -u` and `ps -axo pid=,uid=,ruid=` | A refused purge keeps the remaining data, configuration, releases, logs, and accounts |
| The two certificates it made, and their keys | reads the files | To see that each is still what it made, and to hold a program to its key |
| The end of `daemon.log` or `web.log`, when that program did not come up | `tail -c 4096` | To show the last of what the program said. At most 12 lines are shown, each cut at 300 characters |

If your engine's control port asks for a secret, the installer reads that secret from your configuration and
uses it for that one request. The original line is kept as a comment in the copied configuration, readable
only by root; the secret is never shown or logged.

**Which engine it adopts.** Any account can start a program called `mihomo`, so a name proves nothing. Without
being told, the installer adopts only an engine that root started and that runs as root, which is what
`sudo mihomo` gives you. A process of that name that another account runs is named, with its account, and is
neither adopted nor stopped. If that is the engine you mean, say so with `--engine-binary` and `--engine-home`.

**How it reads your engine's files.** They are in a place that an account other than root can write, and
whoever can write there can put a link in the way. So the installer follows no symbolic link there, neither in
a file nor in any directory on the way to it, from `/` down: a path through `/tmp` or `/var` is such a path,
and has to be named as `/private/tmp` or `/private/var`. It copies only a regular file that has one name: not
a link, not a second name for another file, not a pipe. It opens a file first and examines what it has open,
so nothing can be swapped between the look and the copy. What it will not copy, it names. For the engine
binary, the configuration, and the engine's data files it then stops, before anything is written. For a file
of the web interface it says so, leaves that file out, and goes on, because the engine runs without it. It
reads no file larger than 256 MB, no `config.yaml` larger than 16 MB, and from the web interface's directory
no more than 5,000 files and directories, 256 MB in all, 16 directories deep.

## What `stage` does, in order

Nothing that is running is touched by any of this.

**1. Checks, before anything is written**

1. It is running as root.
2. The settings are plain text.
3. Every directory above the places it installs into is a real directory, belongs to root, and cannot be
   written by anyone else.
4. This folder is exactly what `manifest.json` says: every listed file present with the right SHA-256, and no
   file that is not listed. A listed name that is anything but a plain relative path is refused. The one
   exception is `.DS_Store`, which Finder adds to any folder it shows; it is ignored and never installed.
5. This release is not older than the one installed. An installation does not go backwards, by any command:
   an older release is one whose faults are known. The way back is `rollback`. A release whose name is not a
   version cannot be placed in the order, and is not installed over another.
6. If a configuration is being adopted, `external-controller` names loopback or an address one of this Mac's
   interfaces holds; a wildcard means loopback. Any other address is refused before anything is written or sent.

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
| `…/releases` | `root:wheel` | `755` | The current release and the one before, each in a directory of its own that is never modified |
| `…/engine` | `root:wheel` | `755` | The engine binary |
| `…/engine/versions` | `root:wheel` | `755` | One directory per engine binary, named after its own SHA-256 |
| `…/config` | `root:wheel` | `700` | Configuration. Root only |
| `…/config/engine` | `root:wheel` | `700` | The copy of your `config.yaml`, mode `600`. It holds your keys |
| `…/engine-home` | `root:wheel` | `700` | The engine's own state: what it remembers, its data files, its web interface files |
| `…/run` | `root:wheel` | `755` | Sockets, and what a program needs only while it runs |
| `…/run/engine` | `root:_switchboard` | `750` | The engine's control socket. Root writes here; the daemon's account may only enter |
| `…/run/daemon` | `root:_switchboard` | `750` | Root writes here; the daemon's account may only enter |
| `…/run/daemon/scratch` | `_switchboard:_switchboard` | `700` | Where macOS keeps the daemon's key while the daemon runs. The daemon empties it at every start |
| `…/run/web` | `root:_switchboard_web` | `750` | Root writes here; the web gateway's account may only enter |
| `…/run/web/scratch` | `_switchboard_web:_switchboard_web` | `700` | The same for the web gateway |
| `…/data` | `_switchboard:_switchboard` | `700` | The daemon's database, `switchboard-2.db`: tokens and the audit trail |
| `…/state` | `root:wheel` | `755` | What the installer recorded about this installation |
| `…/identity` | `root:wheel` | `755` | The two certificates. Step 9 |
| `…/identity/daemon` | `root:_switchboard` | `750` | The daemon's key. Root writes here; only the daemon's account may enter |
| `…/identity/web` | `root:_switchboard_web` | `750` | The web gateway's key. Root writes here; only the web gateway's account may enter |
| `/Library/Logs/SwitchBoard` | `root:wheel` | `755` | Logs |
| `/Library/Logs/SwitchBoard/engine.log` | `root:admin` | `640` | The engine's output |
| `/Library/Logs/SwitchBoard/daemon.log` | `_switchboard:admin` | `640` | What the daemon says before it can write its own log |
| `/Library/Logs/SwitchBoard/web.log` | `_switchboard_web:admin` | `640` | What the web gateway says before it can write its own log |
| `/Library/Logs/SwitchBoard/daemon` | `_switchboard:admin` | `750` | The daemon's own log. The daemon rolls it and caps its size |
| `/Library/Logs/SwitchBoard/web` | `_switchboard_web:admin` | `750` | The web gateway's own log, likewise |

Files are written under a temporary name and moved into place, so nothing is ever seen half written. A file
is created for its owner alone, is then given its owner and group, and only after that the permissions it
keeps, so it is at no moment readable by an account that may not read it when it is done. It is created only
where nothing is, so it is never written through a link.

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

The file is read once, and what is written is what was hashed: if it changes between the plan and the copy,
nothing is installed. The SHA-256 is recorded. From then on the copy is hashed again every time the installer
checks the installation, and before the installer runs it or has it started. A copy that no longer has that
hash is reported, and is not run.

**6. Your configuration**

`config.yaml` is copied to `…/config/engine/config.yaml`, with one kind of change: every top-level setting
through which the file could open a control port is turned into a comment. The lines are printed as they are
switched off. `HOW-IT-WORKS.md` lists the settings and explains why. Nothing else in the file is altered, not
even spacing, and **your own file is not modified**.

Copied with it into `…/engine-home`, if they exist: its data files (`Country.mmdb`, `geoip.metadb`, `GeoIP.dat`,
`GeoSite.dat`, `ASN.mmdb`) and the directory named by `external-ui`, only if it is a relative path inside the
engine's home with no empty, `.` or `..` part. For a full path or one that leaves that home, put the files
under the home and name them by a plain relative path before staging. `cache.db`, which is
what the engine remembers, including which proxies you selected, is held by your engine for as long as it
runs. `stage` says so and leaves it; `cutover` copies it once your engine has stopped.

`config.yaml` is written last. If anything beside it is something the installer will not copy, the step stops
with nothing adopted, and the next run starts it again.

**7. The baseline**

The settings your running engine reports are saved to `…/state/baseline.json`: ports, mode, LAN sharing, log
level, and the tunnel's settings. No keys, no proxies, no rules. If the engine does not answer, staging goes on
without a baseline and says so.

**8. The engine checks the copy**

The copied engine is run as `mihomo -t`, which checks the copied configuration and exits. If it rejects the
configuration, staging stops here and no job definition is written.

**9. Two keys and their certificates**

The daemon and the web gateway each serve over TLS, each with a key of its own. The installer makes both here,
on this Mac: an ECDSA P-256 key, and a certificate that the key signs for itself. A certificate of this kind
cannot sign another certificate, its key may sign a TLS handshake and do nothing else, and it is for a server
and nothing else.

| File | Owner | Mode | What it is |
| --- | --- | --- | --- |
| `…/identity/daemon.crt` | `root:wheel` | `644` | The daemon's certificate, for `localhost`, `127.0.0.1`, and `::1`. Anyone may read it: it is what a script or the web gateway binds to |
| `…/identity/daemon/daemon.key` | `root:_switchboard` | `640` | The daemon's key. The daemon's account reads it and cannot replace it |
| `…/identity/dashboard.crt` | `root:wheel` | `644` | The web gateway's certificate, for `switchboard.localhost` and no other name, for one year |
| `…/identity/web/dashboard.key` | `root:_switchboard_web` | `640` | The web gateway's key. The web gateway's account reads it and cannot replace it |
| `…/identity/dashboard.previous.crt` | `root:wheel` | `644` | Only after a renewal: the certificate that was replaced, without its key |

The two accounts are in different groups, so neither program can read the other's key, and no person's account
can read either.

`stage` makes a key where there is none. It makes one again, with its certificate, only when what is there is
not as it was made: a key without its certificate or the other way round, a certificate that does not belong
to its key or that says more than the lines above, or a key that an account it is not for could have read. It
says why. Staging again otherwise makes nothing. The old key is gone in the same step: no key outlives its
certificate.

**No account trusts the dashboard's certificate until that account says so.** When the installer has made it,
it prints the command, which each person who opens the dashboard runs as themselves, without `sudo`:
`switchboard platform dashboard trust`. The installer does not run it and changes nobody's trust settings.

**10. Job definitions and the command**

| File | Owner | Mode | What it is |
| --- | --- | --- | --- |
| `/Library/LaunchDaemons/local.switchboard.engine.plist` | `root:wheel` | `644` | Starts the engine at boot, as root |
| `/Library/LaunchDaemons/local.switchboard.daemon.plist` | `root:wheel` | `644` | Starts the daemon at boot, as `_switchboard` |
| `/Library/LaunchDaemons/local.switchboard.web.plist` | `root:wheel` | `644` | Starts the web gateway at boot, as `_switchboard_web` |
| `/usr/local/bin/switchboard` | `root:wheel` | `755` | A short script that runs basic words, including posture, as whoever typed them without a store, and words that need the installed store as `_switchboard` through `sudo -k`, saying why before asking for a password |

The job definitions are written but **not loaded**. `/Library/LaunchDaemons` and `/usr/local/bin` exist on a
normal Mac and are left as they are; they are created only if missing.

The daemon's and the web gateway's definitions each declare two listening sockets, on `127.0.0.1` and on `::1`
and on nothing else, at that program's port. launchd makes them when the job is loaded, keeps them, and hands
them to the program, so nothing else can take the port while the job is loaded, whatever the program is
doing. The two addresses are written in the definition itself; no option changes them. Each definition also
tells its program where its key, its certificate, its `scratch` directory, and its log directory are, and the
web gateway where the daemon's certificate is. The web gateway is not told where the daemon's key is.

If another release is installed, the three job definitions and the command as they are now are first copied
to `…/state/definitions/<that release>`, so that `rollback` can put them back.

**11. The link and the record**

`…/current` is made a link to `…/releases/@VERSION@`. `…/state/install.json` notes the release, the engine binary's SHA-256, where your engine and its directory were,
and where its control port used to be.

**12. Releases that are no longer used**

Every release but the current one and the one before is deleted: `rollback` goes back one release, and to
nothing older. `plan` names each directory before it is deleted. Only a directory the installer itself made is
deleted: one directly in `…/releases`, owned by root, whose own `manifest.json` names it. Anything else found
there is left as it is, and a link is never followed. The job definitions kept for a release go with it.

## What `cutover` does, in order

`cutover` interrupts your network, and so does `uninstall` after the takeover, until you start your old engine.

| # | It does | If that fails |
| --- | --- | --- |
| 1 | Checks that staging is complete, that the copied configuration still opens no control port, and that the copied engine binary still has the SHA-256 recorded at staging | Stops. Nothing has been touched |
| 2 | Sends your hand-started engine the ordinary request to stop (`kill -TERM`) and waits up to 15 seconds. A process of that name that another account runs is stopped only if its directory is the one you named; otherwise it is named and left alone | Stops. Nothing else is changed |
| 3 | Copies `cache.db`, so the engine's memory is as it was at that moment. A link in its place is not followed | Says so. The installed engine then starts without what yours remembered, and each group goes back to its first proxy |
| 4 | Loads the engine job: `launchctl bootstrap system …engine.plist` | Undoes the takeover |
| 5 | Waits up to 30 seconds for the installed engine to answer on its socket | Undoes the takeover |
| 6 | Compares the settings it reports with the baseline | Undoes the takeover, and prints each difference |
| 7 | Connects to its proxy port | Undoes the takeover |
| 8 | Asks the address where the control port used to be, with no secret, as any program could. Nothing may answer | Undoes the takeover |
| 9 | Loads the daemon job and waits for `https://127.0.0.1:7780/health` to answer, from the key of `…/identity/daemon.crt` | Unloads the daemon job, and says what it saw. The engine keeps running |
| 10 | Loads the web gateway job and waits for it to serve the dashboard under `switchboard.localhost` at `127.0.0.1:7781`, from the key of `…/identity/dashboard.crt`, and to reach the daemon | Unloads the web gateway job, and says what it saw. The engine and the daemon keep running |
| 11 | Notes the takeover in `…/state/install.json` | |

**Undoing the takeover** means: the engine job is unloaded (`launchctl bootout`), and nothing is started in its
place. **The installer does not start your old engine again.** That engine is a file, on a configuration, that
an account other than root can write, and root runs the engine only as its own copy; that copy, on the copied
configuration, is what has just been turned down. So the Mac is left with no engine running, and the installer
says exactly that: which jobs are loaded, that your engine was stopped and not started, that what was staged is
unchanged, and the command that starts your engine as before, for example
`sudo /path/to/mihomo -d "/path/to/its/directory"`. Run it and the network is as it was. Until you do, nothing
on this Mac goes through the engine. Once the cause is fixed, run `cutover` again.

After step 9 or 10 fails, running `cutover` again continues from there. It does not stop or restart the engine
a second time.

**What it says when a program does not come up**, at steps 9 and 10 and after `upgrade`: the check it made,
the certificate whose key it held the answer to, with that key, what it saw last, for example that nothing
accepts a connection on the port or that what answers there presented another key, and the last lines of
`daemon.log` or `web.log`.

Two things the comparison at step 6 deliberately ignores, because they are not settings: the tunnel's device
name, which is assigned each time the engine starts, and the outbound interface while the engine picks it
itself.

## What the other commands do

**`verify`** repeats every check `stage` makes, without changing the installation, then asks: are the three
jobs loaded, does the engine answer on its socket, does anything answer openly where the control port used to be, does the
daemon answer, and is the dashboard served. The last two are asked as in steps 9 and 10 of `cutover`, by key.
Among the checks it repeats, it hashes the installed engine binary again and compares it with the SHA-256
recorded at staging. A difference is a failed check, and the changed file is not run to check anything else.

It also repeats step 9 of `stage`: every directory and file of the two keys and certificates is there with the
owner and mode listed, each certificate says no more than it may, and each belongs to its key. Anything else
is a failed check. A certificate that runs out within 30 days, or has run out, is not: `verify` prints `warn`
with the date, passes, and names the command that renews it, which is `upgrade` run from the folder of the
release that is installed. A store an earlier release left in `…/data` is a `warn` as well, with the same
command, which deletes it.

**`upgrade`**, run from a newer release's folder, installs that release beside the current one, points
`…/current` at it, makes the daemon's key and certificate again, and starts the daemon and then the web gateway
on the new release. If either does not come up, it says what it saw and goes back as `rollback` does. The
engine is not touched, so the network is not interrupted. It refuses a release older than the one installed,
says so, and changes nothing. It deletes the releases that are then neither the current one nor the one
before, as step 12 of `stage` says. If installing the new release does not finish, `…/current` is pointed back
at the release that is running, the job definitions that release is started with are put back, nothing is
restarted, and the same command starts again from the beginning.

- **The store of an earlier release is deleted, once this release is up.** This release keeps its tokens and
  its audit trail in `…/data/switchboard-2.db`, which the daemon makes, and does not read the store an earlier
  release kept. When both programs have come up, and not before, `upgrade` deletes `…/data/switchboard.db`
  and the files SQLite keeps beside it, `-wal`, `-shm`, and `-journal`: those four names and nothing else. It
  says so, and prints the command that issues tokens again. `plan` says it first, and `cutover` does the same
  when it finishes on a Mac where an earlier release was uninstalled and its store left. An upgrade that does
  not come up goes back, and the earlier release still has its store. Each name is deleted as itself: a link
  under one of them is removed and what it names is not touched, and a directory is left and said.

- **The daemon's key is made again with every release.** Nothing but SwitchBoard's own programs and your
  scripts bind to it, and both programs are started on the new one. A script that holds the daemon by the
  pin of its key needs the new pin; one that names the file `…/identity/daemon.crt` needs nothing.
- **The dashboard's key is not.** An account may have trusted its certificate. It is made again only when the
  certificate runs out within 30 days, or has; the installer then says so, keeps the old certificate, without
  its key, as `…/identity/dashboard.previous.crt`, and prints the command that trusts the new one.
- **How a program is started again.** When this release's job definition for it is the one already in place,
  the job is restarted (`launchctl kickstart -k`), and launchd goes on holding its port all the while. When
  the definition changed, the job is unloaded and loaded again (`launchctl bootout`, then `bootstrap`),
  because launchd reads a definition, and makes the sockets it holds, only when a job is loaded.
- **Run from the folder of the release that is already installed**, `upgrade` installs nothing. It renews a
  certificate that is about to run out, and loads again the job of a program that does not answer with the
  key on disk. Otherwise it restarts nothing.

**`rollback`** points `…/current` at the release that was installed before, puts back the job definitions and
the command that release was started with, from `…/state/definitions`, and starts the daemon and the web
gateway again: it loads again every job the upgrade unloaded, from its earlier definition, and unloads and
loads a job that is still loaded and whose definition changed; the other loaded jobs are restarted. It says
if launchd cannot start a job on the earlier release. What the release it leaves was started with is kept in turn, so `rollback` again goes forward. It goes back one release.
Nothing older is kept to go back to, and a release whose job definitions were not kept is not gone back to.
The keys and certificates are left as they are. A release from before them does not look at them, and when
you upgrade again the dashboard is served with the certificate an account may already trust. Such a release
also keeps a store of its own, which was deleted when the release gone back from came up: it starts an empty
one, and its tokens are issued again. The store of the release gone back from is left for coming back.

**`uninstall`** unloads the three jobs and deletes the three job definitions and `/usr/local/bin/switchboard`.
It notes in its record that the takeover is undone and discards the baseline, so that installing again later is
compared with the engine as it runs then. Everything else stays: the releases, the copied configuration, the
database with your tokens, the keys and certificates, the logs, and the accounts.

**`uninstall --purge`** then also deletes, by name: `…/current`, `…/releases`, `…/engine`, `…/config`,
`…/engine-home`, `…/run`, `…/identity`, `…/data`, `…/state`, the three log files, and the two log directories;
removes `…` and `/Library/Logs/SwitchBoard` if they are then empty; and deletes both accounts and groups. It
never deletes the install location as a whole. If no installation record is there, it stops after removing
the jobs, their definitions, and the command, and keeps everything else.

**An account that trusted the dashboard's certificate still trusts it after `uninstall`**, with or without
`--purge`. The installer says so before it removes anything, and `plan` says it too. It does not read or
change anyone's trust settings. Each account that ran `switchboard platform dashboard trust` runs
`switchboard platform dashboard untrust` first, as itself, while the command is still installed. What is left
otherwise is a trust for the one name `switchboard.localhost`, which nothing else on a Mac serves.

After unloading the three jobs and removing their definitions and the command, the purge waits up to 15
seconds for every process of the two accounts to end. If one still runs, or the processes cannot be listed, it
stops and keeps the remaining data, configuration, releases, keys and certificates, logs, and both accounts;
stop what still runs and run it again. The deletion itself follows no link and never leaves the directory it
was asked to delete: a link it meets is removed, and what the link names is
not touched.

## What it never does

- It never modifies your original `config.yaml`, your engine's directory, or your engine binary.
- It never changes your proxies, rules, DNS settings, or anything else in the configuration except the control
  port settings, and those only in its own copy.
- It never changes System Settings: no network service, DNS server, system proxy, firewall rule, or login item.
- It never edits `sudoers`, never installs a system or kernel extension, and never touches Homebrew.
- It never downloads or updates anything itself, and never contacts another machine.
- It never shows or logs the secret of your engine's control port; the commented line stays in the copied
  configuration, root's alone.
- It never leaves a control port open: if anything still answers there after the takeover, it undoes the
  takeover.
- It never installs a file that is not in `manifest.json`.
- It never follows a symbolic link in the place your engine keeps its files, and never copies a file from
  there that has a second name.
- It never adopts or stops a process for being called `mihomo`. It has to run as root, or be named by you.
- It never runs your engine from the file it was found in, and never starts a program that keeps running.
- It never installs a release older than the one installed.
- It never deletes through a link, and never while a process of the account that owns the directory runs.
- It never reads or changes any account's trust settings, and never touches a keychain.
- It never puts a key in a release, in its record, or in what it prints, and never keeps a key once its
  certificate is replaced.
- It never writes a key that is, even for a moment, readable by an account that may not read it.
- It never takes whatever answers on a port for the daemon or the web gateway. It has to hold the key.
- It never declares a listening socket on any address but `127.0.0.1` and `::1`.

## How to check what it did

```sh
sudo ./installer/switchboard-install verify          # everything, as the installer sees it
sudo diff /path/to/your/config.yaml "/Library/Application Support/SwitchBoard/config/engine/config.yaml"
sudo cat "/Library/Application Support/SwitchBoard/state/install.json"
sudo launchctl print system/local.switchboard.engine | head -20
dscl . -read /Users/_switchboard
ls -la "/Library/Application Support/SwitchBoard" /Library/Logs/SwitchBoard
sudo ls -la "/Library/Application Support/SwitchBoard/identity" "/Library/Application Support/SwitchBoard/identity/daemon" "/Library/Application Support/SwitchBoard/identity/web"
openssl x509 -in "/Library/Application Support/SwitchBoard/identity/dashboard.crt" -noout -text
plutil -p /Library/LaunchDaemons/local.switchboard.daemon.plist
```

The `diff` should show only the switched-off lines, each now beginning with
`# [switchboard: controller closed] `. The certificate's text should name `switchboard.localhost` and nothing
else, say `CA:FALSE`, and allow `Digital Signature` and `TLS Web Server Authentication` only.
