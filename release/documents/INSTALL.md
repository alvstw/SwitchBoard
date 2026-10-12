# Installing SwitchBoard @VERSION@

Installing has four steps: `plan`, `stage`, `cutover`, `verify`. Only `cutover` touches anything that is
running. It interrupts your network for a few seconds.

`WHAT-THE-INSTALLER-DOES.md` lists every change each step makes. The installer's other commands, `upgrade`,
`rollback`, and `uninstall`, are described where they are needed and in `OPERATING.md`.

Everything here is done from an **administrator account**, in Terminal, **inside the unzipped release folder,
`@RELEASE@`**. Every command is written out in full so that it can be copied as it stands.

## Before you start

| You need | How to check |
| --- | --- |
| A Mac of the kind the release is for | `uname -m` says `arm64` for `osx-arm64`, `x86_64` for `osx-x64` |
| The engine running the way it normally does | `ps -axo pid=,comm= \| grep mihomo` shows one line |
| Its configuration named `config.yaml`, in the directory the engine was started with (`-d`) | look in that directory |
| Ports 7780 and 7781 free | `lsof -nP -iTCP:7780 -iTCP:7781 -sTCP:LISTEN` prints nothing |
| An administrator account | `sudo -v` accepts your password |

Two more things, both about being able to go back:

- **Leave the engine's directory and the way you start it exactly as they are.** Nothing in them is changed.
  They are how you return to today's setup.
- **Be on the network you normally use.** The installer compares the engine before and after.

## 0. Check the zip, unpack it, and make sure macOS will run it

Put `@RELEASE@.zip` in a directory that **only your account can write**, such as a new folder in your home
directory. The installer runs as root from the unpacked folder, so that folder must not sit in a shared or
world-writable place.

```sh
mkdir -p ~/switchboard && cd ~/switchboard
cp /path/to/@RELEASE@.zip .
```

**Compare its SHA-256** with the one given by whoever built the release. This is the step that tells you the
zip is the one that was built, and it comes before everything else:

```sh
shasum -a 256 @RELEASE@.zip
```

**Unpack it in Terminal** and go into the folder:

```sh
unzip @RELEASE@.zip
cd @RELEASE@
```

**Try the installer**, without `sudo`:

```sh
./installer/switchboard-install --version
```

It should print `@VERSION@`. If macOS shows a warning, or the command is killed or not permitted, go to "If
macOS will not run it" below, then come back.

The documents you are reading are in this folder too.

## 1. Plan

```sh
sudo ./installer/switchboard-install plan
```

This changes nothing of the installation. Once the engine has been copied, it runs that copy's own check of
the configuration, which can fetch a data file the configuration names if it is missing. It prints every step
with one of three marks:

| Mark | Meaning |
| --- | --- |
| `ok` | Already as it should be |
| `change` | Will be done by `stage`, and what exactly |
| `BLOCKED` | Cannot be done. Nothing will be installed until this is resolved. |

Read it. In particular:

- **"A root-owned copy of the engine binary is installed"** names the file it found your engine running from,
  and the beginning of its SHA-256. That file is what will run as root at every boot. Only an engine that root
  started and that runs as root is found by itself.
- **"The engine's configuration is adopted with its controller closed"** names your configuration file and how
  many lines of it will be switched off in the installed copy. `HOW-IT-WORKS.md` says which lines and why.
- **"The daemon has a key and a certificate of its own, made on this Mac"**, and the same line for the web
  gateway, name the four files and who may read each. The keys are made here and are in no release.
- **"Beyond these steps"**, at the end, says what no step shows: where the dashboard is served, the command
  by which an account trusts its certificate, and that removing SwitchBoard does not remove that trust.

If something is `BLOCKED`:

| It says | Do this |
| --- | --- |
| This needs root | Put `sudo` in front, as above |
| No engine is running and none was named | Start the engine, or add `--engine-binary <file>` and `--engine-home <directory>` |
| No engine runs as root | A process called `mihomo` runs as another account, and the line names it. It is not adopted for its name. If it is the engine you mean, add `--engine-binary <file>` and `--engine-home <directory>` |
| More than one engine is running | Add `--engine-binary` and `--engine-home` for the one you mean |
| Something "is not adopted": it is a symbolic link, has 2 links, or is not a regular file | The installer follows no link where your engine keeps its files, in a file or in a directory on the way, and copies only a regular file that has one name. Put the file itself there, or name the file itself: for an engine from a package manager, the file the link in its `bin` directory points to. A path through `/tmp` or `/var` is named as `/private/tmp` or `/private/var` |
| Release … is older than release …, which is installed | An installation does not go backwards. To return to the release before, use `rollback` |
| The configuration cannot be adopted as it is | It is written in a way the installer will not edit by guessing. The message says what it met. See "When the configuration is refused" in `HOW-IT-WORKS.md` |
| A directory must be root's and writable by root only | Something above the install location belongs to another account or is group-writable. Fix its ownership, or do not install there |
| The release does not match its manifest | A file in the folder was changed, added, or lost. Unzip the zip again, after comparing its SHA-256 |

## 2. Stage

```sh
sudo ./installer/switchboard-install stage
```

This puts a complete installation on disk and **touches nothing that is running**. Your engine keeps running
from where it always did. Staging:

- creates the two accounts, `_switchboard` and `_switchboard_web`;
- creates `/Library/Application Support/SwitchBoard` and `/Library/Logs/SwitchBoard`;
- copies this release, and a copy of your engine binary, into it;
- copies your configuration and switches off the controller settings in the copy. **It prints the lines it
  switched off.** Your own file is not touched;
- asks your running engine for its settings and records them, to compare after the takeover;
- has the copied engine check the copied configuration;
- makes a key and a certificate for the daemon and another for the web gateway, on this Mac. **It prints the
  command by which an account trusts the dashboard's certificate**, and runs it for nobody;
- writes three job definitions into `/Library/LaunchDaemons` without loading them;
- installs the `switchboard` command in `/usr/local/bin`.

Then run the plan again. Every step should say `ok`:

```sh
sudo ./installer/switchboard-install plan
```

If staging said **"No baseline was recorded"**, the running engine did not answer when asked for its settings.
Find out why before going on, or accept that the takeover cannot be compared with the engine as it ran before.

You can stop here for as long as you like. Nothing is in use yet. To back out now, see "Undo" below.

## 3. Cutover

```sh
sudo ./installer/switchboard-install cutover
```

**Your network drops for a few seconds.** This step:

1. stops the engine you started by hand;
2. starts the installed engine;
3. checks that it reports the same settings as before, that its proxy port accepts connections, and that
   nothing answers any more where its control port used to be;
4. starts the daemon and waits for it to answer over TLS, with the key that was made for it at staging;
5. starts the web gateway and waits for it to serve the dashboard, with its own key.

What happens when a check fails:

- **At 2 or 3**, the installed engine is stopped and its job unloaded, and **no engine is running**. The
  installer does not start your old engine again: root runs the engine only as its own copy, never from a
  file another account can write. It says what state the Mac is in and prints the command that starts your
  engine as before. Run that command and you are back where you were. Until you do, nothing on this Mac goes
  through the engine.
- **At 4 or 5**, the installed engine keeps running, so your network is fine. The installer says what it saw:
  the check, the key it held the answer to, what answered instead, and the last lines the program wrote. Fix
  the cause, and run the same command again. It carries on from where it stopped. Something else that listens
  on port 7780 or 7781 is never taken for the daemon or the web gateway, whatever it answers.

If staging recorded no baseline, cutover refuses until you add `--accept-without-baseline`.

**macOS will probably show "Background Items Added"** for `mihomo`, `SwitchBoard.Daemon`, and
`SwitchBoard.WebGateway`, saying they come from an unidentified developer. That is expected: they are the three
services. Leave them switched on. See "If macOS will not run it" for where that switch is.

## 4. Check

**Look at your own traffic first.** Open a few sites, check whatever normally goes through a proxy. The
installer checks that the engine is up and reports the right settings. It does not load a page for you.

Then:

```sh
sudo ./installer/switchboard-install verify
```

Every line should say `ok`.

## 5. First use

Issue yourself an access token. A word that reads or changes what SwitchBoard keeps asks for your
administrator's password every time, because it runs as SwitchBoard's own account:

```sh
switchboard platform access token issue --name my-dashboard --permission Observe --permission Control
```

The token is printed **once**.

The dashboard is served over TLS at `https://switchboard.localhost:7781`, with the certificate that was made on
this Mac at staging. No account trusts that certificate until it says so. In each account that opens the
dashboard, as that account and **without `sudo`**:

```sh
switchboard platform dashboard trust
```

macOS asks for that account's own password. The trust is for that one account, for TLS, and for the name
`switchboard.localhost` alone. `switchboard platform dashboard show` prints the certificate's key and whether
this account trusts it, and `switchboard platform dashboard untrust` takes the trust away. Safari then accepts
it; Chrome keeps its warning because it does not read a trust limited to one name. Open
`https://switchboard.localhost:7781` and paste the token.

`OPERATING.md` explains the three permissions and how to give other accounts on this Mac a token of their own.

## 6. Restart once

Restart the Mac and check that everything came back by itself, before you log in to anything:

```sh
cd ~/switchboard/@RELEASE@ && sudo ./installer/switchboard-install verify
```

On a Mac with FileVault, "at boot" means after the disk has been unlocked at power-on.

**From now on, do not start the engine by hand.** It is started for you, and a second copy would fight the first
for the same ports.

## If macOS will not run it

The programs in this release are signed "ad hoc". That is enough for macOS to run them, and it is what makes
them runnable on Apple silicon at all, but they carry no Apple developer identity and were not sent to Apple to
be checked. macOS objects to such a program **only when the file is marked as having come from elsewhere**.

- The zip is marked when a browser, AirDrop, Mail, Messages, or a similar app saved it. A zip copied with `cp`,
  `scp`, or from a disk in Terminal is not.
- **How you unpack matters.** `unzip` in Terminal does not pass the mark on to what it unpacks. Double-clicking
  the zip in Finder does: every file in the folder is then marked.

See whether the installer is marked:

```sh
xattr -l installer/switchboard-install
```

If the list includes `com.apple.quarantine`, it is.

| What you see | Why | What to do |
| --- | --- | --- |
| A dialog: "cannot be opened because Apple cannot check it for malicious software", or "the developer cannot be verified"; in Terminal, `killed` | The files are marked as downloaded | **After** comparing the zip's SHA-256, remove the mark from everything in the folder: `xattr -dr com.apple.quarantine .` Or, right after a blocked attempt, open System Settings, Privacy & Security, scroll to the message about the file, and choose "Open Anyway" |
| `permission denied: ./installer/switchboard-install` | It is not marked as runnable; whatever unpacked the zip dropped that | `chmod +x installer/switchboard-install`. Only the installer needs it: it sets the permissions of everything it installs itself |
| `killed`, with no dialog, and the file is not marked as downloaded | Its signature no longer matches its content: the file was changed or damaged on the way | `codesign --verify --verbose installer/switchboard-install` says whether it is intact. Get the zip again and compare its SHA-256. Do not sign it again yourself: a file that fails this check is not the file that was built |
| `bad CPU type in executable` | It is for the other kind of Mac | Get the release whose name ends in your kind |
| After the takeover, a service is not running, and System Settings, General, Login Items & Extensions shows `mihomo`, `SwitchBoard.Daemon`, or `SwitchBoard.WebGateway` switched off under "Allow in the Background" | Someone switched the background item off | Switch it on again, then `sudo launchctl kickstart -k system/local.switchboard.engine`, and the same for `.daemon` and `.web` |

Three things that are **not** needed, and that you should not do for this:

- Do not turn Gatekeeper off for the whole Mac.
- Do not remove the downloaded mark before you have compared the SHA-256. The mark is macOS asking you to make
  sure; the comparison is how you make sure.
- Do not approve anything for the installed programs. The installer writes them itself, as new files, so they
  are not marked as downloaded whatever the folder's files are. You can see that with
  `xattr -l "/Library/Application Support/SwitchBoard/current/daemon/SwitchBoard.Daemon"`.

## Undo

At any point:

```sh
sudo ./installer/switchboard-install uninstall
```

This stops and removes the three jobs and the `switchboard` command, and keeps everything else, the two keys
and certificates included, so installing again later picks up where you left off. If you stopped at staging,
your hand-started engine is still running; if the takeover stopped it, start it the way you always did. Your
original directory and configuration were never changed.

**Before you remove it for good**, each account that ran `switchboard platform dashboard trust` runs
`switchboard platform dashboard untrust`, as itself, while the command is still there. The installer never
reads or changes an account's trust settings, so a trust that is not taken away outlasts the certificate. The
installer says this before it removes anything.

To remove everything SwitchBoard put on the machine, including the copied configuration, the database, the
keys and certificates, the logs, and both accounts:

```sh
sudo ./installer/switchboard-install uninstall --purge
```

## Rehearse first, if you like

With `--sandbox-root` the installer creates everything beneath a directory you name and only writes down what
it would have done with root's authority. Nothing real is installed, and no `sudo` is needed:

```sh
./installer/switchboard-install stage --sandbox-root /tmp/switchboard-rehearsal --engine-binary /path/to/mihomo --engine-home /path/to/a/test/home
```

Use a test directory with a made-up `config.yaml` for `--engine-home`, not your real one: the sandbox is an
ordinary directory, and your configuration holds keys. Name it, and the engine binary, as they really are:
the installer follows no link on the way to either, and `/tmp` is itself a link, to `/private/tmp`.

Every command takes `--sandbox-root`, `cutover` included. A rehearsal starts nothing and stops nothing: it
writes down what it would have asked of the system and then waits for the real thing. So a rehearsed `cutover`
waits 30 seconds for an engine nobody started and reports that it did not answer, which is the truth. It names
and signals no process on your Mac.

## Options

All have defaults that suit a normal Mac. Give them to every command of one installation, not just the first.

| Option | Default | Meaning |
| --- | --- | --- |
| `--engine-binary` | the file that the engine root runs is running | Engine binary to copy. The file itself, not a link to it |
| `--engine-home` | the `-d` directory of the engine root runs | Where its `config.yaml` is. No link on the way |
| `--prefix` | `/Library/Application Support/SwitchBoard` | Where SwitchBoard is installed |
| `--api-port` | `7780` | The daemon's port |
| `--web-port` | `7781` | The dashboard's port |
| `--engine-ui-port` | `9090` | Port on which mihomo's own web interface can be opened for a while |
| `--service-account` | `_switchboard` | Account the daemon runs as |
| `--web-account` | `_switchboard_web` | Account the web gateway runs as |
| `--label-prefix` | `local.switchboard` | Prefix of the three job names |
| `--accept-without-baseline` | off | For `cutover` only: go ahead although the engine's earlier settings were not recorded |
| `--purge` | off | For `uninstall` only: remove data, configuration, logs, and accounts too |
| `--sandbox-root` | none | Rehearse beneath this directory instead of installing |
