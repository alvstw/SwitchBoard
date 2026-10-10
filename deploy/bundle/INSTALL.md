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
| The .NET 10 runtime, in the system location | `/usr/local/share/dotnet/dotnet --list-runtimes` lists `Microsoft.NETCore.App 10.` and `Microsoft.AspNetCore.App 10.` |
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

This changes nothing. It prints every step with one of three marks:

| Mark | Meaning |
| --- | --- |
| `ok` | Already as it should be |
| `change` | Will be done by `stage`, and what exactly |
| `BLOCKED` | Cannot be done. Nothing will be installed until this is resolved. |

Read it. In particular:

- **"A root-owned copy of the engine binary is installed"** names the file it found your engine running from.
- **"The engine's configuration is adopted with its controller closed"** names your configuration file and how
  many lines of it will be switched off in the installed copy. `HOW-IT-WORKS.md` says which lines and why.

If something is `BLOCKED`:

| It says | Do this |
| --- | --- |
| This needs root | Put `sudo` in front, as above |
| The runtime lacks version 10 | Install the .NET 10 runtime and the ASP.NET Core 10 runtime from Microsoft's installer |
| No engine is running and none was named | Start the engine, or add `--engine-binary <file>` and `--engine-home <directory>` |
| More than one engine is running | Add `--engine-binary` and `--engine-home` for the one you mean |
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
- writes three job definitions into `/Library/LaunchDaemons` without loading them;
- installs the `switchboard` command in `/usr/local/bin`.

Then run the plan again. Every line should say `ok`:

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
4. starts the daemon and waits for it to answer;
5. starts the web gateway and waits for it to serve the dashboard.

What happens when a check fails:

- **At 2 or 3**, the installed engine is stopped and **your old engine is started again** from its old
  directory. You are back where you were, except that the old engine now runs without a terminal attached,
  until the next restart of the machine.
- **At 4 or 5**, the installed engine keeps running, so your network is fine. Read the log it names, fix the
  cause, and run the same command again. It carries on from where it stopped.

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

Issue yourself an access token. The `switchboard` command asks for your password, because only an
administrator may issue tokens:

```sh
switchboard token issue --name my-dashboard --permission Observe --permission Control
```

The token is printed **once**. Open `http://127.0.0.1:7781` and paste it.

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
| "You must install .NET to run this application", or a message that a framework version 10 was not found | The .NET 10 runtime is missing | Install the .NET 10 runtime and the ASP.NET Core 10 runtime in the system location |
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

This stops and removes the three jobs and the `switchboard` command, and keeps everything else, so installing
again later picks up where you left off. Then start your engine the way you always did. Your original directory
and configuration were never changed.

To remove everything SwitchBoard put on the machine, including the copied configuration, the database, the
logs, and both accounts:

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
ordinary directory, and your configuration holds keys.

## Options

All have defaults that suit a normal Mac. Give them to every command of one installation, not just the first.

| Option | Default | Meaning |
| --- | --- | --- |
| `--engine-binary` | the file your running engine was started from | Engine binary to copy |
| `--engine-home` | your running engine's `-d` directory | Where its `config.yaml` is |
| `--prefix` | `/Library/Application Support/SwitchBoard` | Where SwitchBoard is installed |
| `--api-port` | `7780` | The daemon's port |
| `--web-port` | `7781` | The dashboard's port |
| `--engine-ui-port` | `9090` | Port on which mihomo's own web interface can be opened for a while |
| `--service-account` | `_switchboard` | Account the daemon runs as |
| `--web-account` | `_switchboard_web` | Account the web gateway runs as |
| `--label-prefix` | `local.switchboard` | Prefix of the three job names |
| `--dotnet-root` | `/usr/local/share/dotnet` | The .NET installation to run on. It must belong to root |
| `--accept-without-baseline` | off | For `cutover` only: go ahead although the engine's earlier settings were not recorded |
| `--purge` | off | For `uninstall` only: remove data, configuration, logs, and accounts too |
| `--sandbox-root` | none | Rehearse beneath this directory instead of installing |
