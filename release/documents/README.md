# SwitchBoard @VERSION@

SwitchBoard is a management service for macOS. Its first feature is **Managed Network**, with network
tunnelling: it puts a guarded front on [mihomo](https://github.com/MetaCubeX/mihomo), which does the tunnelling,
and watches that this Mac's network is what you meant it to be. It also reads how this Mac itself is protected.

mihomo has to run as root, because it creates a tunnel device and edits the routing table. Its own control
interface can do anything to it, and is usually open to every program on the machine. SwitchBoard puts a guarded
front on that: you get a dashboard and an API that ask for an access token, record every change, and can only do
a short list of things to the engine. mihomo itself, your rules, and your proxies stay exactly as they are.

Throughout these documents mihomo is called **the engine**.

## What you have

A zip, **`@RELEASE@.zip`**. Unzipped, it is a folder, `@RELEASE@`, with five parts and these documents:

| Part | What it is |
| --- | --- |
| `installer/` | `installer/switchboard-install`, the installer. You run it from this folder; it does not install itself. |
| `daemon/` | `daemon/SwitchBoard.Daemon`, the API, with its settings file and the database library it loads |
| `cli/` | `cli/switchboard`, the command an administrator issues access tokens with |
| `web/` | `web/SwitchBoard.WebGateway`, which serves the dashboard and passes its requests to the daemon |
| `dashboard/` | The dashboard itself: the web page's files. It is the one part that is not a program |
| `manifest.json` | The SHA-256 of every file here. The installer refuses a folder that does not match it. |

Each of the four programs is one executable file, run directly and not through `dotnet`. The installer and the
web gateway are compiled to native code and carry what they need of .NET inside them; the daemon and the
`switchboard` command carry the whole .NET runtime inside their own files. None of them needs a .NET runtime
on the Mac.

```sh
cd @RELEASE@
./installer/switchboard-install --version      # says @VERSION@
sudo ./installer/switchboard-install plan      # shows what installing would do, and changes nothing
```

The end of the release's name says which kind of Mac it is for: `osx-arm64` is Apple silicon, `osx-x64` is Intel.

If macOS refuses to run the installer, see "If macOS will not run it" in `INSTALL.md`. Keep the folder after
installing: checking, upgrading, and removing the installation are done from it.

## What runs after installation

Three programs, started at boot, whoever is logged in:

```
  your browser                                              other devices
       |                                                          |
       v                                                          v
  web gateway  ---->  daemon  ---->  engine (mihomo)  <---- proxy port, DNS
  port 7781           port 7780      Unix socket only        (unchanged)
  this Mac only       this Mac only  no control port at all
```

| Program | Runs as | What it does |
| --- | --- | --- |
| **Engine** | root | mihomo, with your own configuration. Carries the traffic. |
| **Daemon** | `_switchboard`, an account made for it | The API. Checks tokens, applies changes to the engine, keeps the audit trail. |
| **Web gateway** | `_switchboard_web`, another account made for it | Serves the dashboard to your browser and passes its requests to the daemon. |

You use it through the **dashboard** at `https://switchboard.localhost:7781`, or through the API at
`https://127.0.0.1:7780`. Both are served over TLS, each with a key and a certificate made on this Mac, and both
need an access token, which an administrator issues with the `switchboard` command.

## The documents

| Document | What it is |
| --- | --- |
| `README.md` | This page |
| `HOW-IT-WORKS.md` | What each part does, what is put where, and why |
| `WHAT-THE-INSTALLER-DOES.md` | Everything the installer reads, changes, and starts, step by step, and what it never does |
| `INSTALL.md` | Installing, step by step, and what to do if macOS will not run the installer |
| `OPERATING.md` | Day-to-day use, upgrading, removing, and what to do when something is wrong |
| `RELEASE-NOTES.md` | What changed in each release, and how to move to it from the one before |

Read them in this order:

1. **`HOW-IT-WORKS.md`** to understand what you are about to install. It is worth ten minutes.
2. **`WHAT-THE-INSTALLER-DOES.md`** before you run anything as root: every change, in order.
3. **`INSTALL.md`** to get it running.
4. **`OPERATING.md`** once it runs.

If you already run an earlier release, start with **`RELEASE-NOTES.md`** instead.

## What this release is, plainly

- **It is an early one.** Before it was released, this exact zip was unpacked and made to install itself into
  a sandbox, and every program in it was started and used against a real engine on test ports: tokens, the API, a real
  change of proxy, the engine's own web interface, the dashboard. What that cannot cover is what needs root:
  creating the accounts, loading the services, and taking over an engine that carries real traffic. The
  installer shows you everything it is about to do before it does it, and the one step that interrupts your
  network is undone if what it finds afterwards is not right: the installed engine is stopped, and the
  installer prints the command that starts yours again. Read `INSTALL.md` to the end before you start.
- **It needs** a Mac of the kind named in the release, a working mihomo, and an administrator account. It
  needs no .NET runtime on the Mac.
- **It can** show the engine's state, show proxy groups and change which proxy a group uses, say where the
  engine as it is running lets traffic leave another way than your rules say, record who changed what, and
  open mihomo's own web interface for a limited time.
- **It cannot yet** start, stop, or reconfigure the engine from the dashboard, edit your configuration for you,
  show live traffic, or upgrade the engine binary.
