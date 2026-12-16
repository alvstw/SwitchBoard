# SwitchBoard

SwitchBoard is a management service for macOS, made of modules. Its first feature is **Managed Network**, with
network tunnelling: it manages this Mac's network, with [mihomo](https://github.com/MetaCubeX/mihomo) as the
engine that does the tunnelling. In the code, the module that delivers it is called `Network`. A second module,
`Machine`, reads how this Mac is protected.

The engine keeps running as root, because creating a TUN device and editing the routing table require it.
SwitchBoard is the unprivileged, guarded control surface in front of it: a daemon with a typed HTTP API, a SQLite
store, an operator CLI, a dashboard with its own web gateway, and an installer that makes all of it start at
boot.

What exists today:

- **The daemon and CLI**: access tokens, engine status, proxy groups, proxy selection, the control audit trail,
  and a switch for the engine's own web UI.
- **The dashboard**: a React app that uses the daemon's API and nothing else.
- **The web gateway**: a small unprivileged .NET program that serves the dashboard to a browser and passes its
  API calls on to the daemon.
- **The installer**: puts the engine, the daemon, and the web gateway under launchd, adopts a working engine
  configuration with its controller closed, and takes over from an engine that was started by hand.

It does not yet start, stop, or reconfigure the engine at runtime.

Private design and operations records live under `./local/`. That directory is intentionally excluded from Git.

## Build, test, run

```sh
dotnet build SwitchBoard.slnx
dotnet test SwitchBoard.slnx

# Issue the first access token. The token is printed once.
dotnet run --project src/executables/SwitchBoard.Cli -- platform access token issue --name dashboard --permission Observe --permission Control

# The daemon and the web gateway serve over TLS and have no setting that turns that off. An installed system's
# identities are made by the installer; run from source, make throwaway ones once. They go to local/identity,
# which Git ignores, and the tool prints the lines below with their paths filled in.
dotnet run --file tools/identity.cs

# Start the daemon on 127.0.0.1:7780. The Development profile also serves /scalar and /openapi/v1.json.
export Transport__Certificate="$PWD/local/identity/daemon.crt" Transport__Key="$PWD/local/identity/daemon.key"
dotnet run --project src/executables/SwitchBoard.Daemon

# A script binds to the daemon by its certificate, and sends a token to nothing else.
curl --cacert local/identity/daemon.crt -H "Authorization: Bearer $TOKEN" https://127.0.0.1:7780/v1/network/routing/proxy-groups

# The dashboard as an installed system serves it: built once, then served by the web gateway at
# https://switchboard.localhost:7781. A browser warns until your account trusts the certificate, which
# `switchboard platform dashboard trust --certificate local/identity/dashboard.crt` does, for that one name.
(cd dashboard && npm ci && npm run build)
Transport__Certificate="$PWD/local/identity/dashboard.crt" Transport__Key="$PWD/local/identity/dashboard.key" \
  Web__DaemonCertificate="$PWD/local/identity/daemon.crt" Web__DashboardDirectory="$PWD/dashboard/dist" \
  dotnet run --project src/executables/SwitchBoard.WebGateway

# Or, while working on the dashboard itself, its development server on http://127.0.0.1:5173. It passes calls
# on only to the daemon whose certificate it is given.
(cd dashboard && SWITCHBOARD_DAEMON_CERTIFICATE="$PWD/../local/identity/daemon.crt" npm run dev)

# After changing a handler signature, a middleware, or a bus policy:
dotnet run --project tools/SwitchBoard.CodeGen
```

Warnings are errors: the compiler's, the analyzers', NuGet's, the build engine's, and in the dashboard
TypeScript's, the linter's, and the bundler's. Nothing in the repository may switch one off, and a test fails if
something does.

## API

Every endpoint except `/health` needs an access token in the `Authorization: Bearer` header and one permission.

| Endpoint | Permission | Purpose |
| --- | --- | --- |
| `GET /health` | none | Liveness of the daemon only |
| `GET /v1/network/engine` | `Observe` | Engine version, routing mode, tunnel, inbound listener, and how the engine's own controller is exposed |
| `GET /v1/network/leaks` | `Observe` | The leak audit: where the engine, as it is running now, lets traffic leave another way than the rules say, or lets something reach this Mac. Every check is in one of `findings`, `inOrder`, and `cannotBeTold` |
| `GET /v1/network/routes` | `Observe` | What this Mac's own route table, the lease of its primary link, and its gateway's hardware address show: whether anything sends traffic around the tunnel. Every check is in one of `findings`, `inOrder`, and `cannotBeTold`; read by the daemon every 30 seconds and answered from memory |
| `GET /v1/network/routing/proxy-groups` | `Observe` | Proxy groups in configuration order, with members and selection |
| `PUT /v1/network/routing/proxy-groups/{groupName}/selection` | `Control` | Select a member of a selector group |
| `GET /v1/network` | `Observe` | What the network monitor knows: its mode, the diagnosis and what it would call for, every signal, and the changes of diagnosis it remembers |
| `GET /v1/network/recovery/mode` | `Observe` | The recovery mode as it is stored, and when it was last changed |
| `PUT /v1/network/recovery/mode` | `Administer` | Set it, with `{"mode":"Watch"}` or `{"mode":"Off"}`. The monitor takes it up at once |
| `GET /v1/network/engine/ui` | `Observe` | Whether the engine's own web UI is open |
| `POST /v1/network/engine/ui/open` | `Administer` | Open it for a limited time; answers with a secret, once |
| `POST /v1/network/engine/ui/close` | `Administer` | Close it at once |
| `GET /v1/machine/posture` | `Observe` | This Mac's posture: every protection with what its reading says, how that stands, where it was read from, and when; with `asOf`. Who administers the Mac is named only to a token that also holds `Administer`; otherwise the answer says how many |
| `GET /v1/platform/audit` | `Administer` | Recent control actions, newest first, as `entries`; with `dropped`, how many entries the trail has dropped to stay within its window and its cap, and `oldestKeptAt`, the instant of the oldest it still holds, `null` when it holds none; and `integrity`, what the daemon's last verification of the trail's chain found: `intact`, `asOf`, `entriesChecked`, and `firstBreak`, the `sequence` and the `kind` of the first break, `null` when the trail is intact. `integrity` is `null` until the daemon has verified once |

Permissions are independent: `Control` does not imply `Observe`. Failures the model defines come back as
problem documents: 400 invalid value, 404 not found, 409 refused in the current state, 503 engine unavailable.

## The network monitor

The daemon can watch whether the network works and say where it does not. It is **off** unless the recovery
mode is `Watch`, and in that mode it only watches: what a diagnosis would call for is recorded and not done.
Nothing restarts an engine yet.

The recovery mode is stored, not a setting, and it is `Off` until someone with the highest permission sets it:

```
switchboard network recovery mode show
switchboard network recovery mode set Watch
```

or `PUT /v1/network/recovery/mode` with an `Administer` token, or the switch in the dashboard. Each change is in
the audit trail. The command writes the store and the daemon reads it again every five seconds; a change made
through the daemon takes effect at once. Switched off, the monitor stops asking and drops what it knew. A mode
is given by its name, exactly. What is stored is taken as input: a value that is no mode, or that cannot be
read, is `Off`.

It asks a fixed set of small questions on a schedule, each about one stretch of the way a program's traffic
takes: is there a link, does the engine's controller answer, does its tunnel hold the traffic, does its resolver
answer, do the exits in use work, does a request come back through the proxy port and through the tunnel. Two
more are asked only while something is failing: does another exit work, and does the Internet answer around
the tunnel. One answer decides nothing: a signal falls after three failures in a row and rises after two
successes, and what the signals say together is the diagnosis, a pure function that can be made again from the
evidence stored beside it. After the Mac sleeps or the monitor itself is held up, what it knew is forgotten.

The pages it asks for are `Network:Monitor:Pages`, three by default, each asked for over TLS. In `Watch` some of
its requests leave around the tunnel, while something is failing, to tell a fault of the engine from one of the
network.

## This Mac's posture

The daemon reads whether this Mac's own protections are on: system integrity protection, the sealed system
volume, Gatekeeper, the versions of the malware data, the automatic update switches, the sharing services,
automatic login and the guest account, and who administers the Mac. It reads once as it starts and then every
fifteen minutes, and answers `GET /v1/machine/posture` from what it last read.

```
switchboard machine posture show
```

reads the same there and then, as the account that runs the command.

It only reads. Each source is one call into macOS's own libraries or one small file of its own: no program is
started, no file is read through a link or beyond a size limit, nothing read is sent anywhere, and nothing on
the Mac is changed because of what was found. A reading is `On`, `Off`, a version, the members of a group, or
`NotRead` with the reason, and `NotRead` is never taken for on or off. Each source says which versions of macOS
it was verified on. It is read on every version, and what it reads on one it was not verified on is marked
unverified: it stands `Unverified` where it would stand `Protected`, and is never counted as protected. "On" is
not good news for every protection: a sharing service that is on is an exposure, so each reading also says how
it stands, `Protected`, `Exposed`, or `Unverified`, and that is what a page or the command colours by.

## The leak audit

`GET /v1/network/leaks` says where the engine, as it is running now, lets traffic leave another way than the
rules say, or lets something reach this Mac. It advises and changes nothing.
It is made when someone asks for it, from one reading of the engine: its version, its settings in force, its
rules, and its proxies. Those four reads are all it asks, and nothing asks on a timer.

Every check ends in exactly one of three lists, so that an audit never reads as all clear where it could not
look:

- `findings`: each with its `kind`, by SwitchBoard's own name; its `severity`, `Now` for a leak or an exposure
  now and `WorthKnowing` for the rest; what was `seen`, in SwitchBoard's words; `engineSays`, the engine's own
  value beside it; and what it `means`. `engineSays` is told plainly to a token that may only observe: a rule
  by its kind and the proxy it names, an address by what it is and never its value. A token that also holds
  `Administer` is given the engine's own detail. A key, a password, and a user name are given to nobody.
- `inOrder`: what was looked at and found in order.
- `cannotBeTold`: what could not be told, each with its `reason`. A setting the engine did not answer, or
  answered in a way SwitchBoard does not understand, is here and never in order. So is what only the engine's
  configuration shows, because SwitchBoard never reads that file.

| Check | It is a finding when |
| --- | --- |
| `RoutingMode` | The routing mode is not Rule, so no rule applies |
| `Tunnel` | The tunnel is off, or the engine does not set this Mac's routes to it, so traffic does not enter the engine |
| `InboundPorts` | An inbound port accepts connections from other machines, with or without a user name and password |
| `InboundServers` | The engine runs a server of its own for another protocol |
| `Ipv6` | The tunnel carries no IPv6. It is a leak now when this Mac has a global IPv6 address |
| `Udp` | UDP passes over a rule whose proxy carries none, or no rule takes the UDP that is left, which the engine then sends directly. A rule that refuses UDP before the final match puts it in order |
| `IcmpEcho` | The tunnel forwards ICMP echo directly, outside the rules |
| `EmptyProxyGroups` | A proxy group has no member: the engine sends directly what is routed to it |
| `FinalMatch` | No final match is in force, so what no rule matches leaves directly |
| `RulesInForce` | A rule has been switched off while the engine runs |
| `LogLevel` | The engine runs at its debug log level |
| `Listeners`, `Dns` | Never. Only the engine's configuration shows them, so they cannot be told |

The findings and the rules that produce them are a pure function in the model, `LeakRules`, of what the adapter
read and translated. An engine that does not answer one of the four reads is 503, as on the other engine
endpoints, and never an audit with nothing found. What the engine answers was read against mihomo's source at
v1.19.31: a setting the engine leaves out of its answer while it is off counts as off on that version, and on
any other it cannot be told. A rule is named by its index, counted from 0 as the engine counts.

## This Mac's routes

`GET /v1/network/routes` says whether anything on this Mac sends traffic around the tunnel by the kernel's own
route table, and whether the gateway of the network it is on is still the machine it was. It advises and
changes nothing. The daemon reads as it starts and every 30 seconds, whatever the recovery mode, and answers
from memory: one call to the kernel for the table, the system's configuration for the lease of the primary
link and for the router the system resolved, and the engine's settings for the tunnel's device. No program is
started and nothing is sent over the network.

The answer has `asOf`, which is `null` until the first reading; `verified` and `verifiedOn`; the three lists,
as the leak audit has them; the `gateway`; and the newest 200 `changes`, kept in memory only.

| Check | It is a finding when | `Now` when |
| --- | --- | --- |
| `TunnelHoldsDefault` | The tunnel is on and does not hold the route for everything | Another route carries addresses of the Internet that the tunnel leaves |
| `AroundTunnel` | A route narrower than the tunnel's leaves by another interface, and is not the link's own range, a neighbour, link-local, multicast, or broadcast | It takes addresses of the Internet by a link that is no tunnel |
| `PushedByNetwork` | The lease of the primary link carries classless static routes, DHCP options 121 or 249 | A pushed route holds a part of the Internet and is in the table, or an option is not understood |
| `OwnRange` | The range the primary link is directly on is not a private, shared, or link-local one | Always |
| `Gateway` | The gateway's hardware address is another than when this network was first seen | Always |

- A finding's `severity` is `Now` or `WorthKnowing`, and findings are answered `Now` first.
- `gateway.hardwareAddressSource` says where the hardware address came from: `KernelNeighbourEntry`, or
  `SystemConfiguration`, what the system resolved when it configured the link. macOS 27 does not hand an
  account without privilege its neighbours, so the daemon's account usually has the second, which may not
  move when only this Mac's neighbour cache is deceived. It is `null` exactly when the address is.
- On a version of macOS the reader was not verified on, `verified` is `false`: the table is still read,
  findings stand, and whatever would be in order is in `cannotBeTold` with the reason `UnverifiedVersion`.
- The rules are a pure function in the model, `RouteRules`, of one reading. Addresses are in the answer and
  never in the log.

## Dashboard

`dashboard/` is a React app, not a .NET project. It reaches the system only through the API above, with a token
it sends in the `Authorization` header and keeps for the browser tab only. See `dashboard/README.md`.

A browser gets it from the **web gateway**, `SwitchBoard.WebGateway`: an unprivileged .NET program that serves
the dashboard's built files and passes `/v1` and `/health` on to the daemon, so the dashboard and the API are one
origin and no cross-origin rule exists anywhere. The gateway holds no token and adds nothing to a request: the
daemon authenticates and authorises every call exactly as if it had come directly. Installed, it runs as an
account of its own that can reach neither the database nor the engine.

mihomo's own built-in web interface is a different thing, called the **engine UI** here. Once SwitchBoard is
installed the engine no longer serves it on a port of its own. An `Administer` token can open it through the
daemon for a limited time, and it closes by itself.

## CLI

```
switchboard [--data-dir <path>] platform access token issue --name <name> --permission <Observe|Control|Administer>...
                                            [--expires-in-days <n> | --never-expires]
switchboard [--data-dir <path>] platform access token list
switchboard [--data-dir <path>] platform access token revoke <id>
switchboard [--data-dir <path>] platform audit verify
switchboard [--data-dir <path>] network recovery mode show
switchboard [--data-dir <path>] network recovery mode set <Off|Watch>
switchboard [--data-dir <path>] machine posture show
switchboard platform dashboard show|trust|untrust --certificate <file>
```

The store is brought up to date by whichever program opens it: the daemon at startup, and the command before a word that needs it.

The last three are for the account of whoever types them and never run through `sudo`: they show the
dashboard's certificate, and add it to or remove it from that account's own trust settings, for TLS, for the
name `switchboard.localhost`, and for nothing else. On an installed Mac they find the certificate the installer
made; run from source they take one named with `--certificate`.

`platform audit verify` verifies the audit trail's chain now, by reading the store, and says what it found. It
exits with 0 when the trail is intact, with 3 when it is not, naming the first break and its kind, and with 2
when the store could not be read. It does not ask the daemon, and it does not move what the daemon answers.

The CLI has no login. It is authorised by being run as the account that owns the data directory, which is why
there is no HTTP endpoint that can create a token.

## Configuration

| Setting | Default | Meaning |
| --- | --- | --- |
| `App:Port` | `7780` | Loopback port of the API. The address is not configurable. |
| `App:MigrateDatabaseOnStartup` | `true` | Apply pending migrations when the daemon starts |
| `App:LogLevel` | `Information` | Minimum log level |
| `Storage:DataDirectory` | `SWITCHBOARD_DATA_DIR`, then the per-user application data directory | Holds `switchboard-2.db`. A store is not brought up to date across a change of its name: an earlier release's `switchboard.db` is not read |
| `Platform:Retention:AuditDays` | `365` | How many days the audit trail keeps an entry, from 30 to 3650 |
| `Platform:Retention:AuditEntries` | `100000` | How many entries the audit trail holds at most, from 1000 to 1000000. Whichever of the two limits is reached first decides, and the oldest entries go first |
| `Platform:Retention:DeadTokenDays` | `90` | How many days an access token is kept after the instant it expired or was revoked, from 1 to 365 |
| `Mihomo:Controller` | `http://127.0.0.1:9090` | `unix:/absolute/path.sock` or a loopback HTTP address |
| `Mihomo:Secret` | none | The controller's bearer secret; supply it as `Mihomo__Secret` in the environment |
| `Mihomo:WatchedTcpControllers` | `http://127.0.0.1:9090` | Loopback addresses probed, without a secret, to see whether a controller answers there |
| `Network:Monitor:Pages` | three pages, of Google, Cloudflare, and Apple | The pages the monitor asks for. Each is an `https` address, or an `http` address on this machine for a stand-in; at most six |
| `Network:Monitor:PageDeadlineSeconds` | `5` | How long one request for a page may take, from 1 to 10 |
| `Network:Monitor:ResolvedName` | the first page's host | The name looked up to see whether the engine's resolver answers |
| `EngineUi:Enabled` | `false` | Whether this daemon may open the gateway to the engine's own web UI at all |
| `EngineUi:Port` | `9090` | Loopback port of that gateway while it is open |

The daemon trims the store as it starts and then once a day: it drops the audit entries beyond the trail's
window or its cap, removes the access tokens that have been dead for longer than they are kept, and cuts the
store's journal back when it removed anything. A setting outside its range stops the daemon from starting. A
day with nothing to remove writes nothing, and the `switchboard` command never trims.

In the same step, after the trim, it verifies the audit trail's chain: one pass along the trail, an entry at a
time, which reads and writes nothing. What it found is what `GET /v1/platform/audit` answers as `integrity`
until the next day's. A trail that does not verify is logged once as an error, with the entry and the kind,
and again only when what is found changes. It stops nothing: the daemon runs, and entries go on being
recorded. A walk along a trail at its cap of 100,000 entries has a budget of five seconds, which a test holds
on a real store; it was measured at between a fifth and a third of a second.

The web gateway has its own settings:

| Setting | Default | Meaning |
| --- | --- | --- |
| `Web:Port` | `7781` | Loopback port the dashboard is served on. The address is not configurable. |
| `Web:DaemonPort` | `7780` | Loopback port of the daemon. Only the port can be chosen; the gateway cannot be pointed at another machine. |
| `Web:DashboardDirectory` | the `dashboard` directory beside the gateway's own | The built dashboard |

## Installing

The engine, the daemon, and the web gateway are installed as system launchd jobs, so they run from boot whoever
is logged in. The engine runs as root from a root-owned copy of its binary. The daemon and the web gateway each
run as a role account created for them, and not the same one.

**A release is a zip that unpacks into five parts**, with its own documents for a first-time user beside them:

```
switchboard-0.2.0-osx-arm64/
  installer/   switchboard-install      the installer; run from the folder, never installed
  daemon/      SwitchBoard.Daemon       the API
  cli/         switchboard              the command that issues access tokens
  web/         SwitchBoard.WebGateway   serves the dashboard and passes its requests to the daemon
  dashboard/                            the dashboard: the web page's files
  README.md  HOW-IT-WORKS.md  WHAT-THE-INSTALLER-DOES.md  INSTALL.md  OPERATING.md  RELEASE-NOTES.md
  manifest.json
```

Each of the four programs is a single executable that needs no .NET runtime on the Mac: the installer and the
web gateway are native code, and the daemon and the command carry the runtime inside their own files.

```sh
# The version being worked on is in VERSION; 'set' writes it and 'status' says where it stands.
# Build its release and verify it, as a check that is thrown away. Building needs Node, for the dashboard, and a
# mihomo binary, because a release is verified by using it: unzipped, installed into a sandbox by its own
# installer, every program started and used against a real engine on test ports.
dotnet run --file tools/release.cs -- bundle
# A dev build of the tree as it is, named <version>-dev.<its time of building> and kept in local/releases/dev/,
# which Git ignores. Only one that passes is kept.
dotnet run --file tools/release.cs -- adhoc
# The version's own release, in one word: the commit is built once, verified, kept in local/releases/, and
# tagged, and the tag names the zip and its SHA-256. It pushes nothing, and a zip built here is never uploaded.
dotnet run --file tools/release.cs -- release

# From an administrator account, in a directory only that account can write, after comparing the zip's SHA-256:
unzip switchboard-0.2.0-osx-arm64.zip
cd switchboard-0.2.0-osx-arm64              # start with README.md
sudo ./installer/switchboard-install plan            # changes nothing
sudo ./installer/switchboard-install stage           # touches nothing that runs
sudo ./installer/switchboard-install cutover         # interrupts the network briefly
sudo ./installer/switchboard-install verify
```

| Verb | Does |
| --- | --- |
| `plan` | Shows what `stage` would do and what blocks it. Changes nothing. |
| `stage` | Puts a complete installation on disk: accounts, directories, release, engine copy, adopted configuration, job definitions. |
| `cutover` | Stops the engine that was started by hand, starts the installed engine, the daemon, and the web gateway, and rolls back unless the machine shows that it worked. |
| `verify` | Checks an installed system. Changes nothing. |
| `upgrade` | Installs a new release beside the running one and restarts the daemon and the web gateway, never the engine. |
| `rollback` | Goes back to the previous release. |
| `uninstall` | Stops and removes the jobs. `--purge` also removes data, configuration, logs, and the accounts. |

After a takeover the dashboard is at `https://switchboard.localhost:7781`, and an account trusts its certificate
with `switchboard platform dashboard trust`.

The installer finds the running engine, its binary, and its configuration by itself. It adopts the configuration
by copying it and switching off, in the copy, every setting through which the file could open a controller. It
changes nothing else, and it refuses a file it cannot handle safely.

The programs are signed ad hoc and are not notarised. The release's `INSTALL.md` says what macOS may do with
such programs and what to do then.

To rehearse without root and without installing anything, add `--sandbox-root <an empty directory>` and name a
made-up engine home with `--engine-home`.

## How it is built

Three principles shape the code.

**Domain-driven design.** Six bounded contexts, repeated as folders in every layer: **Access** (who may use
SwitchBoard), **Audit** (the record of control actions), **Routing** (proxy groups and their selection),
**Engine** (the supervised process), **Connectivity** (whether the network works, and where it does not), and
**Posture** (whether this Mac's own protections are on).
mihomo sits behind an anti-corruption layer and the domain never sees its names.

**Messaging, with [Wolverine](https://wolverinefx.net).** Every use case is a message. Programs build a request
from application contracts and send it through the bus; one static handler does the work; domain events are
published to local queues. Policies that must hold for every command, such as auditing, are bus middleware. The
code Wolverine weaves around each handler is generated ahead of time and committed, so nothing is generated or
compiled at runtime.

**Failures as values, with
[CSharpFunctionalExtensions](https://github.com/vkhorikov/CSharpFunctionalExtensions).** Anything the model
expects to go wrong is a `Result<T, Error>` with a typed error; something that may be absent is a `Maybe<T>`.
Exceptions are for defects.

## Solution layout

SwitchBoard manages a Mac and grows by module. A module is one capability, delivered whole: its model, its
routes, its command words, and its pages on the dashboard. What every module needs is the platform, which is
built in a module's shape and is not one. Projects are grouped by who owns them and by what they are.

```
src/
  foundation/           SwitchBoard.Output                      what every program may use, root or not
  platform/             SwitchBoard.Kernel, SwitchBoard.Platform.*   access, audit, and what modules are handed
  modules/
    Network/            SwitchBoard.Network.*                   the engine, routing, its web UI, and the network monitor
    Machine/            SwitchBoard.Machine.*                   this Mac itself: whether its own protections are on
  composition/          SwitchBoard.Composition                 names the modules and wires them
  executables/          SwitchBoard.Daemon, SwitchBoard.Cli, SwitchBoard.WebGateway
  executables-rootful/  SwitchBoard.Installer                   what runs as root, apart from everything else
dashboard/              the React dashboard; not .NET
tests/                  laid out as src is; the tests of the whole at the top
tools/                  SwitchBoard.CodeGen, check.cs, release.cs and its verification, watch-check.cs, identity.cs
release/macos/          launchd templates the installer fills in
release/documents/      the documents that ship in every release
VERSION                 the version being worked on, which the release tool reads and sets
AGENTS.md               what binds every change, for a person or an agent; short, and the index of the guides
guides/                 one guide for each kind of work, read when the work reaches it
```

**An owner and its roles.** The platform and every module are made of the same kinds of project:

| Project | Holds | Who may reference it |
|---|---|---|
| `SwitchBoard.<Owner>.Contracts` | values: messages, what they answer, enums, limits | anything |
| `SwitchBoard.<Owner>.Abstractions` | ports other owners are handed | anything |
| `SwitchBoard.<Owner>.Domain` | the pure model: aggregates, value objects, events | the owner, composition, tests |
| `SwitchBoard.<Owner>.Internal` | the owner's private ports | the owner, composition, tests |
| `SwitchBoard.<Owner>.Application` | handlers, and the class composition calls | the owner, composition, tests |
| adapters, named for what they adapt to | a store, an engine, a protocol | the owner, composition, tests |

`Contracts` and `Abstractions` are an owner's public face. Everything else is private to it: public in C#, so
the owner's own projects can share it, and unreachable in fact, because the build refuses a reference to it
from anywhere else (`Directory.Build.targets`, errors SB1001 to SB1011) and the architecture tests check the
same lines in what was compiled.

**foundation**

- `SwitchBoard.Output` is the one interface every program writes through, and its plain implementation. It
  depends on nothing, so a program that runs as root can use it.

**platform**

- `SwitchBoard.Kernel` is the kernel: the aggregate base type and the `Error` hierarchy.
- `SwitchBoard.Platform.Contracts` and `SwitchBoard.Platform.Abstractions` are what every module and every
  program sees of the platform: the access and audit messages, the trace a control handler reports to, the
  way to send a request, and where the store is.
- `SwitchBoard.Platform.Domain`, `.Internal`, `.Application`, and `.Persistence` are private: access tokens
  and the audit trail, their handlers and the audit middleware, and the EF Core SQLite store.

**modules/Network**

- `SwitchBoard.Network.Contracts` and `SwitchBoard.Network.Abstractions` are what everything else sees of the
  module: its messages and their answers, and the monitor a program hosts.
- `SwitchBoard.Network.Domain`, `.Internal`, and `.Application` are private: the engine as SwitchBoard sees it,
  proxy groups and their rules, the monitor's signals and its diagnosis, the ports, and the handlers.
- `SwitchBoard.Network.Persistence` is private: the module's own tables in the one database, today the
  recovery policy, with a context and migrations of its own. The platform says where the database is and
  brings every owner's tables up to date together.
- `SwitchBoard.Network.Mihomo` is the anti-corruption layer. It is the only assembly that knows mihomo's API,
  and it holds the probes only the engine can answer.
- `SwitchBoard.Network.MacOS` holds the probes that ask from this Mac itself. It knows nothing of mihomo.
- `SwitchBoard.Network.Mihomo.WebUi` is the gateway to the engine's own web UI: the one place that relays the
  engine's protocol instead of translating it.

**modules/Machine**

- `SwitchBoard.Machine.Contracts` and `SwitchBoard.Machine.Abstractions` are what everything else sees of the
  module: its message and its answer, the words of posture, and the reading of posture a program hosts.
- `SwitchBoard.Machine.Domain`, `.Internal`, and `.Application` are private: a protection and which way its
  switch means, a reading of it, the versions of macOS a source was verified on, the ports, and the handler.
- `SwitchBoard.Machine.MacOS` is the adapter to this Mac itself, and the only code of the module that asks
  macOS anything: one source for each thing read, and the module's own reader of property lists. It cannot
  start a program or open a connection.

**composition**

- `SwitchBoard.Composition` is the only project that names the modules. It wires each of them, configures the
  bus, and holds the handler pipeline code that is generated ahead of time.

**executables**

- `SwitchBoard.Daemon` is the FastEndpoints host: transport, authentication, authorisation. Unprivileged. It
  references composition and public faces, so it cannot name a model, a handler, or the database.
- `SwitchBoard.Cli` is the operator CLI. Unprivileged, and built the same way.
- `SwitchBoard.WebGateway` serves the dashboard and passes API calls to the daemon. Unprivileged, and of the
  projects above it references only the foundation's `SwitchBoard.Transport`: it is a client of the HTTP API
  like any other.

**executables-rootful**

- `SwitchBoard.Installer` is the installer. It is the one program that runs as root, so it references nothing
  but the foundation and has a single package dependency.

`tests/SwitchBoard.Integration.Tests/ArchitectureTests.cs` fails the build when an assembly takes a dependency
these boundaries do not allow, when something reaches a private project of an owner that is not its own, when
a request lacks its one handler, when a command would escape auditing, when something that can be started is
outside `src/executables` and `src/executables-rootful`, or when something switches a warning off.

## Security model

SwitchBoard steers a root process, so the rules below are enforced in code and marked there with
`SECURITY INVARIANT` comments. Do not remove or weaken one without recording why.

- The daemon and the CLI refuse to run as root, and nothing on the unprivileged side can start a process.
- No compiler ships with either program, and nothing joins the bus by being discovered in an assembly scan.
- The API listens on loopback only. No setting widens that.
- Authorisation is deny-by-default, and a test fails if any endpoint other than `/health` lacks a permission.
- Tokens are 256 random bits. Only a SHA-256 digest is stored, comparison is constant time, and a token is
  accepted only in the `Authorization` header. Messages that carry a secret never print it.
- The data directory is owner-only. Whoever can write the database can mint tokens, so its permissions are the
  gate for token administration.
- The engine adapter is an allowlist of controller calls. It cannot upgrade, restart, or reconfigure the engine,
  and it never forwards a caller-chosen path. The leak audit only reads: four GETs to fixed paths, and what
  they answer is input, of which anything that cannot be read is "cannot be told" and never "in order".
- The controller must be local: a Unix socket or a loopback address. Controller traffic uses no proxy, follows no
  redirect, and sends no cookies.
- A selection reaches the engine only after the engine itself listed both the group and the member.
- Every control command is audited by the bus, whether it succeeded, was refused, failed, or threw, and the
  audit write cannot be cancelled by the caller.
- The audit trail drops only its oldest entries, only to stay within its window and its cap, and never
  silently: every answer says how many it has dropped and when the oldest it holds occurred. No setting takes
  the window below 30 days or the cap below 1000 entries, and no caller can ask for a trim.
- An access token that is still valid is never removed. One that expired or was revoked is removed 90 days
  after that instant; the audit trail keeps its id and its name in every entry it made.
- The audit trail is tamper-evident. Every entry carries a link: a SHA-256 over the link of the entry before it
  and over a fixed encoding of the entry's own number and of every field a person can read of it. An entry is
  written and linked in one step under the store's write lock, whichever program records it. Verifying walks
  the trail and makes every link again, and names the first place the chain does not hold: an entry that was
  `Altered`, one that was `Removed`, or one that was `ReorderedOrReplaced`. A trim keeps the link of the last
  entry it dropped, so what is left is verified from where it begins. A store is made with the chain in it:
  the table takes no entry without a link, and nothing links one later. An entry's number is given in the step
  that appends it, one more than the last number given, which the store keeps in a row of its own.
- **What the chain does not protect against:** whoever can write the store can also make every link again
  after the one they changed, and the trail then verifies. The chain shows a change made by something that
  did not do that, and it shows an entry that was removed or put in another order. An anchor outside the
  daemon's reach, which would close this, is designed and is not built.
- The engine's own web UI is closed unless an `Administer` token opens it: then a loopback listener exists for a
  limited time, admits only the holder of a secret made for that opening, and relays an allowlist of calls.
  A read is relayed because the list names it. Of the engine's running settings only the routing mode is
  relayed, decided on the body that is then sent. What it answers, no page may frame.
- Every listener, the API's, the web gateway's, and the engine UI's, takes a bounded number of connections and
  headers, and closes a connection that stays idle or is slow with its headers.
- Nothing that is refused writes a line of its own to the daemon's log. Refusals are counted and said once a
  minute; a valid token that lacks a permission is named with the route, and a token that is not valid never is.
- A caller's `traceparent`, `tracestate`, and `baggage` are not taken up: the trace of a request is the
  program's own.
- The `switchboard` command asks for the administrator's password on every run.
- The installer installs only beneath directories that are root's alone, only a bundle that is exactly what its
  manifest says, and only a configuration whose controller it could close. It accepts a takeover only when
  nothing answers any more where the engine's controller used to listen.
- The dashboard sends its token only in the `Authorization` header, to its own origin, and renders text only.
- The web gateway refuses to run as root, listens on loopback only, and answers only to this machine's own
  names. It passes on nothing but the API's own routes, adds no credential, refuses calls a browser says come
  from another page, never answers a cross-origin preflight, and serves the dashboard under a content security
  policy that confines it to its own origin.
- Dependencies are locked with content hashes, and a known-vulnerable package anywhere in the graph is a build
  error.

SwitchBoard's tokens guard the engine only while nothing else can reach the engine's controller. `GET /v1/network/engine`
says whether that holds, and the dashboard warns when it does not. An engine that still listens on TCP without a
secret can be driven directly by any local process; installing SwitchBoard is what closes that.

## Not built yet

- The managed network beyond watching: the guard, the broker, the user command, and recovery. The monitor's
  own check of the direct path, its passive signs, and a store for its history.
- Upgrading the engine binary of an installed system.
- The root broker: a small helper for starting and stopping the engine and installing validated configuration.
- Managed configuration with revisions and rollback; durable messaging.
- Routing mode and tunnel controls, pinning in fallback and url-test groups, live traffic and connections.
- The Machine module beyond posture: a watch for tampering against an approved baseline, whether macOS and its
  malware data are current, and which programs listen. FileVault, the firewall, and the boot policy are not
  read: macOS offers them only through tools of its own, and the daemon starts no program.

## License

SwitchBoard is licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for attribution
notices and [release/documents/THIRD-PARTY-LICENSES.md](release/documents/THIRD-PARTY-LICENSES.md) for bundled
third-party software licenses, including the unmodified `mihomo` engine (GPL-3.0, run as a separate process).
