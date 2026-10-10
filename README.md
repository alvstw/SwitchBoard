# SwitchBoard

SwitchBoard is a local network controller for macOS built on [mihomo](https://github.com/MetaCubeX/mihomo). The
proxy engine keeps running as root, because creating a TUN device and editing the routing table require it.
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
dotnet run --project src/executables/SwitchBoard.Cli -- token issue --name dashboard --permission Observe --permission Control

# Start the daemon on 127.0.0.1:7780. The Development profile also serves /scalar and /openapi/v1.json.
dotnet run --project src/executables/SwitchBoard.Daemon

curl -H "Authorization: Bearer $TOKEN" http://127.0.0.1:7780/v1/routing/proxy-groups

# The dashboard as an installed system serves it: built once, then served by the web gateway on
# http://127.0.0.1:7781.
(cd dashboard && npm ci && npm run build)
Web__DashboardDirectory="$PWD/dashboard/dist" dotnet run --project src/executables/SwitchBoard.WebGateway

# Or, while working on the dashboard itself, its development server on http://127.0.0.1:5173.
(cd dashboard && npm run dev)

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
| `GET /v1/engine` | `Observe` | Engine version, routing mode, tunnel, inbound listener, and how the engine's own controller is exposed |
| `GET /v1/routing/proxy-groups` | `Observe` | Proxy groups in configuration order, with members and selection |
| `PUT /v1/routing/proxy-groups/{groupName}/selection` | `Control` | Select a member of a selector group |
| `GET /v1/engine/ui` | `Observe` | Whether the engine's own web UI is open |
| `POST /v1/engine/ui/open` | `Administer` | Open it for a limited time; answers with a secret, once |
| `POST /v1/engine/ui/close` | `Administer` | Close it at once |
| `GET /v1/admin/control-audit` | `Administer` | Recent control actions, newest first |

Permissions are independent: `Control` does not imply `Observe`. Failures the model defines come back as
problem documents: 400 invalid value, 404 not found, 409 refused in the current state, 503 engine unavailable.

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
switchboard [--data-dir <path>] db migrate
switchboard [--data-dir <path>] token issue --name <name> --permission <Observe|Control|Administer>...
                                            [--expires-in-days <n> | --never-expires]
switchboard [--data-dir <path>] token list
switchboard [--data-dir <path>] token revoke <id>
```

The CLI has no login. It is authorised by being run as the account that owns the data directory, which is why
there is no HTTP endpoint that can create a token.

## Configuration

| Setting | Default | Meaning |
| --- | --- | --- |
| `App:Port` | `7780` | Loopback port of the API. The address is not configurable. |
| `App:MigrateDatabaseOnStartup` | `true` | Apply pending migrations when the daemon starts |
| `App:LogLevel` | `Information` | Minimum log level |
| `Storage:DataDirectory` | `SWITCHBOARD_DATA_DIR`, then the per-user application data directory | Holds `switchboard.db` |
| `Mihomo:Controller` | `http://127.0.0.1:9090` | `unix:/absolute/path.sock` or a loopback HTTP address |
| `Mihomo:Secret` | none | The controller's bearer secret; supply it as `Mihomo__Secret` in the environment |
| `Mihomo:WatchedTcpControllers` | `http://127.0.0.1:9090` | Loopback addresses probed, without a secret, to see whether a controller answers there |
| `EngineUi:Enabled` | `false` | Whether this daemon may open the gateway to the engine's own web UI at all |
| `EngineUi:Port` | `9090` | Loopback port of that gateway while it is open |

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
  README.md  HOW-IT-WORKS.md  WHAT-THE-INSTALLER-DOES.md  INSTALL.md  OPERATING.md  manifest.json
```

Each of the four programs is a single executable that runs on the system's .NET runtime.

```sh
# Build a release into local/releases/, which Git ignores. Building needs Node, for the dashboard, and a mihomo
# binary, because the zip is only kept if it passes tools/verify-release.cs: unzipped, installed into a sandbox
# by its own installer, every program started and used against a real engine on test ports.
dotnet run --file tools/bundle.cs -- --version 0.2.0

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

After a takeover the dashboard is at `http://127.0.0.1:7781`.

The installer finds the running engine, its binary, and its configuration by itself. It adopts the configuration
by copying it and switching off, in the copy, every setting through which the file could open a controller. It
changes nothing else, and it refuses a file it cannot handle safely.

The programs are signed ad hoc and are not notarised. The release's `INSTALL.md` says what macOS may do with
such programs and what to do then.

To rehearse without root and without installing anything, add `--sandbox-root <an empty directory>` and name a
made-up engine home with `--engine-home`.

`dotnet run --file tools/container-check.cs` runs the three programs in a clean Linux container with Podman:
the engine as real root with a tunnel, the daemon and the web gateway under accounts of their own, and checks
what each account can and cannot reach. It does not cover the installer, which is macOS's.

## How it is built

Three principles shape the code.

**Domain-driven design.** Four bounded contexts, repeated as folders in every layer: **Access** (who may use
SwitchBoard), **Routing** (proxy groups and their selection), **Engine** (the supervised process), and **Audit**
(the record of control actions). mihomo sits behind an anti-corruption layer and the domain never sees its names.

**Messaging, with [Wolverine](https://wolverinefx.net).** Every use case is a message. Hosts build a request
from application contracts and send it through the bus; one static handler does the work; domain events are
published to local queues. Policies that must hold for every command, such as auditing, are bus middleware. The
code Wolverine weaves around each handler is generated ahead of time and committed, so nothing is generated or
compiled at runtime.

**Failures as values, with
[CSharpFunctionalExtensions](https://github.com/vkhorikov/CSharpFunctionalExtensions).** Anything the model
expects to go wrong is a `Result<T, Error>` with a typed error; something that may be absent is a `Maybe<T>`.
Exceptions are for defects.

## Solution layout

Projects are grouped by what they are. Everything that can be started is in `src/executables`.

```
src/
  domain/         SwitchBoard.Shared, SwitchBoard.Domain.Shared, SwitchBoard.Domain
  application/    SwitchBoard.Application.Contracts, SwitchBoard.Application
  adapters/       SwitchBoard.Persistence, SwitchBoard.Engine.Mihomo, SwitchBoard.Engine.Mihomo.WebUi
  executables/    SwitchBoard.Daemon, SwitchBoard.Cli, SwitchBoard.WebGateway, SwitchBoard.Installer
dashboard/        the React dashboard; not .NET
tests/            one project per thing tested
tools/            SwitchBoard.CodeGen, bundle.cs, verify-release.cs, container-check.cs
deploy/macos/     launchd templates the installer fills in
deploy/bundle/    the documents that ship in every release
```

**domain**

- `SwitchBoard.Shared` is the shared kernel: the aggregate base type and the `Error` hierarchy.
- `SwitchBoard.Domain.Shared` holds the enums and limits that contracts and the domain share.
- `SwitchBoard.Domain` holds aggregates, value objects, domain events, and the ports the domain needs.

**application**

- `SwitchBoard.Application.Contracts` holds the messages and DTOs hosts are allowed to use.
- `SwitchBoard.Application` holds the Wolverine handlers, the audit middleware, the bus configuration, and the
  generated pipeline code.

**adapters**

- `SwitchBoard.Persistence` owns the EF Core SQLite model, repositories, migrations, and the data directory.
- `SwitchBoard.Engine.Mihomo` is the anti-corruption layer. It is the only assembly that knows mihomo's API.
- `SwitchBoard.Engine.Mihomo.WebUi` is the gateway to the engine's own web UI: the one place that relays the
  engine's protocol instead of translating it.

**executables**

- `SwitchBoard.Daemon` is the FastEndpoints host: transport, authentication, authorisation. Unprivileged.
- `SwitchBoard.Cli` is the operator CLI. Unprivileged.
- `SwitchBoard.WebGateway` serves the dashboard and passes API calls to the daemon. Unprivileged, and it
  references none of the projects above: it is a client of the HTTP API like any other.
- `SwitchBoard.Installer` is the installer. It is the one program that runs as root, so it too references none of
  the projects above and has a single package dependency.

`tests/SwitchBoard.Integration.Tests/ArchitectureTests.cs` fails the build when an assembly takes a dependency
these boundaries do not allow, when a request lacks its one handler, when a command would escape auditing, when
something that can be started is not in `src/executables`, or when something switches a warning off.

## Security model

SwitchBoard steers a root process, so the rules below are enforced in code and marked there with
`SECURITY INVARIANT` comments. Do not remove or weaken one without recording why.

- The daemon and the CLI refuse to run as root, and nothing on the unprivileged side can start a process.
- No compiler ships with either host, and nothing joins the bus by being discovered in an assembly scan.
- The API listens on loopback only. No setting widens that.
- Authorisation is deny-by-default, and a test fails if any endpoint other than `/health` lacks a permission.
- Tokens are 256 random bits. Only a SHA-256 digest is stored, comparison is constant time, and a token is
  accepted only in the `Authorization` header. Messages that carry a secret never print it.
- The data directory is owner-only. Whoever can write the database can mint tokens, so its permissions are the
  gate for token administration.
- The engine adapter is an allowlist of controller calls. It cannot upgrade, restart, or reconfigure the engine,
  and it never forwards a caller-chosen path.
- The controller must be local: a Unix socket or a loopback address. Controller traffic uses no proxy, follows no
  redirect, and sends no cookies.
- A selection reaches the engine only after the engine itself listed both the group and the member.
- Every control command is audited by the bus, whether it succeeded, was refused, failed, or threw, and the
  audit write cannot be cancelled by the caller.
- The engine's own web UI is closed unless an `Administer` token opens it: then a loopback listener exists for a
  limited time, admits only the holder of a secret made for that opening, and relays an allowlist of calls.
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

SwitchBoard's tokens guard the engine only while nothing else can reach the engine's controller. `GET /v1/engine`
says whether that holds, and the dashboard warns when it does not. An engine that still listens on TCP without a
secret can be driven directly by any local process; installing SwitchBoard is what closes that.

## Not built yet

- Upgrading the engine binary of an installed system.
- The root broker: a small helper for starting and stopping the engine and installing validated configuration.
- Managed configuration with revisions and rollback; durable messaging.
- Routing mode and tunnel controls, pinning in fallback and url-test groups, live traffic and connections.
