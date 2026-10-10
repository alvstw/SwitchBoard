This is a new service with no legacy compatibility requirement. Prefer clean foundations over compatibility shims.

SwitchBoard steers a proxy engine that runs as root. Treat every change as security-relevant until shown otherwise.

# Ground Rules
- Always use UTC.
- Always use the latest stable version when introducing a new dependency, then commit the updated lock files.
- Adopt ABP-style conventions without taking a dependency on ABP.
- Always align namespace with folder structure.
- Always generate EF migrations with CLI instead of hand-authoring them.
- Always use strongly typed FastEndpoints contracts through `Endpoint<TRequest, Results<...>>`.
- Warnings are errors, in every project and configuration, and in the dashboard. Never switch one off: no
  `NoWarn`, no pragma, no suppression attribute, no inline lint exemption. Fix the cause.
- Do not use string-backed enum patterns. Use strongly typed enums instead; persisted enum values are never
  renumbered.
- Projects live at `src/<group>/<Project>/`, in one of four groups: `domain`, `application`, `adapters`,
  `executables`. Anything that can be started goes in `src/executables` and nothing else does. Add a new
  project to `SwitchBoard.slnx` under the folder of its group.
- Do not create `docs/`. Design and operations records live in the Git-ignored `./local/` store; read
  `local/README.md` first and keep the store current when behaviour changes.

# Domain-Driven Design
- The domain model drives the design. Start a change in `SwitchBoard.Domain`, in the language of
  `local/design/domain-model.md`.
- Four bounded contexts: Access, Routing, Engine, Audit. Every layer repeats them as folders.
- State changes go through aggregate methods, which return what happened: a result, an event, or nothing.
  Aggregates refer to each other by identity only.
- Wrap identifiers and constrained text in value objects with a private constructor and a `Create` that returns
  a result; validate there, not in callers.
- The domain never sees mihomo's names or payloads. Translate in `SwitchBoard.Engine.Mihomo` and nowhere else.
- "Dashboard" means SwitchBoard's own React app and nothing else. mihomo's built-in web interface is the
  "engine UI". Do not name anything in .NET a dashboard.

# Messaging (Wolverine)
- Every use case is a message with exactly one handler. Hosts reach the application only through
  `IMessageBus.RequestAsync`; they never call a handler, a repository, or the engine adapter.
- A request is a record in `SwitchBoard.Application.Contracts` implementing `IQuery<T>` or `ICommand<T>`. Every
  command also implements `IControlCommand` and is audited; no query is.
- A handler is a public static class ending in `Handler` with a static `Handle` method, in the context's folder
  of `SwitchBoard.Application`. It answers with `Result<T, Error>` and returns domain events in
  `OutgoingMessages`.
- A control command handler takes the `ControlActionTrace` and ends with `return trace.Complete(result)`. It
  never writes audit entries itself.
- Do not chain handlers to build a workflow. One message, one handler; use events for what follows.
- After changing a handler signature, adding or removing a handler, or changing a middleware or bus policy, run
  `dotnet run --project tools/SwitchBoard.CodeGen` and commit the regenerated files. Never edit generated files.
- Keep `TypeLoadMode.Static` and manual extension discovery. Do not reference `WolverineFx.RuntimeCompilation`.
- A message that carries a secret overrides `ToString` to redact it and is never published to a queue.

# Results (CSharpFunctionalExtensions)
- An expected failure is a `Result<T, Error>` or `UnitResult<Error>`; something that may be absent is a
  `Maybe<T>`. Do not throw for either, and do not return null for the second.
- Each kind of failure is its own `Error` subtype in `SwitchBoard.Shared` or the context's folder of the domain.
  Never branch on message text.
- Exceptions are for defects: a null argument, an impossible state, corrupt stored data.
- Use `Bind`, `Map`, `Tap`, and `Check` where the steps are linear; write plain statements where they are not.

# Security Rules
- Preserve every `SECURITY INVARIANT` comment and the behaviour it describes. Changing one requires an entry in
  `local/design/decisions.md`.
- Nothing on the unprivileged side runs as root, starts a process, or shells out.
- The API listens on loopback only. Do not add a setting that changes the bind address.
- Every endpoint except `/health` demands a permission. Tokens are accepted only in the `Authorization` header.
- `MihomoApiClient` is an allowlist. Adding a controller call is a security decision: record it in
  `local/design/security.md` first. Never add a call that upgrades, restarts, or reconfigures the engine from a
  caller-supplied path or payload.
- Never log, store, or return a token secret, the engine's secret, or raw engine error text.
- Never read, copy, or commit a mihomo configuration file. They contain private keys. Tests and rehearsals use
  made-up ones.
- Nothing under `deploy/` is applied by building or testing. Installing is an administrator's deliberate act.
- The engine's own controller is SwitchBoard's to control: the installer closes it, the daemon reports whether
  anything else can reach it, and nothing reopens it. The engine UI is reached only through the gateway in
  `SwitchBoard.Engine.Mihomo.WebUi`, whose relayed calls are an allowlist recorded in `local/design/security.md`.
- The installer is the one program that runs as root. It references nothing of the runtime and takes no new
  package. Everything it does to the machine goes through `ISystem`. Run it for real only on the owner's word;
  otherwise use `plan` or `--sandbox-root`.
- The dashboard reaches the system only through the daemon's API, sends its token only in the `Authorization`
  header, and renders text only.
- The web gateway is what a browser talks to, so it stays small and holds nothing: no token, no secret, no
  reference to any other SwitchBoard assembly. It passes on only `/health` and `/v1/`, adds nothing to a
  request, and listens on loopback only. Do not give it a setting that names another machine, a credential of
  its own, or an endpoint of its own. If the dashboard needs something, the daemon's API gains it.
- The daemon serves no files. Static content belongs to the web gateway.

# Default Stack
- .NET 10, FastEndpoints, Wolverine, CSharpFunctionalExtensions, Serilog, EF Core, SQLite.
- The dashboard is React, TypeScript, and Vite, in `dashboard/`. It is not a .NET project. Keep its dependencies
  few and its lock file committed. It must run under the web gateway's content security policy: no inline
  script or style, nothing loaded from another origin.
- Scripts are C# file-based apps, run with `dotnet run --file`.
- OpenAPI with Scalar as the API reference UI, in Development only.
- Operator CLI built on `System.CommandLine`; it hosts the same bus and also migrates the database.
- xUnit. Handlers are tested as functions with fakes; the started bus, the store, and the CLI are tested in
  `SwitchBoard.Integration.Tests`; API tests host the real daemon in memory with a fake engine. Tests never touch
  a real engine. The installer is tested in its own sandbox mode with scripted accounts, processes, and launchd.
- The dashboard's tests run on Node's own test runner; `npm run check` is its build gate.

# Project Boundaries
- `src/domain/SwitchBoard.Shared`: shared kernel. Aggregate base type and the `Error` hierarchy.
- `src/domain/SwitchBoard.Domain.Shared`: enums and limits shared by contracts and the domain.
- `src/domain/SwitchBoard.Domain`: aggregates, value objects, domain events, repository and gateway ports. No framework
  references beyond CSharpFunctionalExtensions.
- `src/application/SwitchBoard.Application.Contracts`: messages and DTOs used by Daemon and Cli. No Wolverine reference.
- `src/application/SwitchBoard.Application`: handlers, audit middleware, bus configuration, generated pipeline code.
- `src/adapters/SwitchBoard.Persistence`: EF Core context, mappings, repositories, migrations, data directory.
- `src/adapters/SwitchBoard.Engine.Mihomo`: anti-corruption layer for mihomo's controller.
- `src/adapters/SwitchBoard.Engine.Mihomo.WebUi`: the gateway to the engine UI. The only assembly that relays the
  engine's protocol, and the only one that references a reverse proxy.
- `src/executables/SwitchBoard.Daemon`: HTTP host, endpoints, authentication, authorisation.
- `src/executables/SwitchBoard.Cli`: operator CLI.
- `src/executables/SwitchBoard.WebGateway`: serves the built dashboard and passes API calls to the daemon.
  Unprivileged; references no other SwitchBoard project.
- `src/executables/SwitchBoard.Installer`: the installer. Stands apart from every other assembly.
- `dashboard`: the React dashboard. Uses the daemon's HTTP API only, through the web gateway.
- `tools/SwitchBoard.CodeGen`: regenerates the handler pipeline code. Not shipped.
- `tools/bundle.cs`: builds a release into `local/releases/`. A release is a zip that unpacks into five parts,
  `installer/`, `daemon/`, `cli/`, `web/`, and `dashboard/`, with the release documents and a manifest beside
  them. Each of the four programs is one executable. Do not merge the parts into one file or one program. A
  version that has been handed over or installed is never rebuilt, unless the owner says to replace it.
- `tools/verify-release.cs`: proves a release works by using it: unzips it, installs it into a sandbox with its
  own installer, and runs every program in it against a real engine on test ports. The bundle tool runs it and
  does not keep a release that fails. Extend it when a release gains something a user can do.
- `tools/container-check.cs` and `tools/container-check/`: run the programs in a clean Linux container under
  their own accounts, with the engine as root. Needs Podman.
- `deploy/macos`: launchd templates for the engine, the daemon, and the web gateway, and the CLI wrapper, which
  the installer fills in.
- `deploy/bundle`: the documents that ship at the top of every release, for a first-time user. They are the one
  exception to "no docs directory". Keep them generic, with nothing of any one machine in them, and change them
  in the same piece of work as the behaviour they describe: `ReleaseDocumentTests` ties their commands, options,
  defaults, paths, owners, and modes to the installer's own. Write every command out in full. Never keep a
  command in a shell variable and then run the variable: the default shell on a Mac does not split it.
- `tests/*`: domain, application, engine adapter, API, and integration coverage, plus the architecture tests
  that enforce these boundaries and the messaging rules.

# Verified Commands
- `dotnet build SwitchBoard.slnx`
- `dotnet test SwitchBoard.slnx`
- `dotnet format SwitchBoard.slnx --verify-no-changes`
- `dotnet run --project tools/SwitchBoard.CodeGen`
- `dotnet run --project src/executables/SwitchBoard.Cli -- db migrate`
- `dotnet run --project src/executables/SwitchBoard.Daemon`
- `dotnet ef migrations add <Name> --project src/adapters/SwitchBoard.Persistence --startup-project src/adapters/SwitchBoard.Persistence --output-dir Migrations`
- `dotnet run --file tools/bundle.cs -- --version <name>`
- `dotnet run --file tools/verify-release.cs -- <release zip>`
- `<release folder>/installer/switchboard-install plan`
- `<release folder>/installer/switchboard-install stage --sandbox-root <directory> --engine-binary <file> --engine-home <directory>`
- `npm ci && npm run check` in `dashboard`
- `npm run dev` in `dashboard`
- `npm run build` in `dashboard`, then `Web__DashboardDirectory="$PWD/dashboard/dist" dotnet run --project src/executables/SwitchBoard.WebGateway`
