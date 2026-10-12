# Project Boundaries

Read this when you need to know what a project, a tool, or a directory is for, or when you add one: every project is described here.

- `src/foundation/SwitchBoard.Output`: the output interface every program writes through, and its plain
  implementation. Depends on nothing, so that a program that runs as root can use it.
- `src/foundation/SwitchBoard.Transport`: what the programs share about how they reach each other: the
  identities the installer makes, what a certificate of SwitchBoard's may be, the binding of a client to the
  daemon's key, and the sockets launchd holds. No package and no reference: the installer uses it.
- `src/platform/SwitchBoard.Kernel`: the kernel. The aggregate base type and the `Error` hierarchy, which every
  owner's model is written in. No framework reference beyond CSharpFunctionalExtensions.
- `src/platform/SwitchBoard.Platform.Contracts`: the platform's values: the access and audit messages and what
  they answer, permissions, the kinds of request, and limits. No package at all.
- `src/platform/SwitchBoard.Platform.Abstractions`: the platform's ports, handed to every owner's handlers and
  to every program: `ControlActionTrace`, `IMessageBus.RequestAsync`, where the store is and how it is
  brought up to date, how much it keeps, its journal, and the trimmer of it, which the daemon hosts.
- `src/platform/SwitchBoard.Platform.Domain`: private. Access tokens and the audit trail as a pure model:
  aggregates, value objects, and domain events, how much of each is kept and what goes, and the chain that
  links each audit entry to the one before it, with the rule that checks it.
- `src/platform/SwitchBoard.Platform.Internal`: private. The platform's repository ports, and the record of
  what the last verification of the audit trail found.
- `src/platform/SwitchBoard.Platform.Application`: private. The platform's handlers, the audit middleware, the
  trimming of the store and the verification of the audit trail that follows it, and `PlatformModule`.
- `src/platform/SwitchBoard.Platform.Persistence`: private. EF Core context, mappings, repositories, migrations,
  the data directory, the name of the store's file, and the store's journal. Its migrator brings the
  platform's tables up to date and then every other owner's, each through an `IStoreMigration`, and does
  nothing else: a store is made with the audit trail's chain in it.
- `src/modules/Network/SwitchBoard.Network.Contracts`: the network module's values: its messages and what they
  answer, the monitor's words: the kinds of probe, the readings, the diagnoses, the leak audit's: its
  checks, its kinds of finding, and why something could not be told, and those of this Mac's own routes:
  the checks, how much a finding matters, why one could not tell, where a gateway's hardware address was
  read, the kinds of change, and the caps. No package at all.
- `src/modules/Network/SwitchBoard.Network.Abstractions`: the network module's ports for programs:
  `INetworkMonitor` and `IRouteReader`, which the daemon hosts. References nothing.
- `src/modules/Network/SwitchBoard.Network.Domain`: private. The engine as SwitchBoard sees it, proxy groups, and
  their rules, the monitor's judgement: signals, the diagnosis, and the watch, the leak audit's rules
  over the engine as it is running, and the rules over this Mac's own routes: an address, a range, a
  route, a lease, the router the system resolved, the networks that are remembered, what changed between
  two readings, and the versions of macOS a source was verified on. A pure model.
- `src/modules/Network/SwitchBoard.Network.Internal`: private. The ports to the engine, its proxy groups, and its
  UI; the port every probe implements; where the recovery policy is kept; the monitor's settings; the
  port that says whether this Mac has a global IPv6 address; and the port this Mac's routes are read
  through, the one that says which macOS is running, and where what the routes show is kept.
- `src/modules/Network/SwitchBoard.Network.Application`: private. The module's handlers, the monitor's loop,
  what keeps in memory what this Mac's routes show and asks the source against a deadline, the loop that
  reads them again, and `NetworkModule`.
- `src/modules/Network/SwitchBoard.Network.Persistence`: private. The module's own tables in the one database:
  an EF Core context of its own, its mappings, its repositories, and its migrations, recorded in a history
  table of its own. The platform says where the database is and when it is brought up to date.
- `src/modules/Network/SwitchBoard.Network.Mihomo`: private. Anti-corruption layer for mihomo's controller, and
  the probes that only the engine can answer. It reads the engine for the leak audit, and is the one place
  that knows which of mihomo's answers shows what.
- `src/modules/Network/SwitchBoard.Network.MacOS`: private. The adapter to this Mac's own network: its interface
  table, its routing, its resolver. It holds the probes that ask from this Mac itself: its link, whether the
  engine's tunnel holds the traffic, the system resolver, the engine's proxy port, and the way a program's
  request takes. For the leak audit it says whether this Mac has a global IPv6 address. It is the source
  of this Mac's own routes: one call into the kernel for the route table and the neighbours, read as
  input, and a few into the system's configuration for the lease of the primary link and for the router
  the system resolved for it, each library named by its full path. It starts no program and changes no
  route. It knows nothing of mihomo; what it needs of the engine it asks through a port.
- `src/modules/Network/SwitchBoard.Network.Mihomo.WebUi`: private. The gateway to the engine UI. The only assembly
  that relays the engine's protocol, and the only one that references a reverse proxy. The daemon is the one
  program allowed to reference it.
- `src/modules/Machine/SwitchBoard.Machine.Contracts`: the machine module's values: its messages and what they
  answer, the words of posture: the protections, what a reading says, how it stands, and why one was not
  read, and the words of the watch for tampering: the watched sets, how a set stands against the baseline,
  and how a member changed. No package at all.
- `src/modules/Machine/SwitchBoard.Machine.Abstractions`: the machine module's ports for programs:
  `IPostureReader`, which the daemon hosts, and `IInventoryReader`, which reads the watched sets every fifteen
  minutes on a clock of its own, and which no program hosts yet. References nothing.
- `src/modules/Machine/SwitchBoard.Machine.Domain`: private. This Mac's posture as a pure model: a protection
  and which way its switch means, a reading of it, posture as every protection's latest reading, and the
  versions of macOS a source was verified on. And the watch for tampering: a member of a watched set, a
  reading of a set, the inventory of every set and its digest, and the baseline, the one aggregate, which
  approves and holds what it approved against what was read.
- `src/modules/Machine/SwitchBoard.Machine.Internal`: private. The port every source of posture implements, the
  port that says which macOS is running, and where posture is kept; the port every source of a watched set
  implements, where the inventory is kept, and where the baseline is stored.
- `src/modules/Machine/SwitchBoard.Machine.Application`: private. The module's handlers, what keeps posture and
  the inventory in memory and asks their sources against a deadline, the loops that read them again, and
  `MachineModule`.
- `src/modules/Machine/SwitchBoard.Machine.Persistence`: private. The module's own tables in the one database,
  the baseline's: an EF Core context of its own, its mappings, its repository, and its migrations, recorded in
  a history table of its own. The platform says where the database is and when it is brought up to date.
- `src/modules/Machine/SwitchBoard.Machine.MacOS`: private. The adapter to this Mac itself, and the only code of
  the module that asks macOS anything: one source for each thing read, the calls into the system's libraries,
  the reading of a file as input, and the module's own reader of property lists. It starts no program, opens
  no connection, and changes nothing.
- `src/composition/SwitchBoard.Composition`: names the modules and wires them: `AddSwitchBoard`, the bus
  configuration, and the generated pipeline code.
- `src/executables/SwitchBoard.Daemon`: HTTP host, endpoints, authentication, authorisation. It hosts what
  runs for as long as it does: the network monitor, the reading of this Mac's posture and of its routes, and
  the trimmer of the store. References composition, public faces, and the gateway to the engine UI.
  Published self-contained, with the runtime inside it, and compiled ahead of time.
- `src/executables/SwitchBoard.Cli`: operator CLI. References composition and public faces. Published as the
  daemon is.
- `src/executables/SwitchBoard.WebGateway`: serves the built dashboard and passes API calls to the daemon.
  Unprivileged. Of SwitchBoard's own it references `SwitchBoard.Transport` and nothing else, so it reaches
  neither the store, nor the bus, nor a module. Published as native code.
- `src/executables-rootful/SwitchBoard.Installer`: the installer. Stands apart from every other assembly. Its
  project file declares `RunsAsRoot`, and its packages are pinned in a list of its own beside it. Published as
  native code.
- `dashboard`: the React dashboard. Uses the daemon's HTTP API only, through the web gateway.
- `tools/SwitchBoard.CodeGen`: regenerates the handler pipeline code, through composition. Not shipped.
- `tools/release.cs`: the release tool, for a version's whole life, one word for each step. `status` says what
  the tree says and changes nothing. `set` writes the version being worked on into `VERSION`, the one place
  it is written. `build` publishes the four programs as a release has them, with the documents beside them,
  into `local/try`, to try by hand: not a release. `bundle` builds the version's release and verifies it, as
  a check that is deleted. `adhoc` builds, verifies, and keeps a dev build of the tree as it is, in
  `local/releases/dev/`. `verify` proves a release from its zip. `bump` works the next version out.
  `release` releases the version here: it builds the commit as a release, verifies it, keeps the zip in
  `local/releases/`, and tags it, and with `--elsewhere` it only proves and tags. `bundle --keep` builds
  the release of a version tagged that way, from its tag. `engine` fetches the engine a release is
  verified against, held to a SHA-256, and `publish`, on GitHub's runner only, publishes what was built
  there as the release of its tag. `guides/releases.md` has the rules it holds. A release is a zip that unpacks into five parts,
  `installer/`, `daemon/`, `cli/`, `web/`, and `dashboard/`, with the release documents and a manifest beside
  them. Each of the four programs is one executable. Do not merge the parts into one file or one program. A
  version that has been handed over or installed is never rebuilt, unless the owner says to replace it.
- `tools/check.cs`: the repository's checks, as one strict script: the locked restore, the build, the tests,
  the formatting, and the dashboard's install and check, in order, stopping at the first that fails. It
  takes no option. It is what "before saying it is done" means, on a Mac, and what the CI workflow runs.
- `tools/release-inputs.json`: the hash of every pack the SDK fetches at an exact version outside the lock
  files, for the programs a release publishes. A native program has the runtime from one of them inside it, a
  self-contained one has the whole runtime from another, and one more is the compiler that compiles a
  self-contained program ahead of time.
  The release tool does not build from a pack that is missing there or differs, and `DependencyTreeTests`
  holds the list to what is fetched today. Add a hash only after comparing it with the one nuget.org
  publishes for that package.
- `tools/release/children.cs`: the release tool's child environment, publication and recovery deadlines, and
  incremental output capture with a bounded drain. Included by the tool and exercised by its process tests.
- `tools/release/files.cs`: the release tool's zip identity, checked verification copies, temporary directories
  and keeping. Included by the tool and exercised by a fixture-owned file-based probe, with no package or project reference.
- `tools/release/verification.cs`: the release verification, a part of the release tool, which includes it;
  it is not run by itself. It proves a release works by using it: unzips it, starts a real engine by hand on
  test ports, and has the release's own installer adopt it into a sandbox, take over, check, upgrade, go back,
  and remove, standing in for launchd while it does. Every program in the release runs against that engine.
  The release tool runs it and does not keep a release that fails. Extend it when a release gains something a
  user can do, and when the installer gains a command or a step.
- `tools/watch-check.cs`: tries the network monitor against a real engine: a mihomo it starts by hand on test
  ports, whose exits and whose Internet are stand-ins it runs on loopback, and the daemon from the build
  output switched to watch. It breaks the world a piece at a time and checks each diagnosis, that no probe
  changed the engine's selection, and that nothing of ours is on a request. It touches no engine that is in
  use. Run it after changing a probe, the watch, or the diagnosis rules; extend it when a probe is added.
- `tools/identity.cs`: makes throwaway identities for a daemon and a gateway run from source, as the installer
  makes them on an installed Mac, and prints what each program is told. Neither program runs without one.
- `release/macos`: launchd templates for the engine, the daemon, and the web gateway, and the CLI wrapper, which
  the installer fills in.
- `release/documents`: the documents that ship at the top of every release, for a first-time user, and the release
  notes, for someone who already runs an earlier one. They are the one exception to "no docs directory". Keep them generic, with nothing of any one machine in them, and change them
  in the same piece of work as the behaviour they describe: `ReleaseDocumentTests` ties their commands, options,
  defaults, paths, owners, and modes to the installer's own. Write every command out in full. Never keep a
  command in a shell variable and then run the variable: the default shell on a Mac does not split it.
- `tests`: laid out as `src` is, so a test project sits where the thing it tests sits: `tests/platform`,
  `tests/modules`, `tests/executables`, `tests/executables-rootful`. `tests/SwitchBoard.Integration.Tests` is
  the one at the top, because it tests the whole: the started bus on a real store, the CLI, the architecture tests that
  enforce these boundaries and the messaging rules, and `AgentGuideTests`, which holds `AGENTS.md` and these guides
  to the repository.
