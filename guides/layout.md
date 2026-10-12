# Layout

Read this when you need to know where something goes: a type, a file, a project, a test, a route, a command word, or a page.

## The repository

```
AGENTS.md               what binds every change; the index of the guides
guides/                 one guide for each kind of work
src/
  foundation/           what any program may use, root or not. References nothing, takes no package
  platform/             the kernel, and what every module needs: access, audit, the store
  modules/<Module>/     one module. Today: Network, Machine
  composition/          the one project that names the modules and wires them
  executables/          programs that run without privilege: the daemon, the command, the web gateway
  executables-rootful/  programs that run as root: the installer
tests/                  laid out as src is: platform/, modules/<Module>/, executables/, executables-rootful/
                        and SwitchBoard.Integration.Tests at the top, for the whole
dashboard/              the React dashboard. Not .NET
tools/                  the code generator, and the file-based tools: the checks, the release tool, and those
                        that try a part
release/                what a release carries besides the programs that are built. Nothing in it is applied
                        by building or testing
  documents/            the documents that ship in every release, which the release tool fills in
  RELEASE-NOTES-PRIVATE.md  the private release notes: every release there has been. In no release
  macos/                launchd templates and the command's wrapper, which the installer fills in
VERSION                 the version being worked on: one line, which the release tool reads and sets
.github/workflows/      what GitHub runs when a person starts it: the checks, and a release or its rehearsal.
                        Each only runs a script of tools/
local/                  the private store: designs, decisions, records. Ignored by Git
```

`release/` is everything a release carries that is not built from `src/` or `dashboard/`: the six documents
`tools/release.cs` fills in and puts at the top of every build it makes, and the job definitions and the
command's wrapper, which the installer carries and fills in on the Mac. It holds what is put into a release,
and never a release: those are kept in `local/releases`. It holds one file that no release carries, the private
release notes, `release/RELEASE-NOTES-PRIVATE.md`: they are about releases, so they are kept with them, and only
`release/documents` is copied into a release.

## An owner: the platform, or a module

Every owner has the same projects, named `SwitchBoard.<Owner>.<Role>`, so that knowing one is knowing the next.

| Role | Holds | Seen by |
| --- | --- | --- |
| `Contracts` | Values: messages and what they answer, enums, limits. No package | everything |
| `Abstractions` | Ports that code outside the owner is handed. Only where one is needed | everything |
| `Domain` | The pure model: aggregates, value objects, events, errors, decisions. No I/O, no clock | the owner |
| `Internal` | The owner's private ports and what they exchange: repositories, gateways, probes | the owner |
| `Application` | Handlers, and the one class composition calls, `<Owner>Module` | the owner |
| an adapter, named for what it adapts to | One technology: a store, an engine, the operating system | the owner |

- `Contracts`, `Abstractions`, and the kernel are the **public face**. Everything else is private to its
  owner, to composition, which wires it, and to tests.
- **There is one database, and each owner keeps its own tables in it.** A module that stores something has a
  `Persistence` project with a context of its own, a table prefix named for it, as `network_` and `machine_`,
  and migrations recorded in a history table of its own. It finds the database through the platform's
  `IStorageLocation` and registers an `IStoreMigration`, which the platform's migrator runs after its own. No
  owner maps, reads, or migrates another's tables.
- **A bounded context is a folder** of the same name in `Contracts`, `Domain`, `Internal`, and `Application`.
  `Domain` and `Internal` have no other folder. An adapter is laid out as its technology asks.
- **A namespace is its folder.** `src/modules/Network/SwitchBoard.Network.Domain/Routing/ProxyGroup.cs` is
  `SwitchBoard.Network.Domain.Routing.ProxyGroup`.

## Where it goes

| You are adding | It goes in |
| --- | --- |
| A message, what it answers, an enum, a limit | the owner's `Contracts`, in the context's folder |
| A rule, an aggregate, a value object, an event, an error type | the owner's `Domain`, in the context's folder |
| An interface the model's side needs implemented | the owner's `Internal`, in the context's folder |
| An interface a program is handed | the owner's `Abstractions` |
| A handler | the owner's `Application`, in the context's folder, as `<Message>Handler`. One that serves every context of its owner, as the trimming of the store does, in a folder named for what it is about |
| A message the owner sends to itself, which no program sends | the owner's `Application`, beside its handler |
| Something a program hosts for as long as it runs | a port in the owner's `Abstractions`, what runs in the owner's `Application`, and its host in `src/executables/SwitchBoard.Daemon/Hosting/` |
| Something that talks to mihomo | `SwitchBoard.Network.Mihomo`, and nowhere else |
| Something that asks this Mac: an interface, a route, a resolver | `SwitchBoard.Network.MacOS` |
| Something that reads this Mac's own state: a call into macOS, a file of its own, a property list | `SwitchBoard.Machine.MacOS`, one class for each source, behind `IProtectionSource`, or `IWatchedSetSource` for a watched set. What reads this Mac's network, its interfaces, its route table, its lease, is the Network module's and is in `SwitchBoard.Network.MacOS` |
| A table, a mapping, a migration | the owner's `Persistence` project: `SwitchBoard.Platform.Persistence`, `SwitchBoard.Network.Persistence`, `SwitchBoard.Machine.Persistence` |
| The registration of any of these | the owner's `<Owner>Module`, or the adapter's own `Add…` method; then `AddSwitchBoard` in composition names it |
| An HTTP route | `src/executables/SwitchBoard.Daemon/Endpoints/<Owner>/<Feature>/`, at `/v1/<owner>/<feature>/…` |
| A command word | `src/executables/SwitchBoard.Cli/Commands/<Owner>/<Feature>/`, as `switchboard <owner> <feature> … <verb>` |
| A page of the dashboard | The folder of its owner and feature, as the rail names them: under `dashboard/src/network/` or `dashboard/src/platform/`. What decides something and draws nothing goes in `dashboard/src/lib/`, with its test beside it; a component more than one page uses in `dashboard/src/ui/`; the frame around every page in `dashboard/src/frame/`; what the API answers, as types, in `dashboard/src/api.ts` |
| Anything that needs root | `src/executables-rootful`, after reading `guides/rootful.md` |
| A test | beside what it tests: a domain rule and its handler in the owner's test project; a route in the daemon's; a boundary, the bus, or the whole in `tests/SwitchBoard.Integration.Tests` |
| A reason, a design, a record of what was verified | `local/design/` or `local/operations/` |

- `guides/projects.md` describes every project. `guides/modules.md` has the rules the build enforces, and how
  to add a module. `guides/dependencies.md` says what each project may reference.
