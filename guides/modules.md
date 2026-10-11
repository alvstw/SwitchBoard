# Modules

Read this when you add or move a project, add a reference from one project to another, or add a module.

SwitchBoard is a management service for a Mac and grows by module. A module is one capability, delivered whole:
its model, its routes, its command words, its pages on the dashboard. The first is `Network`; the second is
`Machine`. A module's name is the code's word. What a person is shown is the feature's name: Managed Network.
What every module needs is the platform, which is built in a module's shape and is not one.

- Projects live in six groups under `src`: `foundation`, `platform`, `modules`, `composition`, `executables`,
  `executables-rootful`. A project sits at `src/<group>/<Project>/`, and a module's at
  `src/modules/<Module>/<Project>/`. Anything that can be started goes in `src/executables`, or in
  `src/executables-rootful` if it runs as root, and nothing else goes in either. `foundation` holds what every
  program may use, the ones that run as root included, so a project there has no package and no project
  reference at all. Add a new project to `SwitchBoard.slnx` under the folder of its group. The rest of this
  guide says what the other groups are.
- **Owner first, then role.** Every project under `src/platform` belongs to the platform, and every project
  under `src/modules/<Name>` to the module of that name. A project is named `SwitchBoard.<Owner>.<Role>`, and
  its namespaces start with its name. The kernel, `SwitchBoard.Kernel`, is the platform's.
- **Every owner has the same roles**, so that knowing one module is knowing the next. `Contracts` holds values:
  messages, what they answer, enums, and limits. `Abstractions` holds the ports other owners are handed.
  `Domain` holds the pure model. `Internal` holds the owner's private ports and what they exchange.
  `Application` holds the handlers and the one class composition calls, `<Owner>Module`. An adapter is named
  for what it adapts to.
- **`Contracts` and `Abstractions` are an owner's public face**, and the kernel with them. Everything else is
  private to its owner. A private type is `public` in C#, because the owner's own projects share it, and
  private in fact, because no other project may reference the project it is in.
- **A reference to a private project carries `PrivateAssets="compile"`**, in every project that is not a test,
  and no other reference does. It stops there: whatever references the referencing project ships the private
  assembly and cannot name anything in it.
- **Three kinds of project reference something private**: the owner's own projects, composition, and tests.
  One exception is written down, in `Directory.Build.targets` and in `ArchitectureTests`: the daemon references
  the gateway to the engine UI, because that adapter has to listen for a browser. Another exception is a
  decision for `local/design/decisions.md` first, not an edit.
- **Nothing but a test is built on a test**, because a test may reference everything private.
- **The platform references no module.** A module may use the platform's public face and another module's. It
  reaches another owner by sending a message that owner's contracts declare, never by calling it. One value
  of the platform's still names a module's actions, `ControlActionKind`: an audited action added to a module
  is added there too. That is a debt recorded in `local/design/structure.md`, not a pattern to repeat.
- **A public face names nothing private**, its own owner's included, and a model holds no port: a port is an
  interface in `Internal`, or in `Abstractions` when other owners are handed it.
- **Composition names the modules.** `SwitchBoard.Composition` is the only project that references every
  owner's private projects. A module is part of SwitchBoard because `AddSwitchBoard` names it there, and for
  no other reason. The code the bus generates for every owner's handlers lives there too. `AddSwitchBoard` is
  the one thing composition shows a program; a second public member there is a way round every line above.
- **A program references composition and public faces.** It does not know how anything is stored or which
  engine there is.
- **An owner's tests use that owner and the public faces.** What the platform does with a module's command,
  such as recording it, is tested in the platform. The tests of a program and the tests of the whole stand
  outside every owner and may put a fake behind any port.
- **The build stops a project file that crosses one of these lines**, before anything compiles, with a code
  from SB1001 to SB1011. `ArchitectureTests` checks the same lines in what was compiled, and
  `BoundaryGuardTests` checks the build's own check. Never work around either: move the type, add a port to
  `Abstractions`, or send a message.
- **A project is what its place says it is.** A test is a project under `tests`, and only those declare
  `IsTestProject`. A program that runs as root is one under `src/executables-rootful`. Composition is the
  project of that name in `src/composition`. An exception names both of its ends by their place.
- **A project file lists packages and project references, and nothing that changes how it is built.** Our own
  assemblies are referenced as projects, never as built files. A project compiles the source files in its own
  folder and no one else's. It defines no target, imports nothing, and does not opt out of
  `Directory.Build.targets`; the repository holds no file of build options that is read by itself.
- **To add a module**: create `src/modules/<Name>` with `Contracts`, `Domain`, `Internal`, and `Application`
  projects; give `Application` a `<Name>Module` with `Add<Name>Module` and `ConfigureMessaging`; name both in
  composition; add the projects to `SwitchBoard.slnx`, to the table in `ArchitectureTests`, and to
  `guides/projects.md`; regenerate the pipeline code; and put its tests under `tests/modules/<Name>`.
