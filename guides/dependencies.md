# Dependencies

Read this when you add a reference from one project to another, add or update a package, or need to know what a project may depend on.

Dependencies are allowed by list. The two lists are here. A reference or a package that is not in them is a
decision, recorded in `local/design/decisions.md`, and then an edit of this guide, of the project file, and of
the table in `ArchitectureTests`: in that order.

## What each project references, and the packages it takes

Names are without their `SwitchBoard.` prefix in the middle column. A test fails when a project file and its
row here differ, in either direction.

| Project | References | Packages |
| --- | --- | --- |
| `SwitchBoard.Output` | none | none |
| `SwitchBoard.Transport` | none | none |
| `SwitchBoard.Kernel` | none | `CSharpFunctionalExtensions` |
| `SwitchBoard.Platform.Abstractions` | `Kernel`, `Platform.Contracts` | `WolverineFx` |
| `SwitchBoard.Platform.Application` | `Kernel`, `Platform.Abstractions`, `Platform.Contracts`, `Platform.Domain`, `Platform.Internal` | `WolverineFx` |
| `SwitchBoard.Platform.Contracts` | none | none |
| `SwitchBoard.Platform.Domain` | `Kernel`, `Platform.Contracts` | none |
| `SwitchBoard.Platform.Internal` | `Kernel`, `Platform.Contracts`, `Platform.Domain` | none |
| `SwitchBoard.Platform.Persistence` | `Kernel`, `Platform.Abstractions`, `Platform.Contracts`, `Platform.Domain`, `Platform.Internal` | `Microsoft.EntityFrameworkCore.Design`, `Microsoft.EntityFrameworkCore.Sqlite` |
| `SwitchBoard.Network.Abstractions` | none | none |
| `SwitchBoard.Network.Application` | `Kernel`, `Network.Abstractions`, `Network.Contracts`, `Network.Domain`, `Network.Internal`, `Platform.Abstractions`, `Platform.Contracts` | `Microsoft.Extensions.Options.ConfigurationExtensions`, `WolverineFx` |
| `SwitchBoard.Network.Contracts` | `Platform.Contracts` | none |
| `SwitchBoard.Network.Domain` | `Kernel`, `Network.Contracts` | none |
| `SwitchBoard.Network.Internal` | `Kernel`, `Network.Contracts`, `Network.Domain` | none |
| `SwitchBoard.Network.MacOS` | `Network.Contracts`, `Network.Domain`, `Network.Internal` | `Microsoft.Extensions.Options.ConfigurationExtensions` |
| `SwitchBoard.Network.Persistence` | `Kernel`, `Network.Contracts`, `Network.Domain`, `Network.Internal`, `Platform.Abstractions` | `Microsoft.EntityFrameworkCore.Design`, `Microsoft.EntityFrameworkCore.Sqlite` |
| `SwitchBoard.Network.Mihomo` | `Kernel`, `Network.Contracts`, `Network.Domain`, `Network.Internal` | `Microsoft.Extensions.Http`, `Microsoft.Extensions.Options.ConfigurationExtensions` |
| `SwitchBoard.Network.Mihomo.WebUi` | `Kernel`, `Network.Contracts`, `Network.Domain`, `Network.Internal`, `Network.Mihomo` | `Yarp.ReverseProxy` |
| `SwitchBoard.Machine.Abstractions` | none | none |
| `SwitchBoard.Machine.Application` | `Kernel`, `Machine.Abstractions`, `Machine.Contracts`, `Machine.Domain`, `Machine.Internal`, `Platform.Abstractions`, `Platform.Contracts` | `WolverineFx` |
| `SwitchBoard.Machine.Contracts` | `Platform.Contracts` | none |
| `SwitchBoard.Machine.Domain` | `Kernel`, `Machine.Contracts` | none |
| `SwitchBoard.Machine.Internal` | `Kernel`, `Machine.Contracts`, `Machine.Domain` | none |
| `SwitchBoard.Machine.Persistence` | `Kernel`, `Machine.Contracts`, `Machine.Domain`, `Machine.Internal`, `Platform.Abstractions` | `Microsoft.EntityFrameworkCore.Design`, `Microsoft.EntityFrameworkCore.Sqlite` |
| `SwitchBoard.Machine.MacOS` | `Kernel`, `Machine.Contracts`, `Machine.Domain`, `Machine.Internal` | `Microsoft.Extensions.Options.ConfigurationExtensions` |
| `SwitchBoard.Composition` | `Kernel`, `Machine.Application`, `Machine.Contracts`, `Machine.Domain`, `Machine.Internal`, `Machine.MacOS`, `Machine.Persistence`, `Network.Application`, `Network.Contracts`, `Network.Domain`, `Network.Internal`, `Network.MacOS`, `Network.Mihomo`, `Network.Persistence`, `Platform.Abstractions`, `Platform.Application`, `Platform.Contracts`, `Platform.Domain`, `Platform.Internal`, `Platform.Persistence` | `WolverineFx` |
| `SwitchBoard.Cli` | `Composition`, `Kernel`, `Machine.Contracts`, `Network.Contracts`, `Output`, `Platform.Abstractions`, `Platform.Contracts`, `Transport` | `Microsoft.Extensions.Hosting`, `Spectre.Console`, `System.CommandLine` |
| `SwitchBoard.Daemon` | `Composition`, `Kernel`, `Machine.Abstractions`, `Machine.Contracts`, `Network.Abstractions`, `Network.Contracts`, `Network.Mihomo.WebUi`, `Platform.Abstractions`, `Platform.Contracts`, `Transport` | `FastEndpoints`, `FastEndpoints.OpenApi`, `Scalar.AspNetCore`, `Serilog.AspNetCore` |
| `SwitchBoard.WebGateway` | `Transport` | `Yarp.ReverseProxy` |
| `SwitchBoard.Installer` | `Output`, `Transport` | `System.CommandLine` |
| `SwitchBoard.CodeGen` | `Composition` | none |

What the table comes to:

- **Foundation**: nothing at all. A program that runs as root uses it.
- **`Contracts` and `Abstractions`**: no private project, of their own owner or any other. A module's contracts
  may reference the platform's.
- **`Domain`**: the kernel and its own contracts. **`Internal`**: the same, and its own model.
- **`Application` and an adapter**: its own owner's projects, the kernel, and public faces. Never another
  owner's private project, never composition, never a program.
- **The platform**: no module.
- **Composition**: every owner's projects. It is the only one that may.
- **A program**: composition and public faces. One exception is written down: the daemon references the
  gateway to the engine UI.
- **A program that runs as root**: the foundation and nothing else of ours.
- **A reference to a private project carries `PrivateAssets="compile"`**, in every project that is not a test.
- **A test project** may reference what it tests, private projects included. Nothing but a test references a
  test.

The build refuses a project file that crosses one of these, before anything compiles: `guides/modules.md` has
the codes. `ArchitectureTests` checks the same in what was compiled.

## The packages, and where each may be used

Every version is in `Directory.Packages.props`, and every project has a lock file. A test fails when that
file and this list differ.

| Package | May be used in | For |
| --- | --- | --- |
| `CSharpFunctionalExtensions` | the kernel; whatever references the kernel has it from there | results, and values that may be absent |
| `CSharpFunctionalExtensions.Analyzers` | added by the build to every project that references the kernel, tests excepted | checks that a result is read only after it was checked |
| `WolverineFx` | the platform's `Abstractions`, each owner's `Application`, composition | the bus |
| `Microsoft.EntityFrameworkCore.Sqlite` | an owner's `Persistence` project | the store |
| `Microsoft.EntityFrameworkCore.Design` | an owner's `Persistence` project | generating migrations |
| `FastEndpoints` | the daemon | the API |
| `FastEndpoints.OpenApi` | the daemon | the API's description, in development |
| `Scalar.AspNetCore` | the daemon | the API reference, in development |
| `Serilog.AspNetCore` | the daemon | its log |
| `Yarp.ReverseProxy` | the web gateway; the gateway to the engine UI | passing requests on |
| `Spectre.Console` | the `switchboard` command | output on a terminal |
| `System.CommandLine` | every command-line program | parsing arguments |
| `Microsoft.Extensions.Hosting` | the `switchboard` command; tests | hosting the bus in a program that runs and ends |
| `Microsoft.Extensions.Http` | `SwitchBoard.Network.Mihomo` | the client that asks whether a controller answers |
| `Microsoft.Extensions.Options.ConfigurationExtensions` | an owner's `Application`; an adapter | reading settings, and what an adapter registers itself with |
| `Microsoft.Extensions.Options.DataAnnotations` | pinned; no project names it | a version for what comes with another package |
| `Microsoft.Extensions.DependencyInjection.Abstractions` | pinned; no project names it | a version for what comes with another package |
| `xunit` | tests | the tests |
| `xunit.runner.visualstudio` | tests | running them |
| `Microsoft.NET.Test.Sdk` | tests | running them |
| `Microsoft.AspNetCore.Mvc.Testing` | the daemon's tests | the daemon, started in memory |
| `Microsoft.Extensions.TimeProvider.Testing` | tests | a clock the test moves |

- **Technology stays where it belongs.** No model, contract, or port sees a database, a web framework, an HTTP
  client, a socket, or the bus. No project of the machine module sees the networking library at all: what it
  reads of this Mac is sent nowhere. Only an owner's `Persistence` project sees EF Core and SQLite. Only a program
  sees a web framework. Only the `switchboard` command sees a terminal library. `ArchitectureTests` lists, for
  every assembly, what it must stay free of.
- **A program that runs as root has a list of its own**, in the `Directory.Packages.props` beside its project
  file: today `System.CommandLine`, which brings nothing with it. Its lock file holds that and what compiles
  it to native code, and nothing else. `guides/rootful.md`.
- **The dashboard** takes `react`, `react-dom`, and `@base-ui/react` and nothing else at run time. Base UI
  gives the parts that are hard to make accessible by hand, a dialog, a toggle, an input, with no styling of
  its own; what is built on them is source in `dashboard/src/ui/`, not a package. Its tools are in
  `dashboard/package.json`, with exact versions, and its lock file is committed.

## Adding or updating one

- The latest stable version, in `Directory.Packages.props`, never in a project file.
- Then restore, and commit every lock file that changed with the change that needed it.
- A package for a program that runs as root, a package that would give an assembly a technology it is kept
  free of, or a reference that the build refuses, is not an edit. It is a decision for the owner first.
- A pack that the SDK fetches at an exact version outside the lock files has its hash in
  `tools/release-inputs.json`: add one only after comparing it with what nuget.org publishes.
