# Default Stack

Read this when you choose a library or a tool, decide how a program is published, add a script, or write anything that a program shows on a terminal.

- **SwitchBoard is a macOS-only app.** It is designed for a Mac, it is installed on a Mac, and its tests run
  on a Mac. Nothing is written for another system's sake: no second code path, no abstraction over what the
  operating system is, no setting for it, and no check of which system this is that exists only so that the
  code could run elsewhere. What a Mac offers, launchd, its security library, its own layout of a structure, is
  used directly and named as what it is. What can only be shown as root on a Mac is shown there, by the
  administrator, and not on another system in its place.
- .NET 10, FastEndpoints, Wolverine, CSharpFunctionalExtensions, Serilog, EF Core, SQLite.
- A local tool is a C# file-based script, run with `dotnet run --file`: everything in `tools/` that can be.
  A project only where one is needed, as for the code generator, which references the solution. What is
  installed on a Mac stays a compiled program. A script is one file. One that has a part too large to read
  with the rest includes it with `#:include`, from a folder named after the script, and then begins with
  `#!`, which the SDK asks of a script that includes another: `tools/release.cs` includes
  `tools/release/verification.cs`. No project file is added for that.
- The dashboard is React, TypeScript, and Vite, in `dashboard/`, styled with Tailwind 4 and built on Base UI's
  unstyled parts, with its own components as source. It is not a .NET project. Keep its dependencies few and
  its lock file committed. It must run under the web gateway's content security policy: no inline script or
  style, nothing loaded from another origin.
- OpenAPI with Scalar as the API reference UI, in Development only.
- A program is published as native code when its own project file says `PublishAot`; the release tool reads it
  there. Today that is the installer and the web gateway. In a native program nothing is found by looking a
  type up while it runs: options are checked by a generated validator, and JSON is written through a
  serializer context.
- **No program of a release needs a .NET runtime on the Mac.** A program is native code whenever its
  libraries allow it. One that cannot be, today the daemon and the `switchboard` command, because Entity
  Framework Core cannot, is published self-contained, with the whole runtime inside its one file, and
  compiled ahead of time, which is called ReadyToRun: its project file says `PublishReadyToRun`, so that the
  one restore of a release fetches the compiler, whose hash `tools/release-inputs.json` records. A program
  added later is native when its libraries allow it, and self-contained with ReadyToRun otherwise. Nothing
  the installer writes names a runtime, and the release verification starts every program where none can be
  found.
- **A self-contained program is not trimmed.** Trimming it reports warnings that are not ours to fix, first of
  all from Entity Framework Core, which says of itself that it is not compatible with trimming, and a
  warning is never switched off. Try it again when the libraries say they can be trimmed, with the mode that
  trims only what declares itself safe first, and keep it only when the whole release verification passes
  on the trimmed release.
- A native program can differ from the tested one with no warning at build time, because its tests run it the
  ordinary way. Whatever it does at its edges, a refusal, an error reply, a setting it rejects, is tried again
  in the release verification, `tools/release/verification.cs`, on the file a release ships, with no .NET
  runtime to be found. Every command the installer has is run that way there. Extend that when a native
  program gains such an edge.
- Every command-line program parses its arguments with `System.CommandLine`.
- Every program shows what it shows through one interface, `IOutput` in `SwitchBoard.Output`, root or not. A
  caller says what a thing is, a line, labelled fields, a listing, the outcome of a check, a value to copy,
  and in which tone; it never says how it looks. Text passed to it is data: shown whole, never obeyed as
  styling. A value that is copied or parsed, such as a token, is written exactly and alone on its line.
- There are two implementations and no third without a decision. `PlainOutput`, in the same library, is plain
  ASCII with no colour, no folded line, and listings as Markdown tables: it is what a program that runs as
  root writes, and what every other program writes when its output goes to a file or another program, so a
  script receives the same thing from the same code everywhere. `SpectreOutput` draws on a terminal for
  programs that are not root, and is the only code that names `Spectre.Console`.
- Never write to the console around `IOutput`, and never build a table or style text in a command. When
  output needs a shape it does not have, add the shape to the interface and to both implementations.
  `OutputTests` holds the behaviour and `DependencyTreeTests` holds the rule.
- A program that runs as root takes no terminal library, and no assembly of ours but a command-line program
  uses `Spectre.Console`.
- The operator CLI hosts the same bus and migrates the database when started with a store. Installed caller
  startup reads posture without resolving or migrating one; mistaken use of the store fails before finding
  a path. Help and the version start no host.
