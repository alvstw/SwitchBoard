# Verified Commands

Read this when you are about to build, test, run a tool, or start a program. The local commands have been tried as written. Both workflows have run to their end on GitHub: the Release workflow as a rehearsal on a branch, and on a tag, where it built and published 0.3.0-beta.3.

- `dotnet run --file tools/check.cs`: the one command for "before saying it is done". The locked restore, the
  build, the tests, the formatting, and the dashboard's install and check, in that order; it stops at the first
  that fails, says which and how long each took, and takes no option, so none leaves a step out. Its steps,
  one at a time:
- `dotnet build SwitchBoard.slnx`
- `dotnet test SwitchBoard.slnx`
- `dotnet format SwitchBoard.slnx --verify-no-changes`
- `dotnet run --project tools/SwitchBoard.CodeGen`
- `dotnet run --project src/executables/SwitchBoard.Daemon`
- `dotnet run --project src/executables/SwitchBoard.Cli -- network recovery mode show`
- The store is brought up to date by whichever program opens it: the daemon at startup, and the command before a word that needs it.
- `dotnet run --project src/executables/SwitchBoard.Cli -- --data-dir <directory> machine posture show`: reads this Mac's
  posture there and then, as the account that runs it, and stores no posture. This source invocation brings
  its database up to date; name a data directory of your own. The installed `switchboard machine posture show`
  runs as the caller, without opening or making a store.
- `dotnet ef migrations add <Name> --project src/platform/SwitchBoard.Platform.Persistence --startup-project src/platform/SwitchBoard.Platform.Persistence --output-dir Migrations`
- `dotnet ef migrations add <Name> --project src/modules/Network/SwitchBoard.Network.Persistence --startup-project src/modules/Network/SwitchBoard.Network.Persistence --output-dir Migrations`
- `dotnet ef migrations add <Name> --project src/modules/Machine/SwitchBoard.Machine.Persistence --startup-project src/modules/Machine/SwitchBoard.Machine.Persistence --output-dir Migrations`
- `dotnet run --file tools/release.cs -- status`: what the tree says of the version being worked on. A tag or a
  publication record it cannot read is said in a line of its own, and the rest still is. Changes nothing.
- `dotnet run --file tools/release.cs -- set <version>`: writes `VERSION`.
- `dotnet run --file tools/release.cs -- bump <alpha|beta|release|patch|minor|major> [--alpha|--beta]`: works the
  next version out from the one that was released, and writes `VERSION`.
- `dotnet run --file tools/release.cs -- build [--output <directory>]`: the four programs and the documents, to try
  by hand, in `local/try`. Not a release.
- `dotnet run --file tools/release.cs -- bundle`: builds the version's release, verifies it, and deletes it: a check.
- `dotnet run --file tools/release.cs -- adhoc`: builds, verifies, and keeps a dev build of the tree as it is, named
  `<version>-dev.<its time of building>`, in `local/releases/dev`.
- `dotnet run --file tools/release.cs -- release`: releases the version, here, in one word. Builds the commit,
  copied out of Git, as a release, once; verifies it; keeps the zip in `local/releases`; and makes the tag, which
  names the zip and its SHA-256. It pushes nothing. Only once the owner has said so.
- `dotnet run --file tools/release.cs -- release --elsewhere`: the other of the two ways, for a version that is
  built on GitHub: proves the commit in the same way, upgrades and all, tags it, says in the tag which upgrades
  were proven, and keeps nothing.
- `dotnet run --file tools/release.cs -- bundle --keep --engine-binary <file>`: builds the release of a version that
  was tagged that way, from its tag, into `local/releases`. Refused anywhere but on the tag's own commit, with no
  change in the tree, and for a tag that names a release. It is what the Release workflow runs.
- `dotnet run --file tools/release.cs -- engine --into <directory>`: fetches the engine a release is verified
  against, where none is installed, held to the SHA-256 written in the tool. Prints the file's path alone.
- `dotnet run --no-build --file tools/release.cs -- publish`: in the Release workflow on GitHub's runner only. Publishes what
  `bundle --keep` built there as the GitHub release of its tag, with `gh`. Its step must supply the build hash
  as `SWITCHBOARD_RELEASE_SHA256`. Records the zip's name and SHA-256 in `published/v<version>` after both
  public files have read back; a retry can finish a missing record beside exactly these files. Refused
  anywhere else.
- `dotnet run --file tools/release.cs -- record <published zip>`: on a Mac, records its file, SHA-256 and
  version tag object in `published/v<version>`, then reads it back. Hold the zip to the release's digest on
  GitHub first: whoever runs it vouches for it. Asks GitHub nothing and pushes nothing.
- `dotnet run --file tools/release.cs -- verify <release zip> [--from <earlier release zip>]`: with `--from`, it also
  installs that earlier release with its own installer and has this one upgrade it, go back, and upgrade again.
- `dotnet run --file tools/watch-check.cs`
- `<release folder>/installer/switchboard-install plan`
- `<release folder>/installer/switchboard-install stage --sandbox-root <directory> --engine-binary <file> --engine-home <directory>`
- `npm ci && npm run check` in `dashboard`
- `npm run dev` in `dashboard`
- `npm run build` in `dashboard`, then `Web__DashboardDirectory="$PWD/dashboard/dist" dotnet run --project src/executables/SwitchBoard.WebGateway`
