# Verified Commands

Read this when you are about to build, test, run a tool, or start a program. Each of these is known to work as written.

- `dotnet build SwitchBoard.slnx`
- `dotnet test SwitchBoard.slnx`
- `dotnet format SwitchBoard.slnx --verify-no-changes`
- `dotnet run --project tools/SwitchBoard.CodeGen`
- `dotnet run --project src/executables/SwitchBoard.Cli -- platform db migrate`
- `dotnet run --project src/executables/SwitchBoard.Daemon`
- `dotnet run --project src/executables/SwitchBoard.Cli -- network recovery mode show`
- `dotnet run --project src/executables/SwitchBoard.Cli -- --data-dir <directory> machine posture show`: reads this Mac's
  posture there and then, as the account that runs it, and stores nothing. Name a data directory of your own.
- `dotnet ef migrations add <Name> --project src/platform/SwitchBoard.Platform.Persistence --startup-project src/platform/SwitchBoard.Platform.Persistence --output-dir Migrations`
- `dotnet ef migrations add <Name> --project src/modules/Network/SwitchBoard.Network.Persistence --startup-project src/modules/Network/SwitchBoard.Network.Persistence --output-dir Migrations`
- `dotnet run --file tools/release.cs -- status`: what the tree says of the version being worked on. Changes nothing.
- `dotnet run --file tools/release.cs -- set <version>`: writes `VERSION`.
- `dotnet run --file tools/release.cs -- build [--output <directory>]`: the four programs and the documents, to try
  by hand, in `local/try`. Not a release.
- `dotnet run --file tools/release.cs -- bundle`: builds the version's release, verifies it, and deletes it: a check.
- `dotnet run --file tools/release.cs -- adhoc`: builds, verifies, and keeps an ad-hoc release of the tree as it is.
  That, and nothing under a version's name, is what is kept from a build made here.
- `dotnet run --file tools/release.cs -- bundle --keep --engine-binary <file>`: the version's release, kept in
  `local/releases`. It is the word GitHub's runner runs on the version's tag, and it is refused anywhere but on
  the tag's own commit, with no change in the tree and the upgrade proven: the version's release is the one
  GitHub builds from the tag.
- `dotnet run --file tools/release.cs -- verify <release zip> [--from <earlier release zip>]`: with `--from`, it also
  installs that earlier release with its own installer and has this one upgrade it, go back, and upgrade again.
- `dotnet run --file tools/release.cs -- tag [--write]`: builds the commit, copied out of Git, as a release, verifies
  it, and prints the command that tags it; with `--write` it makes the tag. It never pushes: pushing the tag is the
  owner's, and is the go-ahead for the release.
- `dotnet run --file tools/release.cs -- upgrades-from` and `dotnet run --file tools/release.cs -- notes`: for the
  workflow that publishes. The version an upgrade is proven from, and this version's section of the release
  notes; each prints that and nothing else.
- `dotnet run --file tools/watch-check.cs`
- `<release folder>/installer/switchboard-install plan`
- `<release folder>/installer/switchboard-install stage --sandbox-root <directory> --engine-binary <file> --engine-home <directory>`
- `npm ci && npm run check` in `dashboard`
- `npm run dev` in `dashboard`
- `npm run build` in `dashboard`, then `Web__DashboardDirectory="$PWD/dashboard/dist" dotnet run --project src/executables/SwitchBoard.WebGateway`
