# Release notes, private

Every release there has been, newest first: versions, betas, and alphas, each with when and where it was built
and what changed since the release before it. A build made to try something, a dev build, has no section
here. This file is in no release. What a user reads is `release/documents/RELEASE-NOTES.md`, which has the
versions only, and the beta being built while there is one.

## 0.3.0-beta.5

Release preparation authorized by the owner. Not released yet. The target follows published beta.4.

Since beta.4:

- Observe-only lifecycle evidence API with a default Unavailable source.
- Administer-only Restart reservation/submission/replay contracts; production remains Unavailable.
- Correlated Accepted/Uncertain audit observations, an additive v2 chain migration preserving v1 links,
  and audit-page filters/details. Completion requires an explicit corresponding observation.
- SDK 10.0.403, compiler/release packs 10.0.14, and transitive development Zod 4.6.6.
- Database-preserving rollback guide. The owner accepts beta.4's audit warnings and missing correlation
  while using retained beta.5 CLI verification. The genuine v1/v2/v1 history, revocation and re-upgrade
  rehearsal must pass before publication. No EF Down or pre-upgrade database replacement.

The source gate passed 5,036 .NET cases with four existing skips and 237 dashboard cases. A subsequent
rehearsal check also requires installer verification after re-upgrade; the final gate will include it.
The install reported 11 moderate development-tool advisories, all traced to minimatch. Independent
review found no publication blocker: the inspected callers use optimization level 1, while the advisory
affects level 2 or higher, and the release excludes the lint dependency tree. A supported parent update
remains a follow-up. Source review found no blocker to sandbox qualification. Release build/upgrades
and GitHub publication remain pending. No root broker/guard, native Restart or automatic terminal
audit delivery is enabled by this beta.

## 0.3.0-beta.4

Published 2026-10-12 UTC from commit `408909c`, by GitHub Release workflow run 38278775079.
The immutable prerelease holds `switchboard-0.3.0-beta.4-osx-arm64.zip`, SHA-256
`27d76e6198795c7e50a42ddcd63a04ade733493f9db656975359a2ec37085990`.
Publication is recorded by `published/v0.3.0-beta.4`; this preparation read back the public release,
its immutable flag and the tag record.

Since 0.3.0-beta.3:

- **The release tool records what GitHub published.** A release built there gets a second annotated tag,
  `published/v<version>`, on the commit its version tag is on, naming the zip, its SHA-256 and the version
  tag's object. `publish` writes it last, after the public release has read back as sent; the Publish job run
  again finishes a record that is missing; `record <zip>` makes the same tag on a Mac. The tool holds an
  earlier release's zip to the hash a tag names: the version's own tag when it was built on a Mac, its
  publication tag when GitHub built it. Before this, no version could be released after 0.3.0-beta.3,
  whose tag names no hash. The record of 0.3.0-beta.3 was made by `record` and is on GitHub.
- `status` says a tag or a record it cannot read in that tag's own line and goes on. Only what `gh` printed
  and then ended by itself is taken for its answer. With `--from`, which release a zip is comes from its
  file's name, nothing of it is read before its hash is held, and a path that is not a full one works.
- **The release tool's tests keep to their own repository.** Run from a Git worktree, where `.git` is a file,
  they had set the real repository's author and deleted its release tags. They now copy nothing named `.git`,
  stop before any Git command that writes unless the repository is their own folder's, and keep Git from
  looking above it.
- **The first piece of the Machine module's tamper watch is in, and does nothing yet**, as the owner ruled:
  the Tampering context, a store of its own with its first migration, and two handlers. No source reads a
  real set, nothing hosts the reading, and no route or command reaches the handlers. What a person can see of
  it is nothing; what an upgrade does differently is create two empty tables and a history table when the
  daemon or the command first opens the store.

Known:

- Publication later succeeded with immutable releases and its record. Failure-path and header/message
  coverage still comes from stand-ins; publication success does not prove every failure path.
- The tamper watch's first piece was reviewed and is not yet sound to build on: the baseline is read in two
  statements with no transaction; a read is cut at a number of rows with no sign that anything was cut; some
  stored values that are not understood still stand as approved; a stored row's type prints the identity;
  expected failures of the store come out as exceptions. None can be reached in this release. Its first
  migration ships here and is not edited afterwards: what the mends change in the tables comes as a new one.
- Moving to it from 0.3.0-beta.1, beta.2 or beta.3: `plan`, then `upgrade`, from the new folder. Tokens and
  the audit trail are kept.

## 0.3.0-beta.3

2026-10-12, commit `5a434a5`, tag `v0.3.0-beta.3`. The first release built on GitHub: proven and tagged on
the owner's Mac with `release --elsewhere`, then built from the tag, verified, and published by the Release
workflow, started on the tag by hand (run 38215034475). The first use of `publish`.
`switchboard-0.3.0-beta.3-osx-arm64.zip`, SHA-256 `2f242c8716a0ce8da9de785609ceccd91dce11c99fb50887c2ba5afd638839f2`.
A prerelease on GitHub, with the zip and its `.sha256`. No zip built here was kept or uploaded.

What was proven where. Here, before the tag: a build of the commit passed verification and upgraded from
0.2.1 and from 0.3.0-beta.2, and the tag says so. On GitHub: what was built there passed verification,
without an upgrade. Here again, afterwards: the published zip was downloaded, has the SHA-256 above, which is
the one the build job put out and the digest GitHub holds, and `verify` passed with it as an upgrade from
each of the two earlier zips. It has not been installed by an administrator.

Since 0.3.0-beta.2:

- `switchboard platform db migrate` is gone, and `platform db` with it, as the owner ruled: the store is
  brought up to date by whichever program opens it, the daemon when it starts and the command before any
  word that needs the store.
- On GitHub, since 2026-10-12, a rule holds every tag named `v*`: it cannot be moved or deleted, by anyone.
  It closes the time between `publish`'s last look at the tag and the opening of the release.
- Moving to it from 0.3.0-beta.1 or 0.3.0-beta.2: `plan`, then `upgrade`, from the new folder. Tokens and
  the audit trail are kept, since a beta and this release use the same store. The public notes do not say
  this: they hold versions only.

Known:

- The next version cannot be released yet. `release` proves an upgrade from the newest release below it,
  which is now this one, and holds that zip to the SHA-256 its tag names; the tag of a release built on
  GitHub names none, so the tool refuses, with the zip or without it.
- The two files on GitHub can be replaced by whoever may write to the repository. The rule on tags does not
  cover them, and nothing looks at them again after `publish` has read them back. GitHub's immutable
  releases were turned on for the repository afterwards; they hold releases published from then on, and
  not this one.
- `verify --from` with a path that is not a full one refuses, naming an earlier release with no name.
- On GitHub's runner, macOS 26.6.2, four tests of `Machine.MacOS.Tests` are skipped: they compare what two
  readers of this Mac's protections read with another way of asking, and those readers are verified on
  27.0.1 only.
- The .NET runtime and the SQLite binding inside the command and the daemon carry paths of the machines
  that built those two. No path of SwitchBoard's source, of the runner's checkout, or of the owner's Mac is
  in any program of the release.

## 0.3.0-beta.2

2026-10-12, commit `5b5c6eb`, tag `v0.3.0-beta.2`. Built on the owner's Mac, by the owner.
`switchboard-0.3.0-beta.2-osx-arm64.zip`, SHA-256 `e4cfebcc58518a7e3c41adf0470a0e9dcf7bcb2f172d499eb0f345346ee5caf3`.
Installed on the owner's Mac the same day, over 0.3.0-beta.1. The tag is on GitHub; no file of it is.
Tried there by the owner from the account that is not an administrator: the bare command and
`machine posture show` ask for no password, and a word that needs the store says why and then asks.

Since 0.3.0-beta.1:

- **The `switchboard` command asks for a password only where one is needed.** Nothing at all, `--version`
  alone, a request for help, the three words about the dashboard's certificate, and `machine posture show`
  run as whoever typed them, with no store. Every other word says why, then goes through `sudo -k` as
  before. The program holds the same list itself and, started as the caller, refuses every word that needs
  the store.
- What starts as the caller starts in an environment the script makes, through `/usr/bin/env -i`. The script
  is run by `/bin/dash`: under `/bin/sh`, an inherited `SHELLOPTS=noexec` made it run nothing and end with 0.
  Start-up hooks are off in the command, and it reads no response file.
- Help never acts: an exact `--help`, `-h`, or `-?` before the first `--` shows help whatever else is typed.
  Before, `token issue --name --help` issued a token named `--help`.
- An installed command takes no `--data-dir`. The bare command shows the help and ends with 0.
- The command says less: shorter descriptions, `network recovery mode set` prints the two fields only, and
  the line about Chrome no longer says what Chrome shows.
- The installer places every alpha below every beta and every beta below its version, and a dev build just
  below the version it leads to. It refuses a dev build's time that never was and a name with a line's end
  after it. A name offered over itself is the same release and is not read.
- Releases are made by C# scripts alone: `tools/release.cs` and `tools/check.cs`. Both workflows start only
  by hand and run nothing but those scripts. There are two release notes, this file and the public one.
- The release tool holds every earlier zip to a SHA-256 before it runs anything of it, the one of
  0.3.0-beta.1 written in the tool. A zip's hash is taken once and the zip is held to it where it is used:
  verification unpacks its own copy, and a zip is kept only if it still has that hash. This is against
  accident and against another account; a program running as the same account can change the source, the
  tools, or what is built before any hash is taken.
- The tool builds a kept release from the tag's commit copied out of Git, refuses a tag it cannot read, and
  relies on no question to Git that failed. A tag that names its release may say words after its two lines,
  as those of 0.2.0 and 0.2.1 do, and nothing is read from them.
- `publish` takes the build job's SHA-256 from its environment and never from a shell line, knows the release
  it made by its id, and holds the tag on GitHub to the one here before creating and again before opening.
  An ordinary child of it has one minute, the upload of an asset twelve minutes, everything together
  twenty minutes, and the report of what is on GitHub after a failure thirty seconds of its own. A child
  that passes its time is stopped with its descendants. No child of the tool but `gh` is handed a token.
- Tests: a test of the daemon no longer depends on which of two threads is first when the daemon refuses to
  start; the workflows are read strictly, and a workflow written another way is refused; the release tool is
  run as a process against stand-ins for `gh` and Git.

Known:

- On GitHub, started by the owner by hand, the checks ran to their end at `e6c607a`, and the Release
  workflow ran to its end as a rehearsal on `main` at `e6c607a` and at `5b5c6eb`: its checks, and a dev
  build made and verified on the runner. Building a release from a tag there, and `publish`, have not run;
  the first real use is watched by a person. A rule on GitHub that makes `v*` tags unchangeable is the
  owner's to set, and none is set; without it, the time between the last check of the tag and the
  publication is open.
- The installer does not refuse a Mac that has no `/bin/dash`. There the command fails and does nothing.
- Chrome keeps its certificate warning, as before.
- Some tests fail when the Mac is made very slow. None has failed on GitHub's runner.

## 0.3.0-beta.1

2026-10-12, commit `9e26f39`, tag `v0.3.0-beta.1`. Built on the owner's Mac.
`switchboard-0.3.0-beta.1-osx-arm64.zip`, SHA-256 `ddf4752dbd7f2b554977e6d41c5f10c028bf183584abb1c08847d276c2f33e5d`.
Installed on the owner's Mac the same day, over 0.2.1.

Since 0.2.1:

- TLS between every part, with keys the installer makes on the Mac; launchd holds the two ports; the dashboard
  is at `https://switchboard.localhost:7781`, and an account trusts its certificate for that one name.
- A store of its own, `switchboard-2.db`, with UUID v7 keys. 0.2.1's tokens and audit trail are not carried
  over, and the installer deletes the old file once this release is up.
- The Machine module: this Mac's posture, read every fifteen minutes and on request.
- The leak audit, and the watch on this Mac's routes and gateway.
- The network monitor, installed switched off.
- An audit trail whose entries are linked, with a window and a cap.
- No .NET runtime needed on the Mac: the daemon and the command carry it; the installer and the web gateway
  are native. The zip went from 17 MB to 132 MB.
- The installer follows no link, runs only root's own copy of the engine, keeps the current release and the
  one before, and installs no older release over a newer one.
- The source laid out by owner: foundation, platform, modules, composition, executables.
- One release tool, `tools/release.cs`, with the version in `VERSION`.

Known when it was released: its installer still treats a beta and the version it leads to as the same place
in the order. The tag names no SHA-256, because it was made when GitHub was to build the release: its
release exists all the same, the release tool holds its zip to the hash above, and nothing builds it again.
Chrome keeps its certificate warning, since it ignores a trust limited to one name. The `switchboard`
command asks for an administrator for every word but three.

## 0.2.1

2026-10-10, commit `d6b6d85`, tag `v0.2.1`. Built on the owner's Mac.
`switchboard-0.2.1-osx-arm64.zip`, SHA-256 `f1a199319ff7d43ab0f2ca4b09ddcdded81c979b06c34d5edc7af18023ba5041`.
Installed on the owner's Mac; the release every later one can be reached from with `upgrade`.

Since 0.2.0: the installer adopts a configuration whose lists start in the first column, which 0.2.0 refused,
and switches a controller setting off whole.

## 0.2.0

2026-10-10, commit `2d48ed8`, tag `v0.2.0`. Built on the owner's Mac.
`switchboard-0.2.0-osx-arm64.zip`, SHA-256 `630dfc553ad68f0e30b486124dd83ece4d458cedb76c032050e9fdb91bfb361f`.
Superseded by 0.2.1 the same day.

Since 0.1.0: a release is one zip that unpacks into five parts, and each program in it is one executable. The
commands in the documents are written out in full. `upgrade` from 0.1.0 is refused: the two lay their
programs out differently.

## 0.1.0

2026-10-10. Built on the owner's Mac; no commit and no tag, since its source was not kept.
`switchboard-0.1.0.tar.gz`, SHA-256 `9111fbd6dc27058cee5c3e55e9441308593d519a15e1817b2c7a658738a859c0`.

The first release. Not to be used: the commands in its documents cannot be run as written.
