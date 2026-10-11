# Releases

Read this when your change would make a release differ, or when you build a release, write its notes or its documents, tag one, or change what `upgrade` has to do.

- The rule that comes before all of these is in `AGENTS.md`: always confirm with the owner before releasing a
  new version.
- **One tool for a version's whole life**: `tools/release.cs`, with a word for each step. `guides/commands.md`
  has each as a command. The version being worked on is written once, in `VERSION` at the repository's root:
  one line, which `set` writes and every other word reads. Nothing else reads it, and what `dotnet build`
  stamps into a program does not change with it.
- **A version's release is the one GitHub builds from the version's tag, and publishes.** Pushing the tag is
  the owner's go-ahead for that version. Nothing built on a developer's Mac is kept under a version's name:
  there, `bundle` checks a version, and `adhoc` keeps a release to try. The tool never pushes anything and
  never talks to GitHub: a workflow does that.
- **How a version moves.** `set <version>` names it. The work is done. `bundle` builds its release and
  verifies it, as a check, and deletes it. The owner says that it is to be released. The work is committed.
  `tag --write` builds that commit, copied out of Git and nothing else, as a release, verifies it, and makes
  the tag. The owner pushes the tag. On GitHub's macOS runner the workflow checks the tag out, runs the tests,
  runs `bundle --keep`, and publishes the zip it kept, with its SHA-256 and the version's section of the
  release notes. `status` says where a version is on that way, and changes nothing.
- **Two workflows run on GitHub's macOS runner**, in `.github/workflows`. `ci.yml` runs the checks of
  `guides/commands.md` for every push to a branch and every pull request: the locked restore, the build, the
  tests, the formatting, and the dashboard's check. `release.yml` runs for a tag `v<version>`: it has the tag
  tested by the first, refuses a tag that does not name the version in `VERSION` and a version that is
  published already, builds and verifies with `bundle --keep`, and publishes the zip with its SHA-256. Run by
  hand it is a rehearsal: the same tests, and an ad-hoc release of the branch, left as an artifact of the
  run; nothing is tagged or published. Hold a workflow to these: every action is named by its commit, with
  its version beside it; a token only reads, except in the one job that publishes, which runs nothing of the
  repository's; the engine a release is verified against is fetched by its SHA-256; and the zip an upgrade
  is proven from is the one its own tag, or the SHA-256 published beside it, names. A release is built
  without a cache of packages.
- **A beta is a version of its own**, named `<version>-beta.<n>`, as in `0.3.0-beta.1`. It is set, tagged,
  built, verified, and published like any other, and GitHub marks it as a prerelease. The installer places it
  with the version it leads to, so it is installed over the release before and the version's own release is
  installed over it. Its release notes are the version's own section, which the tool fills in with the beta's
  name: a beta's name is never written into the notes as a heading of its own.
- **Releases and tags.** A version names one build for good: once handed over or installed it is never rebuilt
  unless the owner says to replace it, and a fix is a new version. So `set` refuses a version that is tagged
  or kept, and one lower than a tag or a kept release. Each release is tagged `v<version>` with an annotated
  tag, which says that the release is built from it by the workflow and that its SHA-256 is on the release
  that workflow publishes. A tag is made only after its commit has been built as a release and has passed
  verification: `tag` refuses while the tree has uncommitted changes, when the tag exists, and when the
  release notes do not begin with the version. Tags are not moved, and the tool never pushes one.
- **`bundle --keep` is the runner's word.** It builds the version's release from the version's own tag and
  from nothing else. It refuses where there is no tag `v<version>`, on a commit that is not the tag's, while
  the tree has a change, when a zip of that version is kept already, and when the upgrade is not proven from
  the oldest release that can be upgraded in place. No option builds over a kept release: replacing one is
  the owner's own act, done by hand.
- **A release that does not pass verification is not kept**, a version's or an ad-hoc one, and no option leaves
  verification out for one that is kept. Only a check may be built without it, with `--no-verify`.
- **The same recipe wherever it is built.** A runner says that it is one, with `CI`, and the repository's
  build would then build another way. Nothing the release tool starts is told of it: a release is restored
  from the lock files and has its paths mapped because the tool asks for that, on a runner and on a Mac
  alike, and the manifest comes out the same.
- **An ad-hoc release** is a real, installable release of the tree as it is now, uncommitted changes and all,
  made with the one word `adhoc`: built, verified, and kept. It is not a version's release, and everything
  about it says so. Its name is the version it is on the way to and its time of building, in UTC and to the
  second, as in `0.3.0-adhoc.20261011T134502Z`. Its documents and the heading of its release notes read as
  that name. It is kept apart, in `local/releases/adhoc`, and `status` lists it apart. It is never tagged.
  The installer places it with its version: it is installed over the oldest release that can be upgraded and
  over another ad-hoc release of the same version, and the version's own release is installed over it.
  `adhoc` asks the installer's own rule for that before it builds anything, and refuses once the version
  itself is kept or tagged, because what the tree builds then is on the way to the next one. A second one
  within the same second is refused, and nothing is added to a name to tell two apart. It is what is kept
  from a build made on a developer's Mac. It is still a release that is kept, so the rule in `AGENTS.md`
  holds for it as for any other.
- **Release notes are for the person who uses SwitchBoard, and they are short.**
  `release/documents/RELEASE-NOTES.md` ships with every release. A section says, in a few plain lines under
  "New" and "Changed", what a person now has and what is different for them, and then how to move to that
  release from the one before, with anything they have to do or will lose. It names what a person types or
  opens and nothing else: no type, no file of the source, no count of tests, no reason that is about how it
  was built. The other documents hold the detail, and the notes point to them. A change that a user can
  notice gets its line, or joins one that is there, in the same piece of work; a change a user cannot notice
  gets none. The release tool fills the first heading in with the name of what it is building, and `notes`
  prints the version's section, filled in, for the release GitHub publishes. When the release is tagged, and
  not before, because the release is built from the tag's commit, write the version into the heading and
  open a new one above it.
- **The documents are in every build the tool makes.** The six in `release/documents` are filled in with the
  build's own name and put beside its programs: in a version's release, in an ad-hoc release under the
  ad-hoc name, and in what `build` publishes to try by hand, under `<version>-try`, so that what is tried is
  read with what it will ship with. That last one is not a release: it has no dashboard, no manifest, and no
  zip, and the zip and the folder its documents speak of are not made.
- **No program of a release needs a .NET runtime on the Mac.** The installer and the web gateway are native
  code. The daemon and the `switchboard` command are self-contained and compiled ahead of time, and are not
  trimmed; `guides/stack.md` has the rule, and what a program added later is held to. An installation of
  0.2.1, whose programs run on the runtime of the Mac, needs that runtime for as long as 0.2.1 is the release
  `rollback` would go back to: the release notes and `OPERATING.md` say so, and a release that changes what
  an earlier one needs says it there.
- **What a release carries besides its programs is in `release/`**: the documents in `release/documents`, and
  the job definitions and the command's wrapper, which the installer carries and fills in, in
  `release/macos`. Nothing there is applied by building or testing.
- **Upgrades.** Upgrading in place is supported from one release onwards, 0.2.1, named in the installer as
  `Layout.OldestUpgradable` and in the release's documents. Every release since has to stay reachable with
  `upgrade` from that one and from each one after it; anything older is refused, with how to move. Whatever a
  release adds to an installation, an account, a group, a job, a file, `upgrade` adds as well and `plan`
  shows first, with a test that upgrades an installation laid out the old way. Raising the oldest release is
  the owner's decision.
- **An upgrade is proven from the oldest release itself.** Before a release is offered, it is verified with
  the zip of `Layout.OldestUpgradable` as it was handed over: that release is installed by its own installer,
  upgraded by this one, gone back to, and upgraded again. A stand-in made of this release's own files does
  not show what an earlier release's programs do. `bundle`, `adhoc`, and `tag` take that zip from
  `local/releases` when `--from` names no other, and say plainly when it is not kept there and the upgrade
  was not proven; `bundle --keep` refuses then, and takes no other release's zip for it. `verify` proves an
  upgrade only from the zip that `--from` names. So that zip is kept, on a Mac and on the runner, where the
  workflow puts it; `upgrades-from` prints which version it is, and `status` says whether it is there.
- **A store is brought up to date, or it is replaced; never both.** A release that replaces the store gives its
  own another file name and says in its notes that tokens and the audit trail are not carried over. The
  installer deletes the earlier store once the release is up. Replacing the store is the owner's decision.
- A build depends on the source and nothing else: not on the commit it is built at, and not on the directory
  it is checked out in. `Directory.Build.props` keeps the Git commit out of each program's version, which is
  the release's name alone, and maps source paths in release builds. Put no date, commit, path, or machine
  name into anything a release contains.
- **An ad-hoc release is the one exception to that, by the owner's word.** Its name is its time of building,
  so the date is in its name and wherever its name is written: its programs' versions, its documents, its
  manifest. It is therefore not reproducible, and it is never tagged. Everything else in what a release
  contains, an ad-hoc one too, still holds no date.
