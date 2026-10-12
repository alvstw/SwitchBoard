# Releases

Read this when your change would make a release differ, or when you build a release, write its notes or its documents, tag one, or change what `upgrade` has to do.

- The rule that comes before all of these is in `AGENTS.md`: always confirm with the owner before releasing a
  new version.
- **One tool for a version's whole life**: `tools/release.cs`, with a word for each step. `guides/commands.md`
  has each as a command. The version being worked on is written once, in `VERSION` at the repository's root:
  one line, which `set` writes and every other word reads. Nothing else reads it, and what `dotnet build`
  stamps into a program does not change with it.
- **A version is released in one of two ways, and takes one, never both.** The first is the rule: it is
  released here, on a Mac, by `release`, and what that keeps is the version's release. The other is for a
  version that is to be built on GitHub: `release --elsewhere` proves and tags it here, and `bundle --keep`
  builds its release from the tag, on GitHub's runner. The tag says which: one that names a release file and
  its SHA-256 was released where it was tagged, and that tag is never built again as a kept release. A check
  may still be built from its commit. A tag that says its release is built elsewhere
  authorizes a build on each run. `publish` refuses a different release already there; with exactly this
  run's public files it may finish a missing publication record or read back an identical one. An annotation
  that says neither is refused. All of it is the release tool's doing: no step of a release is in a workflow or in a
  shell. The tool pushes nothing.
- **The files of a GitHub release are built on GitHub's runner and nowhere else.** A zip built on a Mac is
  never uploaded, by any word: of the two ways, only the one through GitHub puts files on GitHub. `publish`
  runs in the Release workflow and refuses anywhere else, and it refuses a version whose tag names a release.
  The build tool writes the kept zip's SHA-256 into the runner's output after verification. The build job
  hands it to the publish step's own `SWITCHBOARD_RELEASE_SHA256` environment variable; `publish` requires sixty-four
  lower-case hexadecimal digits before starting any child, and refuses a different zip. Its `run:` holds no
  expression and the tool takes no `--sha256` option. The publish step runs the
  already built tool with `--no-build`, without restoring. Only gh inherits its token; every child, verification's included,
  has the runner's command-file variables removed. The local tag object is pinned once; its commit and annotation come from that object. GitHub must
  name that same object before creation and again before publication. Creation returns the draft's ID;
  uploads, draft checks, publication and public readback all use that ID. The release's tag, draft and
  prerelease flags, and its two assets' names, sizes and hashes must read back as sent. Any failure after
  creation may have happened reports the observed absent, draft, public or unknown state and how to recover;
  a fully checked draft is identified as such. An ordinary child has one minute; an asset upload has
  twelve minutes. All publication children together have twenty minutes. A child that passes its deadline
  is stopped with its descendants and waited for within a bound. Output is collected as it arrives, and
  draining the pipes has at most five seconds of its own, within the child's remaining deadline; unfinished
  pipes are then closed and the collected text is used. Recovery has thirty seconds of its own to ask what
  is there. Test settings may shorten these limits and never lengthen them. Scratch cleanup failure is reported separately. A run cancelled or killed
  from outside reports nothing: inspect the tag's release on GitHub, its draft or public state and its assets
  before retrying; do not rebuild the version while a release may be there.
  This sequence has run against GitHub once, to its end, for 0.3.0-beta.3; what it does when a step fails
  has run only against stand-ins, in `ReleaseToolTests`. The publication record and its failure paths
  have run only against stand-ins as well. A GitHub tag ruleset must hold `refs/tags/v*` and
  `refs/tags/published/*` against updates and deletions, with no bypass applicable to publication.
  That rule closes the time between checking the remote tag and making the draft public, and between
  checking it again and recording an already public release; the tool does not check that the rule is there.
  The rule covers tags only. The files of a release are held by GitHub's immutable releases, which are on
  for the repository: a release published while they are on can have no file added, changed or deleted.
  0.3.0-beta.3 was published before, and its files can still be replaced by whoever may write to the
  repository. The tool checks neither setting. A later `publish` reads the public files' names, sizes
  and SHA-256 digests again before finishing a record, and changes no public file.
- **Publication records.** `publish` asks for `published/v<version>` before making a draft; only GitHub's
  own Not Found response proves absence, and only from a gh that ended by itself. What a gh that was stopped
  at its deadline, or that a signal ended, had printed is never taken for its answer: not "not there", not
  a draft's ID, and not what was read back. A record without a public release refuses. After the public release
  reads back with exactly its two files, `publish` creates an annotated tag object and its ref through gh,
  then reads both back: the ref names that object, and the object's name, commit and message are what was
  sent, the message with one line feed at its end or none. The tag is on the version tag's commit and names
  the published zip, its SHA-256, the annotated version tag object's ID, and the workflow run. Its
  annotation has exactly those lines; free words, missing or repeated lines, another file, hash, tag object
  or commit refuse. A record beside a version tag that names its own zip is a contradiction and refuses.
  If the record fails, the release stays public with both files and the word fails, saying what GitHub then
  answers of the record and the ways to finish that fit it: the Publish job again with the same verified
  zip, and, only where the record is certainly missing, `record` on a Mac, whose tag has to be pushed and is
  not pushed over one GitHub has. A retry writes only a certainly absent record beside this run's exact
  public files, while GitHub still names the version tag object here. An existing record identical except
  for the workflow run ID succeeds; any other record refuses. No tag is moved or deleted, no branch is
  written, and no public release is replaced.
  The annotation is exactly six lines, with no free words; the runtime is `osx-arm64` or `osx-x64`, the
  hash is sixty-four lower-case hexadecimal digits, and the version tag object is forty lower-case
  hexadecimal digits. The final line below may instead be `Recorded on a Mac from the published zip.`:

  ```text
  SwitchBoard <version>, as published

  Release file  switchboard-<version>-<runtime>.zip
  SHA-256       <hash>
  Version tag   <version tag object>
  Published by the Release workflow on GitHub, run <digits>.
  ```
- **`record <zip>` records a published zip on a Mac.** The release name and manifest must say the same
  version; its annotated version tag must be here and say built elsewhere; its publication tag must be
  certainly absent. It hashes a private copy, creates the same publication tag on the version tag's commit,
  reads it back, and says it was recorded on a Mac. A tag that was made and does not read back as that
  record stays: the word says that it was made, by name, and what to look at, removes nothing, and ends
  unsuccessfully. It asks GitHub nothing, runs nothing of the zip, and refuses on GitHub's runner. Whoever runs it vouches for the zip being the published one: hold it to the
  release's digest on GitHub first. Pushing the tag is the owner's to do. Full and relative paths work.
  `status` reads only this checkout: for every version whose tag says it is built elsewhere it says whether
  its publication is recorded here, the file and SHA-256, and whether a kept zip is that recorded one.
  0.3.0-beta.1 is not one of them: it reads as released where it was tagged, by the hash pinned in the tool.
  A tag that cannot be read, or one whose record cannot be, is said in a line of its own, in the reader's
  words, and is never taken for a record that is absent; the rest is still said, and `status` ends with 0.
  The words that act read the tags they use themselves and refuse one that cannot be read. `status` changes
  nothing and asks GitHub nothing. Publication tags never take a place in the order of versions.
- **How a version moves.** `set <version>` names it, or `bump` works the next one out. The work is done.
  `bundle` builds its release and verifies it, as a check, and deletes it. The owner says that it is to be
  released. The work is committed. `release` builds that commit, copied out of Git and nothing else, as a
  release, once; verifies it, with each upgrade; keeps the zip in `local/releases`; and makes the tag, which
  names the zip and its SHA-256. `status` says where a version is on that way, and changes nothing. A release
  that is interrupted between keeping and tagging leaves a zip with no tag: `status` says so, and it is
  removed by hand before `release` is run again.
- **Two workflows can be run on GitHub's macOS runner, and neither starts by itself.** They are in
  `.github/workflows`, and a person starts each by hand, from the Actions page: no push, pull request, tag,
  or time of day starts one. `ci.yml` runs `tools/check.cs`, the repository's checks, whole. `release.yml`
  has the ref checked by the first and then runs the release tool. On a tag that declares its release is built elsewhere it builds
  the version's release with `bundle --keep` and publishes it with `publish`. On a branch it is a rehearsal:
  a dev build of the branch, left as an artifact of the run, with nothing tagged or published. A workflow
  holds no logic: each thing it runs is one line that runs one of the repository's scripts, and the one
  choice it makes is whether the ref is a tag. Started, it is strict: nothing in it may fail and the run
  pass. Hold a workflow to these: every action is named by its commit, with its version beside it; a token
  only reads, except in the one job that publishes: of what the repository itself runs, one step receives
  it, the tool's `publish`, after the tool was built without it. GitHub's pinned actions receive the job's
  token as they always do, including checkout and the artifact download; the engine is fetched by the tool, which holds it to a SHA-256; no step
  fetches a file of a release from GitHub; and a release is built without a cache of packages.
  `WorkflowTests` first removes comments, then accepts only the block keys and block list items these two
  workflows use, with no unnamed continuation. Flow collections, quoted keys, block scalars, anchors and tags
  are refused. Every expression has one exact spelling and position; the token expression occurs once, the
  build hash comes from `steps.bundle`, and publication's `run:` has no expression. The tests inventory every file under `.github` and accept exactly these two workflows. Conditions, action
  commits in order within each job, dependencies, triggers and permissions are held where they stand, with
  mutated copies as well. Adding a step means updating the tests' reader to name its shape and position,
  including any positions of later steps it changes, and retaining a mutation that proves the new restriction.
  Updating an action's commit also updates the reader's exact list.
- **Every earlier zip is held to a release hash before anything in it runs.** The tool copies it to its
  own scratch directory, checks that copy's SHA-256 against the strictly read tag, then checks its manifest
  and expected version. Which release a zip named with `--from` is comes from its file's name alone, a
  release's name exactly, `switchboard-<version>-<runtime>.zip`: a name that is not one is refused, and
  nothing of the zip is read before its copy has matched the hash. There is one rule: the zip is held to the hash its version's tag names when built
  on a Mac, or its `published/v<version>` tag names when built on GitHub. A missing publication record
  refuses before anything of the zip runs: fetch the tags; if GitHub has none, `record` makes it from the
  published zip. A missing hash or an unreadable declaration refuses the upgrade. The sole historical
  exception, `v0.3.0-beta.1`, has its zip hash pinned in the tool; it is never hashless or rebuilt. Verification is handed that snapshot and its hash, makes a copy of its own, checks that copy at the boundary
  where it opens it, and unpacks that copy. The candidate's SHA-256 is taken when its zip is made, handed to
  verification in the same way, and used again when the zip is kept and its hash is handed on or written into a tag.
  These checks are against accident and against another account, relying on private scratch directories
  beneath trusted ancestry. Without a setting, scratch uses /private/tmp, whose root ownership and sticky
  bit prevent another account from renaming this account's entries. SWITCHBOARD_RELEASE_TEMP exists for
  tests: its real path is resolved first and accepted only when it is a directory owned by this account and
  closed to group and others. Every ancestor through the root must be owned by root or this account, with
  no group or other write permission unless sticky. Failure refuses before anything is made. A program
  running as the same account while a release is made can change the source, the tools, or what is built
  before any hash is taken. A private directory and hash checks do not isolate that program.
- **What is proven where.** Here, on a Mac, before a tag is made: the commit builds, passes verification, and
  upgrades from the oldest release that can be upgraded in place and from the newest release below this
  version, each from that release's own zip. `release --elsewhere` writes a line into the tag for each
  upgrade it proved, naming the zip and its SHA-256. On GitHub: what was built there passes verification,
  without an upgrade, because no earlier release may be put there to upgrade from, and `bundle --keep` holds
  the tag to having those lines. What nobody proves: that the files GitHub built upgrade from 0.2.1, or from
  any earlier release. The same commit did, built here; the files GitHub publishes were never tried at it.
- **What a version's name may be.** `MAJOR.MINOR.PATCH`, as in `0.3.0`, or that on its way there: with
  `-alpha.N` or `-beta.N`, N from 1, as in `0.3.0-beta.1`. Nothing else is a version, and `set`, `bump`,
  `release`, and `bundle --keep` name nothing else. An alpha and a beta are versions of their own: each is
  set, released, and, on GitHub, published like any other, and `publish` marks one there as a prerelease. Its
  release notes are the version's own section, which the tool fills in with its name: an alpha's or a beta's
  name is never written into the notes as a heading of its own.
- **`bump` works the next version out** from the one in `VERSION`, once that one is tagged or kept, and writes
  it. `bump alpha` and `bump beta` give the next of that stage, and the first beta after an alpha; `bump
  release` gives the version itself; `bump patch`, `minor`, and `major` give the next number, and with
  `--alpha` or `--beta` its first alpha or beta. From `0.3.0-beta.1`: `beta` gives `0.3.0-beta.2`, `release`
  `0.3.0`, `patch` `0.3.1`, `minor --alpha` `0.4.0-alpha.1`. It refuses what has no meaning, an alpha after
  a beta, a stage of a version that is not named, and what `set` would refuse.
- **The order of releases is the installer's, and it is a whole order.** `ReleaseOrder` places every name a
  release may have. Numbers first; then, for one number, each alpha, then each beta, then the version
  itself; and a dev build just below what it is on the way to: `0.3.0-beta.1`, then a dev build of
  `0.3.0-beta.2`, then `0.3.0-beta.2`, then a dev build of `0.3.0`, then `0.3.0`. Two dev builds of one
  version go by their time. That is not semantic versioning's own precedence for a dev build, on purpose: a
  dev build has to go over the release before it, and the release it leads to has to go over it. An
  installation only moves forward in that order, so a beta is never installed over the version it led to. A
  name of any other form cannot be placed, and is installed over nothing and under nothing. A release
  carries the rule it was built with: the installer of 0.3.0-beta.1 still takes a beta and its version for
  one place.
- **Releases and tags.** A version names one build for good: once handed over or installed it is never rebuilt
  unless the owner says to replace it, and a fix is a new version. So `set` refuses a version that is tagged
  or kept, and one lower than a tag or a kept release. Each release is tagged `v<version>` with an annotated
  tag. The tag of a version released here names its release file and that file's SHA-256, so that whoever
  holds the zip later can hold it to its tag. The tag of a version that is to be built on GitHub says so,
  names none, and says which upgrades were proven where it was made. Its publication is recorded in the
  second tag `published/v<version>`, on that same commit; nothing is committed to a branch for it.
  A tag is made only after its commit has been built as a release and has passed verification, each upgrade
  with it: `release` refuses while the
  tree has uncommitted changes, when the tag exists, when a zip of the version is kept already, when the
  release notes do not begin with the version, and when an upgrade is not proven. Tags are not moved, and
  the tool never pushes one.
- **`bundle --keep` builds a version's release from a tag that names none.** It is the second way, and the
  word the Release workflow runs. It refuses where there is no tag `v<version>`; for a tag that is not
  annotated, because what it says cannot be read; for a tag that names a release, because that version was
  released where it was tagged; on a commit that is not the tag's; while the tree has a change; and when a
  zip of that version is kept already. It builds from a copy of the tag's commit out of Git, with nothing
  of the working directory's ignored files. An annotation that cannot be read as either way is refused. An upgrade it proves itself where the earlier release's zip is kept.
  Where it is not, as on a runner, the tag has to hold the line that says the upgrade was proven where the
  tag was made: then the release is built and verified without that upgrade, and says where it was proven;
  with no zip and no line, it refuses. No option builds over a kept release: replacing one is the owner's
  own act, done by hand.
- **What is fetched is held to a hash, by the tool.** `engine --into <directory>` fetches the engine a release
  is verified against, where none is installed: mihomo's own release for Apple silicon, from an address and
  by a SHA-256 that are written in the tool, over HTTPS, and held to that hash before it is unpacked.
  Nothing else is fetched: no word downloads a file of a release. What goes to GitHub goes through `gh`,
  which holds the credentials: the tool never reads, prints, or stores a token.
- **A release that does not pass verification is not kept**, a version's or a dev build, and no option leaves
  verification out for one that is kept. Only a check may be built without it, with `--no-verify`.
- **The same recipe wherever it is built.** A runner says that it is one, with `CI`, and the repository's
  build would then build another way. Nothing the release tool starts is told of it: a release is restored
  from the lock files and has its paths mapped because the tool asks for that, on a runner and on a Mac
  alike, and the manifest comes out the same. `tools/check.cs` hides nothing: the checks run as the machine
  they are on would run them.
- **A dev build** is a real, installable release of the tree as it is now, uncommitted changes and all, made
  with the one word `adhoc`: built, verified, and kept. It is not a version's release, and everything about
  it says so. Its name is the whole of the version it is on the way to, stage and all, then `-dev.` and its
  time of building, in UTC and to the second, as in `0.3.0-beta.2-dev.20261012T004502Z`. No build is named
  "adhoc": that is the tool's word for making one, and nothing else. Its documents and the heading of its
  release notes read as its name. It is kept apart, in `local/releases/dev`, and `status` lists it apart. It
  is never tagged. The installer places it just below its version: it is installed over the release before
  that version and over an earlier dev build of it, and the version's own release is installed over it.
  `adhoc` asks the installer's own rule for that before it builds anything, and refuses once the version
  itself is kept or tagged, because what the tree builds then is on the way to the next one. A second one
  within the same second is refused, and nothing is added to a name to tell two apart. It is still a
  release that is kept, so the rule in `AGENTS.md` holds for it as for any other.
- **There are two release notes, public and private.** The public ones, `release/documents/RELEASE-NOTES.md`,
  ship in every release and are for the person who uses SwitchBoard. Their first heading is `## @VERSION@`,
  which the tool fills in with the name of what is being built, so a beta's release shows that beta's notes;
  every heading below it is a version itself, never an alpha, a beta, or a dev build. The private ones,
  `release/RELEASE-NOTES-PRIVATE.md`, are for whoever makes releases: a section for every release there has
  been, versions, betas, and alphas, newest first, and none for a dev build. They are in no release: only
  `release/documents` is copied into one, and the verification refuses a release that holds them. A version
  has its section in the private notes, saying something, before its release is made: `release`, with or
  without `--elsewhere`, and `bundle --keep` refuse without it, and `status` says whether it is there.
  `ReleaseDocumentTests` holds the form of both.
- **Release notes are for the person who uses SwitchBoard, and they are short.**
  `release/documents/RELEASE-NOTES.md` ships with every release. A section says, in a few plain lines under
  "New" and "Changed", what a person now has and what is different for them, and then how to move to that
  release from the one before, with anything they have to do or will lose. It names what a person types or
  opens and nothing else: no type, no file of the source, no count of tests, no reason that is about how it
  was built. The other documents hold the detail, and the notes point to them. A change that a user can
  notice gets its line, or joins one that is there, in the same piece of work; a change a user cannot notice
  gets none. The release tool fills the first heading in with the name of what it is building, and `publish`
  takes the version's section, filled in, for a release on GitHub. When the release is tagged, and not
  before, because the release is built from the commit that is tagged, write the version into the heading
  and open a new one above it.
- **The documents are in every build the tool makes.** The six in `release/documents` are filled in with the
  build's own name and put beside its programs: in a version's release, in a dev build under the dev
  build's name, and in what `build` publishes to try by hand, under `<version>-try`, so that what is tried is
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
- **An upgrade is proven from an earlier release itself, and from two of them.** Before a release is offered,
  it is verified with the zip of an earlier release as that was handed over: that release is installed by
  its own installer, upgraded by this one, gone back to, and upgraded again. A stand-in made of this
  release's own files does not show what an earlier release's programs do. The two are the oldest release
  that can be upgraded in place, `Layout.OldestUpgradable`, and the newest release below this version, of
  what is tagged and what is kept, which is what a Mac that is kept up to date runs. The verification asks
  of each what that release is, and not what it is named: one that serves without TLS and keeps a store
  this release replaces, as 0.2.1 does, or one that serves over TLS and keeps the store this release keeps.
  Each zip is copied into the word's scratch directory before anything of it is run, under the release-hash
  rule above. What is run, hashed, and named in an upgrade attestation is that copy. `bundle` as a check and
  `adhoc` take both zips from `local/releases` unless `--from` names one alone. `release`, with or without
  `--elsewhere`, and `bundle --keep` refuse `--from`: they find both zips themselves. Each missing upgrade
  is said so; `release` refuses then, and `bundle --keep` requires the tag's attestation by the whole zip
  name, runtime included. `verify` proves an upgrade
  only from the zip that `--from` names. So those zips are kept; `status` says whether the oldest is there.
- **A store is brought up to date, or it is replaced; never both.** A release that replaces the store gives its
  own another file name and says in its notes that tokens and the audit trail are not carried over. The
  installer deletes the earlier store once the release is up. Replacing the store is the owner's decision.
- A build depends on the source and nothing else: not on the commit it is built at, and not on the directory
  it is checked out in. `Directory.Build.props` keeps the Git commit out of each program's version, which is
  the release's name alone, and maps source paths in release builds. Put no date, commit, path, or machine
  name into anything a release contains.
- **A dev build is the one exception to that, by the owner's word.** Its name is its time of building, so the
  date is in its name and wherever its name is written: its programs' versions, its documents, its
  manifest. It is therefore not reproducible, and it is never tagged. Everything else in what a release
  contains, a dev build's too, still holds no date.
