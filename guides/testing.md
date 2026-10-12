# Testing

Read this when you write or change a test, a fixture, a stand-in, or a rehearsal.

- **Tests at the level of the rule.** A domain rule is tested on the aggregate, a use case on its handler with
  fakes, a boundary in the architecture tests, and a promise to the user in the release verification.
- **Made-up data in real shapes.** A fixture never comes from anyone's machine, and it is written the way real
  files are written, in more than one style. A fixture in only its author's style proves little: the first real
  configuration this project met was refused for a layout that no fixture had.
- **Rehearse in the state the real thing is in.** A trial that leaves out what is always there when it counts
  proves the easy case. Every trial of staging ran with no engine running, though staging exists to adopt a
  running one; the first trial beside a running engine stopped on a file the engine keeps locked.
- xUnit. Handlers are tested as functions with fakes, in their owner's test project; the started bus, the
  store, and the CLI are tested in `SwitchBoard.Integration.Tests`; API tests host the real daemon in memory
  with a fake engine. Tests never touch a real engine. The installer is tested in its own sandbox mode with
  scripted accounts, processes, and launchd.
- No test of a program reads the Mac it runs on by accident: `DaemonFactory` takes every source of posture
  out, as it takes out every probe, and a test names its own. A source is tested against fixture files in a
  folder of the test's own and against answers the test writes in place of each system call.
- A real source is asked by its own tests as the module asks it, and no other way: through the module's own
  record of posture, so against the module's deadline, and taken with the version of macOS it was read on. A
  call a test makes by itself is given up at that same deadline. A test never calls a real source's `Read`: one
  that hung would hang the run, and a reading nobody took says nothing of whether it is verified.
- What the Mac the tests run on says is that Mac's business, and a real source is held only to answering with
  a reading of a kind its protection can have. One thing is not the Mac's business: a call that reads memory
  by numbers written here. On a version it is verified on, such a call is held to having answered, and
  something it read out of each structure is held to a second way of asking that does not go by those numbers.
- A layout, a constant, or a release that nothing holds can be changed without a test failing. Change it and
  see: a test that still passes holds nothing. A count the code under test keeps of itself is such a test.
  Measure what the property is about: for what must be released, the process.
- A check that needs what a Mac may not have, as a compiler and an SDK, or a version of macOS a source was
  verified on, says so when it does not run. It is reported as skipped, with the reason, and never as passed.
- What a source is held to on a version nobody verified is tried on the Mac the tests run on, by telling the
  record that this Mac runs such a version: every real source is asked, and nothing it answers stands
  protected.
- Nothing the Mac the tests run on says goes into a fixture, a comment, or the words of a failure. Two lists
  of names are compared, and the failure says that they differ, and not who was named.
- The same holds for this Mac's own routes. `DaemonFactory` puts a made-up Mac where the source of the route
  table, the lease, and the resolved router would be, and the test's own word where the engine's on its
  tunnel would be; the composition the tests of the whole run on takes the real source out as well. The
  reading of the kernel's table is tested over bytes a test builds a record at a time, among them tables the
  kernel never hands over: cut short, with a record of no length, too long, or of another version or kind.
  What the system's configuration hands over is answered by a test in its place, which also counts what it
  handed over and got back. The rules are tested over readings a test makes up. One test asks the real
  source, once, and holds it only to answering with a reading of the shape a reading has.
- A test that moves a made-up clock waits for what it is testing to be waiting on that clock, and asks the
  clock whether it is: `WatchedClock` is a `FakeTimeProvider` that knows which waits are on it. A wait that
  begins after the clock was moved ends that much later, so a test that lets a moment of real time go by and
  then moves the clock passes on an idle machine and fails on a busy one. No test of the routes sleeps to
  let something happen: each waits for something the reader, the record, or the daemon does, and a limit on
  that waiting is only there to end a test that would otherwise never end.
- A test closes the pooled connections of its own store, and never every pool of the process: `StorePools`
  does it by the store's file. Test classes run side by side, each with a store of its own, and a test that
  closes them all closes another's under it, which then fails once in many runs and only on a busy machine.
- What a check must never say is tried by taking away what it needs: a rule over values that were not told
  has a test in which nothing was told, and it ends in "cannot be told" and never in "in order".
- The dashboard's tests run on Node's own test runner; `npm run check` is its build gate.

- The release tool's process tests are in `ReleaseToolTests`, in the Integration test project, and run in one
  non-parallel collection. They compile the tool from copied source with an empty package feed, use a temporary
  Git repository and made-up zip files, and put gh and failed Git answers behind stand-ins. No native build,
  installed engine or root operation is needed. gh checks the method, host, path and payload, derives asset
  metadata from uploaded bytes and returns pages, and every request requires an explicit hostname.
  Every invocation checks the environment-leak marker and looks outside its fixture only for scratch named
  for this invocation's unique temporary root; another release process cannot fail that check. Timed-out
  processes are killed with their descendants and waited for within a bound. Both the tool and the runner
  collect output as it arrives, bound the final drain and close unfinished pipes. Tests stop and observe
  their pipe-holding descendants as well.
  The fixture keeps its repositories, made-up zips, tool scratch, CLI home, HTTP cache, NuGet configuration
  and explicit build artifacts inside its area. It compiles with an empty package feed and auditing disabled.
  The area is a folder of the fixture's own under `/private/tmp`, the real directory, where the tool's own
  scratch is, and the tool is started there as the SDK starts it.
  The fixture writes with Git only to the repository it makes in that area, from no template of the Mac's.
  Its copy of the tree holds nothing named `.git`, file or directory, at any depth: in a Git worktree `.git`
  is a file that names the real repository. When it has made its repository, and again before every reset,
  which deletes each tag Git lists, the whole repository has to be that folder's own. `.git` there is a
  directory, no file and no link; it holds no `commondir`, no `gitdir`, no alternates, and no link at any
  depth; and Git, asked there, answers for that folder four times: as its directory, as the directory every
  worktree shares, as the working tree's root, and as where hooks are taken from. Anything else stops the
  fixture before a Git command that writes. Every child it starts has `GIT_CEILING_DIRECTORIES` set to the
  area, so Git finds no repository above the fixture's own, and the Git stand-in notices a child of the
  tool without it. `ReleaseToolFixtureCopyTests` and `ReleaseToolFixtureRepositoryTests` hold these apart
  from the fixture's set-up, with a made-up repository of someone else's where the fixture's Git would find
  it, each way Git honours of handing part of a repository to another among them.
  What it does not look for: a program that a repository's own hooks or settings would start, and a file
  that is a second name for one elsewhere. The fixture makes its repository itself, from no template, in a
  folder only its account can enter, so neither is there unless something running as that account puts it
  there.
  The SDK also writes its file-based-program cache under the account's
  `Library/Application Support/dotnet/runfile`; the fixture's artifact path does not move that state.
  SDK packages come from the account's package cache and must already have been restored. That shared
  cache remains an SDK write destination, though the recorded warm-cache run changed no package files.
  Neither account cache is removed by the fixture. These settings constrain SDK restore; they are no
  network sandbox or observation of all outbound traffic. Test environment settings only shorten the
  publication's ordinary-child, upload, total, recovery and output-drain limits, and the same real code is
  exercised. Native verification and a release that reaches tagging still belong to the release rehearsal.
