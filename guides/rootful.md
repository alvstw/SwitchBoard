# Programs That Run As Root

Read this when you touch a program that runs as root, the installer, `release/`, or anything that is done to a machine.

- A program that runs as root lives in `src/executables-rootful` and has a dependency tree of its own, kept as
  small as it can be: no project of ours but the foundation, and no package but those pinned in the
  `Directory.Packages.props` beside its own project file. Today that is the installer, `System.CommandLine`,
  which brings nothing with it, and the two libraries of the foundation: the output library and the
  transport library. A root program is compiled to native code, so its
  lock file also holds what compiles it, and nothing else: `DependencyTreeTests` names those packages. Nothing
  else in the product is built on a root program, and the foundation is all the two sides share.
  `DependencyTreeTests` enforces this from the project files and the lock files. A new root program, or a new
  package for one, is declared there on purpose and recorded in `local/design/decisions.md`.
- The installer is the one program of ours that runs as root. It references nothing of the runtime and takes no
  new package. Everything it does to the machine goes through `ISystem`. Run it for real only on the owner's
  word; otherwise use `plan` or `--sandbox-root`.
- A rehearsal, `--sandbox-root`, starts nothing and stops nothing, on any command, the takeover included. It
  writes down each job it would load and each restart it would ask for, and waits for the real thing to
  answer; whoever runs the rehearsal stands in for launchd. It never names or signals a process of the
  machine it is run on.
- The installer does not read a file around a lock that the engine holds. What the running engine keeps
  locked, its `cache.db`, is left at staging and taken at the takeover, after that engine has stopped.
- The installed `switchboard` command runs bare invocation, the sole `--version`, exact
  `--help`, `-h`, or `-?` before the first `--` (or with no `--`), the three dashboard certificate words,
  and `machine posture show` as whoever typed them, without a store.
  Every other word first says why it needs an administrator, then runs through `sudo -k` as the service
  account. That neither uses nor renews the ticket sudo keeps after a password. Do not take the `-k` away,
  and do not add a second call to sudo. The wrapper, `release/macos/switchboard`, fixes
  `SWITCHBOARD_CLI_STARTUP` to `NoStore` or `InstalledStore`; absence means source startup. The CLI checks
  the caller allowlist again. Both installed modes hide `--data-dir`; installed-store startup refuses it
  even with help, and caller startup refuses it for actions. The wrapper names `/bin/dash` without options,
  and starts the caller through `/usr/bin/env -i` with only its fixed settings and set terminal/account
  values. It calls both `env` and `sudo` by their full paths; all its other commands are shell built-ins.
- The adopted configuration is changed as text by `ControllerLockdown` and by nothing else: a whole setting is
  switched off with a marker, and every other byte is kept. A layout it cannot classify is refused, and counts
  as open. Never parse the file and write it out again.
- Root runs the engine only as the copy that staging made and hashed, never from where it was found. That copy
  is hashed again wherever an installation is checked, and before the installer runs it or has it started. A
  takeover that is not accepted starts nothing in its place: it leaves the engine stopped, and says what
  state the Mac is in and how the administrator starts the old one.
- The installer waits for every program it starts. What runs after it has ended is a job of launchd. `ISystem`
  has no way to start a program and leave it, and a test lists every member it has.
- What is adopted lies where an account other than root can write. It is read through `ReadForAdoption` and
  `ReadTreeForAdoption` and by nothing else: no link is followed, in a file or in a directory on the way; a
  file is opened first and examined through that descriptor; only a regular file with one name is copied; and
  how much is read is bounded by named values. What is not copied is named. It stops the step when the
  engine needs it, and is left out and said when it is a file of the engine UI.
- A process is found with the account it runs as. Only one that root started and that runs as root is adopted
  or stopped for being the engine. One of another account has to be named by the administrator.
- Every deletion goes by descriptor and follows no link, and nothing of an account is deleted while a process
  of that account runs.
- An installation only moves forward, in the order `ReleaseOrder` gives every release: numbers first, then
  each alpha, each beta, and the version itself, with a dev build just below what it leads to. A beta is
  older than the version it led to. No command installs a release older than the one installed, and
  `rollback` is the way back. It keeps the current release and the one before; the run that installs a new one
  deletes the others it made, after `plan` has shown them.
- A store that is replaced is not brought up to date: the release that replaces it gives its own another
  name, and the installer deletes the one before. It does so only once the new release is up, after `upgrade`
  or `cutover` and never before, so that an upgrade that goes back still finds the earlier release's store;
  and `plan` says it first. The installer knows the names a store used to have, `Layout.FormerStoreNames`,
  and not the name it has now, which is the daemon's. It deletes those names with the files SQLite keeps
  beside them, each as itself and by descriptor, and nothing else in the daemon's directory: no pattern, and
  no directory. An earlier release that is gone back to starts a store of its own and is told so.
- The installer makes the two identities on the Mac, with `TransportIdentity.Make`, and nowhere else: a key is
  in no release, in no record, and in nothing the installer says. A certificate is root's and for everyone to
  read. A key is root's, readable by its program's own group and by nobody else, in a directory only that
  group can enter. `Layout` has the paths, the job definitions name the same ones, and a test compares them.
- A file is written for its owner alone, then given its owner and group, then its mode, and then renamed into
  place: it never exists with wider permissions than its final ones, and never through a link. That is
  `MacSystem.Place`, for every file and not only for a key.
- An identity is examined at every run and made again when it is not as it was made: its certificate is
  outside its scope, does not belong to its key, or its key could have been read by someone it is not for.
  The old key goes in the step that makes the new one. A certificate is compared with its key as two keys
  are, and never joined to it: joining them has the Mac keep the key in a store of its own.
- Only `upgrade` makes an identity again for its age, because only `upgrade` starts the programs again: the
  daemon's with every release, and either one within `CertificateScope.RenewedWithin` of its end. Staging
  over a running installation makes no new key. The dashboard's certificate that is replaced is kept, one
  only and without its key, and the installer prints the word by which an account trusts the new one.
- The installer never reads or changes an account's trust settings, and starts nothing that does. It says, in
  `plan` and before `uninstall` removes anything, that such a trust is the account's own to take away.
- Whether the daemon or the web gateway is up is asked over TLS and decided by the key of the certificate the
  installer made for it, never by a name, by the Mac's trust settings, or by a date. Something else on the
  port is not the service. When a program does not come up the installer says the check, the key, what it
  saw, and the end of what the program wrote, read with a bound and shown as text.
- A socket that a job declares is on loopback: the two addresses are written in the template and are no
  setting's. A test renders the definitions with every kind of setting and fails on any other address.
- A release and the job definitions it is started with go together. Before another release's definitions
  replace them they are kept, as root's own files, and `rollback` puts them back; a release whose definitions
  were not kept is not gone back to. A job whose definition changed is unloaded and loaded again, because
  launchd reads a definition and makes a job's sockets only when the job is loaded; one whose definition is
  as it was is restarted, and launchd holds its port all the while. If an upgrade fails after unloading a job,
  going back loads that job again from its earlier definition, even when the replacement never loaded, and
  says if launchd refuses to start it.
- A rehearsal numbers each job it would load, as it numbers each restart, so that whoever stands in for
  launchd sees a job that was unloaded and loaded again at once.
