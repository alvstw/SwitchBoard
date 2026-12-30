This is a macOS-only app: nothing is designed, written, or guarded for another system. `guides/stack.md`. It is
a new service with no legacy compatibility requirement. Prefer clean foundations over compatibility shims.

SwitchBoard is a management service for a Mac, made of modules. Its first feature is Managed Network, with tunnelling
by an engine that runs as root. Treat every change as security-relevant until shown otherwise.

This file is the standing agreement for anyone, person or agent, who changes this repository. It holds what
binds every kind of work, and nothing else. What binds one kind of work is in a guide; "Guides" says which.

# How To Read This
1. **This file, whole, before any change**: the principles, how a design is settled with the owner, the
   practice every change follows, the ground rules, the model's pattern, who owns what, the two kinds of work,
   and the words.
2. **A guide, when the work reaches it.** `guides/` has one file for each kind of work, and each begins by
   saying when to read it. Read the ones your change touches, and no others.
3. **The private store, for the reasons.** `local/` is ignored by Git. It holds the designs, the decisions with
   their reasons, and the records of what was verified. Read `local/README.md` first.

# Design Principles
Every rule, here and in the guides, follows from one of these. Where no rule covers a case, decide it by them.

1. **Domain-driven design is the first-class design principle.** The domain drives the design: a change starts
   in the domain's language, in a bounded context, and works outwards. Frameworks, mihomo, and the database are
   details at the edge. "Domain-Driven Design" and "Words" say what follows.
2. **Every use case is a message.** One request, one handler, one answer. Programs only send messages.
3. **An expected failure is a value.** It has a type, it is returned, and callers decide by its type.
4. **Depend on a rootful process as little as possible.** Privilege is the scarce thing. As few programs as
   can be run as root, each does as little as it can, and nothing that can be done without root is done with
   it. Whatever decides has no privilege. Whatever has privilege is small, takes typed requests and nothing
   else, and refuses the ones that arrive out of order. What is unprivileged does its own work without a
   rootful process, and where it needs one, says plainly what it cannot do while that process is away.
5. **The system has good physical boundaries and good security boundaries, and the first follow the second.**
   One program for each level of trust, one assembly for each technology, one owner for each project, and a
   test that fails when a reference crosses a line.
6. **Nothing happens to a machine until an administrator installs it, and then only what SwitchBoard explicitly
   controls.** Building, testing, and planning change nothing.
7. **SwitchBoard owns the engine and all it does, and gives its own abstraction of it.** A person works in
   SwitchBoard's terms, never the engine's. A working configuration is where that starts: until a part is
   owned, it stays as found, changed as text, as little as possible, visibly, and reversibly.
8. **Refuse rather than guess.** Input that cannot be handled safely as it is written stops the work, with a
   message that says what was met.
9. **In doubt, closed.** When a safeguard cannot be put in place or checked, the risky step is not taken. Closing
   is always allowed; opening has conditions.
10. **Done means observed.** A step is finished when its effect was read back or seen, not when a command returned.
11. **Allow by list.** Controller calls, relayed routes, installed files, permissions, and what a project may
    reference are lists of what is allowed. Nothing is allowed by not being forbidden.
12. **What is written is checked.** A boundary, a document, a default, or a claim in this file or a guide holds
    because a test fails when it stops being true.
13. **A release is only what has been seen to work**, and the same source builds the same release.
14. **Act on evidence.** Anything automatic needs positive evidence, settled over time, from more than one
    source. It is watched before it is trusted, and every decision it makes can be explained afterwards.
15. **The user is an engineer.** Whatever a person reads or operates is made for someone at home in a terminal,
    an API reference, and a trace: exact, dense, and open about how it works. `guides/user.md` says what
    follows.
16. **A module is one capability.** SwitchBoard manages a Mac, and the network is the first thing it manages,
    not the only one. A module owns its language, its model, its handlers, and its adapters, shows other
    code only values and ports, and is part of SwitchBoard because composition names it. `guides/modules.md`
    says what follows.
17. **Everything on the machine has one owner, a way to recover, and a clean handoff.** Each thing of the
    system's that SwitchBoard touches, a process, a file, a port, a socket, a job, a rule, has exactly one
    owner, which makes it, keeps it, and removes it. Every step that changes the machine says what state a
    failure halfway leaves and how that state is recovered from, and has a way back. Taking something over,
    or handing it on, is done in order and observed, and never leaves a thing with two owners or with none.
18. **A security boundary is designed and coded defensively.** Whatever crosses one is an opponent's until it
    has been checked, and it is checked again on the far side. The more a boundary protects, the more
    defensively it is built. "Ownership, Responsibility, And Boundaries" says what follows.
19. **An important system-level component is written to perform.** What runs for as long as the Mac is up, sits
    on the path of every request, or runs as root has a budget for what it costs, idle and busy, and is
    measured against it. It reads and writes as little as it can: where data is not critical, losing a little
    is accepted to save the I/O. Speed never buys back a rule. `guides/performance.md` says what follows.
20. **Design comes first, and is finalized with the owner.** Design is valued above speed here. A requirement
    is understood, and its design settled with the owner, before anything is built on it. "Design First, With
    The Owner" says how.
21. **Security is valued very highly in this service.** It is weighed first in every design and change: what
    a thing opens is asked before what it adds, security wins over convenience unless the owner says
    otherwise, and what cannot be made safe is not built. `guides/security.md` says what follows.
22. **What SwitchBoard makes on a Mac it manages, and nothing of its own lingers or grows without a bound.**
    Unless another tool shares it. What is its alone and unused is deleted. What grows, a log, rows in a store,
    has a retention or a rolling window, and a cap. It makes and owns its own, and uses what is shared only
    where it must. `guides/resources.md` says what follows.
23. **The backend and the frontend are two kinds of work, and no concept of one leaks into the other.** They
    meet at the API and nowhere else. Each has its own words, its own design, and its own demands on whoever
    does the work. "Backend And Frontend" says what follows.

# Design First, With The Owner
How a requirement is understood and a design is settled, every time. It is how this system was designed.

1. **Say what is there**, before proposing anything: what exists, in the system's own words, and what of it
   is known to work.
2. **Bring what is open, each with a recommendation**: where two things disagree, where a choice is the
   owner's, what each option would change, and which you would take.
3. **Ask the owner what is the owner's**: a few questions, each with its options. What follows from an earlier
   answer is not asked again. It is done, and reported.
4. **Explain when asked**, from the beginning, for an engineer who does not know the engine.
5. **Write it down as it was said**: a requirement in `local/design/requirements.md` in the owner's words, a
   ruling in `local/design/decisions.md` with its reason, the design in its own file. Then build.
6. **Carry a ruling through everything it touches**, in the same piece of work, and say what was left out.

# Every Change
How a change is made here, whatever the change is.

- **Order of work.** In the backend: the domain's language first, then the message and its handler, then
  adapters, then programs, ending at the API. In the frontend: the person first, then the page, then the calls
  it needs. If a change does not fit the model, change the model first: `local/design/domain-model.md`.
- **Ownership, recovery, and handoff are designed, not found out.** When a change makes SwitchBoard create,
  take over, or give up something on the machine, its design says who owns that thing afterwards, what a
  failure at each step leaves behind, how it is recovered from and undone, and how it is handed over. Each of
  those is then tried: in a rehearsal, in the release verification, or in a test that stops a step halfway.
- **A security property has three parts**: a `SECURITY INVARIANT` comment where it is enforced, a test that
  fails without it, and an entry in the catalogue in `local/design/security.md`.
- **One word for one thing.** Use the terms of `local/design/domain-model.md`, which "Words" sums up. Do not
  coin a second word for something that has one.
- **Test at the level of the rule**, with made-up data in real shapes, as the real thing is: `guides/testing.md`.
- **Documents move with behaviour.** The release documents, this file, the guides, and the `local/` store
  change in the same piece of work as the code they describe. A record says what was verified, how, and what
  was not.
- **Release notes are two.** The public ones ship, for the person who uses SwitchBoard: a few plain lines, no
  internals, versions only. The private ones have every release, betas too, and never ship. `guides/releases.md`.
- **The command line is concise.** What a word is called, its help, and what it prints say only what matters.
- **Before saying it is done**: `dotnet run --file tools/check.cs` passes, which is the build with no warning,
  every test, the formatting, the generated code, and the dashboard's check; and, when a release would
  differ, a release builds and verifies. Say which of these were run. `guides/commands.md` has the commands.
- **Report plainly.** Say what was done, what was verified and how, and what could not be. Something that needs
  root has not been tried until an administrator has run it.

# Ground Rules
- **Always confirm with the owner before releasing a new version.** Every time, and before the act: before a
  version is named or tagged, or a release kept or handed over. A version is released by the release tool, here
  or on GitHub, when the owner says to release it. A build made to check is thrown away. `guides/releases.md`.
- **The files of a GitHub release are built on GitHub's runner and nowhere else.** A zip built here is never uploaded.
- **Commits.** Commit only when the owner asks. A commit is the owner's: no line of a commit or a tag names an
  assistant or a tool as author or co-author. One change in one commit, saying what changed and why in plain
  sentences. Lock files and generated code go with it. Never commit build output, `local/`, or a configuration file.
- Nothing under `release/` is applied by building or testing. Installing is an administrator's deliberate act.
- `AGENTS.md` is never part of a release in any form: not as a file, not copied, not quoted. A check holds it.
- Never read, copy, or commit a mihomo configuration file. They contain private keys. Tests and rehearsals use
  made-up ones.
- Never log, store, or return a token secret, the engine's secret, or raw engine error text.
- Preserve every `SECURITY INVARIANT` comment and the behaviour it describes. Changing one requires an entry in
  `local/design/decisions.md`.
- Warnings are errors, in every project and configuration, and in the dashboard. Never switch one off: no
  `NoWarn`, no pragma, no suppression attribute, no inline lint exemption. Fix the cause.
- Always use UTC in storage, APIs, CLI output, and audit digests (the dashboard may format display timestamps
  per user preference).
- Do not create `docs/`. Designs and records live in the Git-ignored `local/` store. `guides/` holds the guides only.

# Domain-Driven Design
- The domain model drives the design. Start a change in the owner's `Domain` project, in the language of
  `local/design/domain-model.md`.
- The bounded contexts: Platform: Access, Audit, Preferences. Network: Connectivity, Engine, Routing. Machine: Posture, Tampering.
  An owner's `Contracts`, `Domain`, `Internal`, and `Application` projects each have a folder for every one of
  its contexts. The model and `Internal` have no other folder.
- State changes go through aggregate methods, which return what happened: a result, an event, or nothing.
  Aggregates refer to each other by identity only.
- Wrap identifiers and constrained text in value objects with a private constructor and a `Create` that returns
  a result; validate there, not in callers. An identity is a UUID v7 that the model makes from the clock it is
  handed, and it is its table's key: the store generates no key. A number that counts is not an identity.
- The domain never sees mihomo's names or payloads. Translate in `SwitchBoard.Network.Mihomo` and nowhere else.
  Where mihomo has a word of its own for something, such as its "mixed port", the model has ours, the proxy
  port, and mihomo's stays in that adapter.
- `guides/domain.md` has each of these as code from this repository.

# Ownership, Responsibility, And Boundaries
What every change keeps, whatever it touches. The guides have the rules in full.

```
src/foundation           what any program may use, root or not; references nothing
src/platform             the kernel, and what every module needs: access, audit, the store
src/modules/<M>          one module: Contracts and Abstractions are its public face;
                         Domain, Internal, Application, and its adapters are private to it
src/composition          the one project that names the modules and wires them
src/executables          programs; they reference composition and public faces
src/executables-rootful  programs that run as root; they reference the foundation and nothing else
```

- **Every project has one owner**: the platform, or one module. An owner shows other code its public face and
  nothing else; the build refuses a reference that crosses that line. Never work around the refusal: move the
  type, add a port, or send a message. `guides/layout.md` says where a thing goes; `guides/modules.md` has the
  rules; `guides/dependencies.md` lists what each project may reference and which packages it may take.
- **One owner reaches another by a message** that owner's contracts declare, never by calling it. The platform
  references no module.
- **Each responsibility has one place.** A rule is in the model, a use case in its handler, a translation in
  its adapter, and wiring in composition. A program decides nothing: it sends a message.
- **One program for each level of trust.** What reads input from other processes holds no privilege. What runs
  as root is small, stands apart in `src/executables-rootful`, and shares only the foundation with everything
  else. `guides/rootful.md`.
- **At a security boundary, design and code defensively.** `guides/security.md` says how each is done here.
  - What crosses it is an opponent's until checked: parse it into a typed value at the edge, and refuse what
    is not understood. Never build a path, a command, or a query from it.
  - Check again on the far side. What enforces does not trust what asked, even when both are ours.
  - Fail closed. An error, a timeout, or a state nobody planned for opens nothing and restarts nothing.
  - Bound what comes in: its size, its count, its rate, and how long it may take.
  - Hand each part only what it needs. A part that watches is given nothing it could act with.
  - Allow by list, and keep a secret out of reach by its type.
  - Say in the design what a part that has been taken over could do, and make that as little as can be.
  - Every boundary has tests that try to cross it.

# Backend And Frontend
Two kinds of work with different demands. Know which one a change is, and bring the mind that work needs.

- **The backend** is the programs, the modules, the platform, the store, and what is installed: `src`, `tools`,
  `release/macos`. It demands design: clear boundaries between owners and inside the code, a lifecycle for
  every thing it runs or makes, and security boundaries. It speaks the model's words. Most guides are its own.
- **The frontend** is the dashboard, in `dashboard`, and the documents a user reads, in `release/documents`. It
  demands taste, the view from the person's side of the screen, and an understanding of that person: what they
  came to do, what they must see first, and what a word means to them. It speaks the person's words.
  `guides/frontend.md`.
- **The line between them is the API**: its routes and what they answer. The dashboard uses that and nothing
  else. The backend knows of no page, label, or layout, and is whole with no dashboard at all.
- **A concept stays on its side of the line.** "Managed Network" is the frontend's and the documents' name for
  what a person is offered. Nothing in the backend bears it, not a type, a route, a command word, or a
  message: there the module is `Network`. What the backend is built of, a module, an owner, a context, a
  project, is not put before a person as such. Where the two meet, the frontend translates, in one place.
- **A change that needs both is two pieces of work**: the backend's, finished at the API, and then the
  frontend's, designed from the person inwards. Neither is bent to save the other effort.

# Words
One name for one thing on each side of the API: the model's words in code, routes, and command words, which
are below; a person's words on screen and in documents, which are in `guides/frontend.md`. These are settled.
`local/design/domain-model.md` has every term with its meaning, written for a reader who does not know mihomo.

- **Module**: one capability, delivered whole. "Capability" explains the word and names nothing by itself.
  **Feature**: a named part of a module that a person uses, such as routing. **Platform**: what every module
  needs. **Owner**: the platform or a module, where a rule holds for both.
- **Program**: something of ours that runs: the daemon, the `switchboard` command, the web gateway, the
  installer. "Host" is .NET's word only: never a noun for a program of ours, and never the Mac.
- **This Mac** in prose, **machine** in a name: `MachineWoke`. An adapter to the operating system is named `MacOS`.
- **Protection**: something of macOS's that guards this Mac. A **reading** of one is `On`, `Off`, a version, its
  members, or `NotRead`. **Posture**: every protection's latest reading. **Standing**: `Protected` or `Exposed`.
- **Bounded context**: a part of an owner's model with its own language. **Aggregate**: a thing with an
  identity whose changes go through its own methods. There are five: `AccessToken`, `ControlAuditEntry`,
  `MachineBaseline`, `ProxyGroup`, `RecoveryPolicy`. (Per-installation singleton `UserPreferences` uses the
  same encapsulation pattern with fixed key `id = 1`.)
- **Network**: the module. "Managed Network" is the frontend's name for what it offers, and never a backend name.
- **Tunnel**, by itself, is the engine's virtual network device, and never the feature. **Routes** are this Mac's own.
- **Monitor**: the part that asks the probes. **Watch**, as a noun, is what the monitor keeps: its memory and
  its judgement. **Recovery mode** is how far the monitor goes: `Off`, or `Watch`, in which it diagnoses and
  does nothing else. "Watch mode" is the recovery mode `Watch`. It is stored, never a setting.
- **Proxy**: anything the engine can hand a connection to. **Exit**: a proxy that leaves through another
  machine, so not the engine's own direct connection, not its way of refusing, and not a group. **Exit in
  use**: an exit that a group ends at now.
- **Proxy port**: the port on this Mac that a program hands traffic to when told to use the engine as its proxy.
- **Engine**, never "core". **Controller**: the engine's own control API.
- **Dashboard** means SwitchBoard's own React app and nothing else. The **web gateway** is the program that
  serves it. mihomo's built-in web interface is the **engine UI**. Do not name anything in .NET a dashboard.
- **Administrator**: a person with an administrator's account on this Mac, who installs SwitchBoard and runs
  `switchboard`. **Local operator**: what the audit trail calls whoever ran that command.
- **A route and a command word say whose they are first**, in the same words in the same order:
  `/v1/network/routing/…`, `/v1/platform/audit`, `switchboard platform access token issue`.

# Guides
Read a guide when the work reaches it, and not before.

| When the work is | Read |
| --- | --- |
| Where something goes; what a project, a tool, or a directory is for | `guides/layout.md`, `guides/projects.md` |
| Adding or moving a project, or adding a module | `guides/modules.md` |
| A reference from one project to another, a package, what may depend on what | `guides/dependencies.md` |
| The model: an aggregate, a value object, an event, an error, a port | `guides/domain.md` |
| A message, a handler, an event, or the bus | `guides/messaging.md` |
| Returning, reading, or defining a failure | `guides/results.md` |
| C# of any kind: a type, an endpoint, a migration, an enum, a dependency | `guides/code.md` |
| Anything a caller, a browser, the engine, or another process can reach | `guides/security.md` |
| A program that runs as root, the installer, `release/`, anything done to a machine | `guides/rootful.md` |
| Anything made, kept, grown, or removed on an installed Mac or in the store | `guides/resources.md` |
| The network monitor: a probe, a signal, the diagnosis, the recovery mode | `guides/network-monitor.md` |
| Engine configuration projection, whitelist, forbidden parameters, or engine upgrades | `guides/engine-projection.md` |
| The dashboard, or a document a user reads: a page, navigation, a name or a word on screen | `guides/frontend.md` |
| Anything a person reads or operates: a page, a command's output, an error, a document | `guides/user.md` |
| Choosing a library or a tool, publishing a program, output on a terminal | `guides/stack.md` |
| Something that runs all the time or on every request: a loop, a probe, the store | `guides/performance.md` |
| A test, a fixture, a stand-in, or a rehearsal | `guides/testing.md` |
| A release: building one, its notes, its documents, a tag, an upgrade path | `guides/releases.md` |
| Building, testing, running a tool or a program | `guides/commands.md` |
| Something that is designed and not built | `guides/planned.md` |

# Keeping The Guides True
- This file and the guides hold principles, practice, and rules that are safe to publish. Reasons, history, and
  anything about one machine belong in the `local/` store. When the two disagree, `local/design/requirements.md`
  and `local/design/decisions.md` are right, and the guide is corrected in the same piece of work.
- **A rule goes in this file only if it binds every kind of work.** Otherwise it goes in the guide of the work
  it binds. A new kind of work gets a new guide, which begins by saying when to read it, and a row in "Guides".
  This file stays short: there is a limit, and a test holds it.
- Change them in the same piece of work whenever a principle, a rule, a boundary, a module, a project, a context,
  a command, or the stack changes, and whenever a decision in `local/design/decisions.md` alters a rule.
- When a defect shows that a practice was missing, add the practice, not the story. The story goes in
  `local/operations/implementation.md`.
- Never state a plan as a fact. What is decided and not built has one place, `guides/planned.md`.
- Rules, not history, and each rule in one place. If a second statement of a rule appears, merge the two.
- `AgentGuideTests` holds this file and the guides to the repository: every path, project, command target, and
  context they name exists; every project is described and every guide indexed; no section is missing; this
  file keeps to its limit; nothing names one machine or a program not yet built. Extend it with each new claim.
