# The Network Monitor

Read this when you touch the network monitor: a probe, a signal, the diagnosis, the watch, the recovery mode, or the pages it asks for.

The part of the managed network that is built. It watches, and it does nothing else.

- It is off unless the recovery mode is `Watch`. Nothing is asked by being installed, and a command that runs
  and ends never watches: the daemon hosts the monitor, through `INetworkMonitor`.
- The recovery mode is stored, in the one row of `network_recovery_policy`, and is the aggregate
  `RecoveryPolicy`. It is never a setting. It is set by `PUT /v1/network/recovery/mode`, which takes
  Administer, or by `switchboard network recovery mode set <Off or Watch>`; both run `SetRecoveryMode`, and
  both are audited. A mode is given by its name, exactly, and by nothing else.
- The command and the daemon do not talk to each other. The command writes the store, and the monitor reads
  the mode again every five seconds. A change made in the daemon itself raises a signal, and takes effect at
  once.
- What is stored is input. A number that is no mode is `Off`, and so is a mode that cannot be read; setting a
  mode always leaves the store saying that mode. The table refuses what is not a whole number where the mode
  is, and the repository reads the row so that even a value written around the table's checks neither makes
  the policy unreadable nor is converted into a mode. The monitor says every change of mode it sees, whoever
  made it. Switched off, it lets go of what it was asking and drops everything it knew.
- Setting the mode is one step under the store's write lock: read, decide, write. `IRecoveryPolicyRepository`
  has `ChangeAsync` for it and no way to write a policy that was read at another time. Two programs set the
  mode, and the second decides from what the first left.
- The mode is read on another thread than the watch's, and a reading has a deadline. A store answers on the
  thread that asked, and stands still while another program holds it. Keep three numbers apart, in this
  order: how long a statement waits for the store, how long the monitor waits for a reading, and how often it
  reads.
- It watches before it acts. It records what each diagnosis would call for and does none of it.
  `NetworkMonitor` is handed its probes, a way to read the mode, the signal that it changed, a clock, a log,
  somewhere to write what it knows, and a way to announce a diagnosis. Never hand it anything it could
  restart, reset, or reconfigure an engine with, or anything it could write the mode with.
- A probe is one question, on one path, with one deadline: an `INetworkProbe` in an adapter. It answers yes, no,
  or that something else answered in place of what was asked. Besides an answer it can say that it could not
  ask, which counts as nothing, or that its question does not apply now, which takes it out of the diagnosis.
  It never throws for what it finds, and it never says no for something it could not ask.
- One answer decides nothing. A signal falls after three failures in a row and rises after two successes. An
  answer that has grown old is no answer, and an unknown signal never counts as down.
- How long a signal has been failing is measured between the failures that were heard, from the first to the
  latest, and never against the clock. Time in which nothing was asked, or nothing counted, proves nothing.
- Proof has to be current. A signal that is up while its latest answer failed proves nothing. When something a
  restart could follow from begins to fail, the direct path is asked afresh, and an answer to a question put
  before a change says nothing about after it.
- What was known is forgotten when the world changes under it: the Mac slept, the network changed, the engine
  came back, or the monitor itself was held up. The monitor sees the first and the last for itself, from its
  two clocks. After each, failures are not counted for a while, except those of probes answered on this Mac.
- When every probe fails at once, the link among them, the fault is the monitor's. Nothing is diagnosed.
- A burst asks everything at once and then no probe faster than every two seconds. It ends when nothing is
  left to settle.
- The diagnosis is a pure function of the evidence. `DiagnosisRules.Decide` has no clock and no I/O, and is
  tested over every combination of signals. Every change of diagnosis is kept with the evidence it was made
  from, so that it can be made again and explained.
- A diagnosis that would call for a restart needs the network outside the tunnel to have been seen working,
  since the fault began. An engine that is gone, silent, or without its tunnel is the one exception, and the
  tunnel is believed only while the engine answers.
- What is sent outside the tunnel is sent for a reason. The probes that ask about the direct path, and the one
  that asks whether another exit works, are asked only while something else is failing. A probe that asks
  through the tunnel first sees that this Mac routes public traffic into it, and otherwise says that it could
  not ask: its request would leave from the machine's real address and be taken for the engine's.
- A probe's request says which page it is for and nothing of who sent it: no header of ours, no cookie, no
  trace. It follows no redirect, uses no proxy but the one it is about, and keeps no connection.
- The longest a probe can take is two page deadlines, and the monitor gives up on one only after longer than
  that. Keep the two apart when either number changes.
- The pages the probes ask for are settings, `Network:Monitor:Pages`. A page is an https address, or an http
  address on this machine, which is for a stand-in. Settings that break this stop the daemon from starting.
- The engine tests one proxy at a time, when a probe asks it to. The call that tests a whole group is never
  made: on it the engine clears a selection a person fixed.
- The monitor measures in its own time, counted from when it started, which does not jump when the wall clock
  is set. The wall clock is written beside a change of diagnosis for a person to read, and decides nothing.
- The monitor does not use what this Mac's own routes show. `GET /v1/network/routes` is answered from a
  reading of the route table that has a clock of its own and runs whatever the recovery mode; it is not a
  probe, no signal goes by it, and it reads nothing the watch keeps. `LinkPrimaryProbe` and the probes that
  ask whether a route lands on the tunnel decide for themselves, as they did. `guides/security.md` has its
  rules.
- What is wrong with a probe is logged once, until it answers again. A probe is asked for as long as the
  program runs.
- No test lets a probe reach the engine on the machine it runs on, or a site. `DaemonFactory` takes every probe
  out, and a test that wants probes names its own. A trial against a real engine starts its own, on its own
  ports and socket, and tells the daemon to watch a port nothing listens on in place of the conventional one.
- No trial switches a daemon to `Watch` unless its pages are stand-ins on loopback. `tools/watch-check.cs` is
  the one that does. The release verification runs the shipped settings, whose pages are real, so it sends
  `Off` and nothing else: a refusal that failed to refuse would then switch nothing on.
