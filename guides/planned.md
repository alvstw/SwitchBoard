# Designed, Not Built

Read this when your work comes near something that is decided and not built: the managed network beyond watching, telemetry, or a program that does not exist yet.

What is listed here is decided and is not in the code. Do not describe it as existing, and do not build around
it. When it is built, its rules move into the guide of their kind, or into `AGENTS.md` if they bind every change,
and its entry here goes.

- **The managed network**: the service owns the machine's network. While the managed network is started, the
  machine's traffic is routed by the engine by the owner's rules and nothing leaves any other way. An ordinary
  local user can start and stop it, and a lost connection is detected and the engine restarted. The design is
  `local/design/managed-network.md`. It is built in the Network module, to which it adds contexts. It adds a
  fourth permission, Power, and two programs: `SwitchBoard.Broker` in `src/executables-rootful`, which runs as
  root, is native, and takes no package at all, and `SwitchBoard.UserCli` in `src/executables`, an ordinary
  command-line program that shows its output the way the operator CLI does and groups its commands by module.
  A release then has seven parts, and the installer becomes an installed one. Its first part, watching, is
  built, and its rules are in `guides/network-monitor.md`. Everything below is not built: nothing guards, nothing
  restarts an engine, and the monitor's own check of the direct path and its passive signs do not exist. These
  rules bind any work on it from the first line:
  - The network is in one of three states and no other: stopped, sealed, running. The broker keeps them.
  - While it is started the guard is on, always: at boot, through a crash, through a restart. It comes off for
    one reason, a person stopping the managed network, and then as the last step.
  - No request admits the tunnel, and no request takes the guard off. The broker admits the engine's own
    tunnel, named by the engine, when it sees for itself that the engine holds the traffic.
  - Only the broker touches the packet filter or starts, stops, or restarts the engine. Its rules are constants
    in its own code, and it takes no path, command, interface name, or rule text from a caller.
  - The broker takes a caller's account from the kernel, never from the caller. From an ordinary user it reads
    one of six fixed words and nothing longer.
  - Stopping and recovering must work when the daemon, the database, and the browser do not. The user command
    talks to the broker and to nothing else.
  - A person at the command outranks the API. Once a person has locked the managed network, the API cannot
    stop it, and what the broker records about who set the state is root-owned.
  - Who may use the command is a group that the installation fills from named accounts, `upgrade` included,
    and that `switchboard users` changes afterwards. Nobody is in it unless named.
  - Every exit has a flag that says whether it may be probed, allowed unless someone says otherwise. A probe
    switched off that way is not asked, and its absence is never read as a fault.
  - A check that leaves from the machine's real address is made only when the engine cannot confirm the direct
    path, and it proves who answered by certificate.
  - A guard that cannot be put on means the managed network does not start. An engine that cannot be brought
    back leaves the machine sealed until a person stops the managed network.
  - Passive signs only start active probes and are never evidence.
  - A safeguard that stays on is checked by its effect for as long as it is on, not once.
  - What a diagnosis calls for is done only after watch mode has shown, on the machine, that the diagnoses are
    right. Acting is a mode of its own, and the owner switches it on.
- **An anchor for the audit trail's chain**: the trail is chained, and whoever can write the store can make
  the chain again, so nothing outside the store vouches for it. An anchor outside the daemon's reach, which
  closes that, is to come with the root broker. Nothing of it exists: do not describe the trail as
  tamper-proof, and do not build a stand-in for the anchor on the unprivileged side, where it would be
  written by the same account as the store.
- **An authenticated transport, the proofs on a Mac.** The daemon and the web gateway speak HTTPS, each with
  an identity the installer makes on the Mac, and neither runs without one: `tools/identity.cs` makes
  throwaway ones for a run from source. A client binds to the daemon by its key; the gateway answers only as
  `switchboard.localhost`; the job definitions have launchd hold the two ports; and the release verification
  asks over TLS, by key. What is not done is what only root at a Mac can show: a role account serving TLS
  under launchd, launchd handing over the sockets, and an account trusting the dashboard's certificate in a
  browser. What stands in for launchd in a rehearsal hands over no socket, so say nowhere that those are
  proven. Never add a setting that lets the transport be switched off. The design is
  `local/design/transport.md`.
- **The dashboard, as designed**: a system manager's console for an engineer, with one pattern for every page
  and a session that knows what its token may do. What the daemon is to answer for it, route by route, is
  `local/design/dashboard-api.md`; the screens are in `local/design/dashboard.md`. Build no page for what the
  daemon cannot answer yet.
- **The dashboard, laid out from the person's side**: its sections are still the modules, its addresses still
  follow the routes, and its names are still the API's. All three were designed before the line between the
  backend and the frontend was drawn, `guides/frontend.md`, and are to be designed again from what a person
  comes to do, and shown to the owner, before they are changed.
- **The Machine module beyond posture**: a watch for tampering against a baseline the owner approves, whether
  macOS and its malware data are current, and which programs on this Mac listen. The design is
  `local/design/machine.md`. Its first part, posture, is built: the module's projects, its reader of property
  lists, `GET /v1/machine/posture`, and `switchboard machine posture show`. Of the watch for tampering, the
  model, the store of the baseline, the record that reads the watched sets, and the two messages are built;
  no source reads a set yet, so every set is not read, and nothing hosts the reading on its clock. Still to
  come: a source for each set, the file sets first; `GET /v1/machine/tampering` and
  `PUT /v1/machine/tampering/baseline`, both needing `Administer`, the inventory being knowledge about this
  Mac of the same kind as which program talked to where; `switchboard machine tampering show` and `approve`;
  and the daemon hosting the reading. Nothing is compared against a feed, and nothing is fetched. These rules
  bind any work on it from the first line, and posture and the watch for tampering already keep them:
  - It only reads. Nothing on this Mac is ever put right by it: not a launch item removed, not a certificate
    untrusted, not a setting changed.
  - A source that cannot be read is "not read", never on and never off. Each source says which versions of
    macOS it was verified on; it is read on every version, and what it reads on another is "unverified" and
    never counted as protected.
  - What this Mac says is input: read with a size limit, never through a link, never by starting a program.
  - Nothing read is sent anywhere. What is fetched to compare against is fetched and matched on this Mac.
  - An identity is never a file's content: no key material, and nothing of what a person's own files hold.
- **Telemetry**: traces and measurements for looking back and for analysis, kept in a store of their own. The
  design is `local/design/telemetry.md`. These rules bind any work on it:
  - The store always has a size cap, a retention period, and a rolling window. Each has a default and can be
    changed while the daemon runs. There is no setting that removes one.
  - Cleaning up can be asked for at any time, and is done to completion.
  - A span for each audited action can be produced. It is off unless someone switches it on.
  - The audit trail is not telemetry. It keeps a window and a cap of its own and says what it has dropped;
    it is never sampled, and it does not move into the telemetry store.
- **Native programs still to come**: the broker and the user command are native from their first line. The
  daemon and the operator CLI stay as they are while they use EF Core. The findings and the decisions are in
  `local/design/native-aot.md`.
