# Security Rules

Read this when your change is at something a caller, a browser, the engine, or another process can reach: an endpoint, a token, the engine's controller, the dashboard, or the web gateway. The rules that bind every change, about secrets, configuration files, and `SECURITY INVARIANT` comments, are in `AGENTS.md`.

- Nothing on the unprivileged side runs as root, starts a process, or shells out.
- The API listens on loopback only. Do not add a setting that changes the bind address.
- Every endpoint except `/health` demands a permission. Tokens are accepted only in the `Authorization` header.
- `MihomoApiClient` is an allowlist. Adding a controller call is a security decision: record it in
  `local/design/security.md` first. Never add a call that upgrades, restarts, or reconfigures the engine from a
  caller-supplied path or payload. A test names every call the adapter can make, and fails when one joins them.
- The leak audit reads the engine and changes nothing. It is made from four reads, the version, the settings in
  force, the rules, and the proxies, each a GET to a path written in `MihomoApiClient`, with no body and
  nothing of a caller's in it. It is made when someone asks for it, and never on a timer. Never add the call
  that switches a rule off.
- What asking for the leak audit costs the engine is bounded, whoever asks and however often. One audit is
  under way at a time: whoever asks while one is, waits for that one and shares it. An audit that is finished
  is handed again to whoever asks within three seconds, `LeakAuditor.HandedAgainFor`, and then it is dropped:
  nothing of an audit is kept beyond that. What this Mac is asked for the audit, its own addresses, is one
  read at a time: a read that hangs is not asked again on top of itself, and nothing it throws reaches a caller.
- Every answer of the controller's is read against a size of its own and against the client's time, to its
  last byte: a few kilobytes for the version, a megabyte for the settings, sixteen for the rules and for the
  proxies. One byte more, or an answer that begins and does not end, is an engine that is unavailable. The
  rules and the proxies are read from first byte to last and no document is made of them, so that an answer
  costs what is kept of it and not many times its size. Both bounds are held on the client a host registers.
- What the engine answers for the leak audit is input, read field by field for its presence and its kind as
  well as its value. A field that is missing, of another kind, or of a value SwitchBoard does not know is not
  told, with the reason, and never a default; a list is understood only when every item in it is what the
  list holds. An engine that does not answer one of the reads is unavailable, and never an audit with nothing
  found. A field the engine leaves out of its answer, or writes as null, while it is off counts as off only on
  a version of the engine whose source was read, which is a list: that holds for every such field, a rule's
  word on whether it is switched off included. The rules, the proxies, and the members of one group each have
  a cap, and beyond it they are not told.
- Every check of the leak audit ends as exactly one of a finding, in order, or cannot be told, and nothing is
  in order that was not looked at or not understood. A rule that matches everything is the final match only
  when where its proxy leads is known: the engine passes over a rule whose proxy it does not list, or whose
  proxy passes on. A rule that refuses UDP puts UDP in order only when nothing before it takes what passed
  over a rule, and a leak that is established is said whatever comes after it. A test holds the UDP check to
  the engine's own way with a connection, for every list of rules up to a length.
- Nothing an engine's answer holds throws out of the adapter. An answer is read as UTF-8 and as nothing else:
  one that names another character set is an engine that is unavailable. Text that cannot be read, half of a
  pair of surrogates or bytes that are no UTF-8, is not understood, and it is found out in one place. In the
  rules and the proxies the name of a field is compared as it is written: what holds a name written with an
  escape is not understood, so that no field hides behind another spelling of its name.
- The engine's settings in force hold the keys of the servers it runs. Such a value is read for whether it is
  set, and nothing of it is kept, returned, or logged. A user name is counted and shown to nobody, the users a
  rule names included.
- The engine's own detail, what a rule matches and the addresses and prefixes in the engine's settings, is
  shown only to a caller that holds `Administer`. A caller that may observe is shown a rule by its index, its
  kind, and the proxy it names, and an address by what it is: this Mac only, every address, another address,
  or how many prefixes. The message says which, `GetLeakAudit(WithEngineDetail)`, the endpoint sets it from
  the token's own permissions, and nothing in a request can ask for it. The adapter tells each of the engine's
  values both ways, as `EngineWords`, and what is written without saying for whom is the plain telling.
- Whatever of the engine's is shown, beside a finding or in a sentence of SwitchBoard's own, a proxy's name
  included, is text on one line and no longer than its bound. That goes by what a character is, in
  `EngineText`, and not by a list of the ones thought of: a control character, a line or a paragraph
  separator, a character that is not shown or that turns text round, one for private use, one that is not
  assigned, and half of a pair of surrogates are each replaced.
- The HTTP client that carries the controller's address and secret is `SwitchBoard.Network.Mihomo`'s own. It
  is never registered with the HTTP client factory, or anywhere else it could be asked for by a name.
- The installer asks a configured TCP controller only at loopback or an address one of this Mac's interfaces
  holds at that moment; a wildcard means loopback. When adopting a configuration, any other address stops
  staging before an account or file is made. An already adopted configuration's former address does not
  block staging. The sender checks again before sending a request or the secret; unreadable interfaces refuse it.
- The engine's own controller is SwitchBoard's to control: the installer closes it, the daemon reports whether
  anything else can reach it, and nothing reopens it. The engine UI is reached only through the gateway in
  `SwitchBoard.Network.Mihomo.WebUi`, whose relayed calls are an allowlist recorded in `local/design/security.md`.
- That gateway relays a read because the list names its path, never because it is a read: the engine answers
  reads that change it. Of the engine's running settings it relays the routing mode alone, decided on the
  body, and the bytes it sends are the bytes it checked. Never relay the test of a whole group, a provider's
  health check, or a call that has the engine resolve a name. What it answers, no page may frame.
- Every listener is bounded where it is made, by named constants with their reasons: connections at once,
  upgraded connections, headers in number and in size, a body's size, time for the headers, and idle time.
  Today that is `ApiListenerLimits`, `GatewayListenerLimits`, and `EngineUiListenerLimits`.
- Nothing that is refused writes a line of its own to a log: not a request without a token or without the
  permission, and not a connection that came when a listener was full. The daemon counts them in `RefusalLog`
  and says an interval once. A valid token that lacks a permission is named there, with what it lacked and
  the route as the daemon declares it; a token that is not valid is never written in any form. Whatever the
  framework would write for each is held back, and a new listener or scheme holds its own back too.
- A caller never chooses the trace its request is filed under. The daemon and the web gateway install a
  propagator that takes nothing from a request and puts nothing on one, before the host is built.
- The network monitor is off unless someone switches it on, which takes `Administer`. It sends nothing in the
  clear to another machine, and never asks the engine to test a whole group. The mode it reads from the store
  is input: what is no mode, or cannot be read, is off. Its rules are in `guides/network-monitor.md`.
- What a request's body says is taken from the body alone. A value that belongs in the body is marked
  `[DontBind(BodyOnly.Not)]`, because the framework would otherwise let the address replace it; a value from
  the route excludes the address's query the same way. A body that names a property twice is refused.
- The store is the daemon's account's alone, and is the gate for everything kept in it: tokens, the audit
  trail, the recovery mode. What is read back from it is still checked, because whoever can write the file
  can write it around the commands.
- Installed caller startup has no store: the wrapper makes a new environment with a fixed allowlist and
  startup variable, the CLI checks its own word allowlist, its composition binds no inherited settings,
  and the storage adapter refuses resolution before finding a path. Only program code can disable the
  store; ordinary storage configuration cannot. Installed store startup refuses caller `--data-dir`.
  An exact `--help`, `-h`, or `-?` before the first `--` (or with no `--`) never invokes an action, even
  when an option would consume it as a value; after that terminator it is an argument. The CLI expands no
  response file in any startup state, and its built runtime configuration disables startup hooks even
  when it is started directly. `InstalledCliTests` and `JobTemplateTests` hold these.
- The audit trail drops only its oldest entries, only by its retention, and never silently: its answer says
  how many it has dropped and when the oldest it holds occurred. No setting takes the retention below its
  floor, a trim is not something a caller can ask for, and an access token that is still valid is never
  removed.
- The audit trail is chained. Every entry carries a link: a SHA-256 over the link of the entry before it and
  over one fixed encoding of the entry's number and of every field a person can read of it. The link and the
  rule that checks it are the model's, `AuditLink` and `AuditChainWalk`, and a test holds the encoding to an
  answer worked out by hand: never change it for entries that exist. An entry is written and linked in one
  step under the store's write lock, whichever program records it. A trim keeps the link of the last entry it
  dropped, in the step that drops it. A store is made with the chain in it: the table takes no entry without a
  link, an entry is written with its link, and nothing links one later. An entry's number is given in that step
  too, one more than the last number given, which is kept in a row of its own: no number is given twice.
- Verifying names the first break and its kind, and is never done for a request: the daemon verifies in the
  store's daily upkeep and answers from what that found, and the command verifies when asked. A trail that
  does not verify is evidence, not an outage: it is said once and kept, and it stops neither the daemon nor
  an entry from being recorded.
- Say what the chain does not do, wherever it is described: whoever can write the store can make every link
  again after the one they changed. It shows a change made by something that did not, and an entry that was
  removed or put in another order. Never call the trail tamper-proof, and never describe an anchor outside
  the daemon's reach as existing: `guides/planned.md`.
- The machine module only reads this Mac, and nothing it reads is acted on: no setting is changed, nothing is
  removed, nothing is restarted. Its rules, each with a test that fails without it:
  - A source of posture that cannot be read is `NotRead`, with the reason, and never on, off, or a shorter
    answer than the truth. That holds for a call that fails, a file that is refused, missing, a link, too
    large, or no property list, a value of another kind than it had, a source that throws, and one that does
    not answer within its deadline. A source answers for whatever it is given and throws for none of it.
  - What is missing is an answer only where a source says so in its own code, and only of something that was
    read. A file that was read and names no account to log in is automatic login off. The file that keeps the
    remote management agent running means "off" by not being there only while the folder it would be in is
    there: with no such folder, the layout is not the one that was verified, and the reading is `NotRead`.
  - A source is asked on every version of macOS, and a reading is verified only on a version its source was
    verified on. Every source says which versions those are, in its own code, as `VerifiedOn`: they decide
    whether a reading is verified, and not whether the source is asked. A new version is added to a source
    only after someone has looked at that source on it.
  - An unverified reading is never counted or shown as protected. What a source reads on a version it was not
    verified on, or where the version cannot be told, the model marks unverified: what would stand `Protected`
    stands `Unverified`, an exposure still stands `Exposed`, and the detail says first which macOS it was read
    on and which its source was verified on. A reading nobody took with a version is unverified too. Whatever
    counts or colours goes by how a reading stands and by nothing else, and only `Protected` is good.
  - Reading where nobody has looked must not hurt. A source only reads, and what it meets there is `NotRead`
    with the reason like anything else it cannot read: a call or a library this macOS no longer has, a file
    that moved, a value of another kind. None of it is an exception that reaches whoever asked, and none of
    it is guessed at. What cannot be ruled out is a call that still answers and means something else, and
    that is why what is read there is never taken for protected.
  - What is compared is the version macOS gives, as 27.0.1, and nothing finer. Two builds of macOS that share
    a version are one version to this, and what a source verified on one reads on the other is verified. So
    it is a version that is verified, in a name, a comment, a reading's detail, and a document, and never a
    build.
  - What this Mac says is input, the system's own files included. A file is read by `BoundedFile`: opened
    once, through no link anywhere in its path, only when it is a regular file, and no larger than a limit.
    A property list is read by `PropertyListReader` and by nothing else: it bounds the bytes, then the depth,
    the number of values, and the text and data of what the system's library made of them. A path is a
    constant written out in full with the real names of its directories, never made from what was read.
  - Every call into a system library names the library by its full path. Its signature, each size and place
    in a structure it reads by, and each constant are those of the SDK's headers for both kinds of Mac, and a
    test holds them to that: it writes them out as C from the adapter's own numbers and compiles that against
    the SDK. On a Mac with no SDK that test is reported as skipped, with the reason, and never as passed.
  - The calls the adapter makes into a system library are a list, in that test. A call joins the adapter by
    joining the list, with how the header declares it, or with the word that the SDK has no header for it.
  - What the system's library hands the reader of property lists is released on every path. A test holds that
    by measuring the process over many thousands of readings, and not by a count the reader keeps of itself.
  - Who administers this Mac is read as the members of its group of administrators, and a list is answered
    only when it cannot be the flat file's. The call that asks falls back on the flat file of groups, without
    saying so, when macOS's directory service does not answer, and that file names the system's own account
    and nobody else. So an answer that names nobody, or nobody the flat file does not name, is `NotRead`, and
    so is any answer while the flat file cannot be read.
  - Such a list is the group's members by name. It is not everyone who administers this Mac: whoever is a
    member through a nested group, or by identifier alone, is not in it. The reading says so, and so does
    whatever describes it.
  - A reading of a sharing service says what launchd is told, in its record of overrides and in the job's own
    file, and not what is listening: a job that was loaded past its override reads off while it runs. The
    update switches and the login window's are read from their own files, and what a configuration profile
    manages in their place is not read. Neither has a reader. Say both wherever these readings are described.
  - Nothing the module reads is sent anywhere, and no assembly of it references the networking library.
  - The API names who administers this Mac only to a caller that holds `Administer`. A caller that may observe
    is told how many administrators there are. The names are in no detail, no log line, and no printed reading.
    The posture command reads as whoever runs it, without a store on an installed Mac, and shows the names
    that account may read from macOS.
  - The tampering watch holds each watched set against the baseline the owner approved. A set that was not
    read is `NotRead` against it, never as approved, and keeps nothing it held before. A set read on a version
    its source was not verified on stands `Unverified` where it would stand `AsApproved`, and a change is
    `Changed` wherever it is seen. Nothing approves but a person: the reading on the clock only reads. A
    reading of the sets is done within one deadline, the version of macOS read with them included.
  - An approval names the digest of the inventory it was shown, and is refused unless the sets read there and
    then are that inventory, member for member. The digest is of every set, whether it was read, and each
    member's identity and fingerprint, and of nothing else, so that reading the same sets again does not make
    what was looked at stale.
  - Of two approvals at once, the slower is refused, in one program or in two. An approval names the sets that
    were approved when it began to read, and is written only if, under the store's lock for writing, they are
    still the ones approved.
  - An approval reads the sets in a reading that begins after it asked. It waits for the reading under way at
    most, and then for the next, which every approval that asked before it began shares, so that a burst costs
    two readings. Past eight waiting, an approval is refused at once, with a failure of its own, and a reading
    that everyone who asked for has stopped waiting for is not begun. The reading on the clock joins the one
    under way, and never waits behind those.
  - The baseline in the store is input. It is read whole or not at all: its sets and their members are read of
    one moment, and a store that holds more rows than a baseline can is not read, never read in part. A set or
    a member is approved only where every value of it is understood as it is written: a value that is there
    and of another kind is not taken for one that is not there, a name is checked and not cleaned, an identity
    is in the form the model makes, and two rows of one member are both dropped. What is not understood is
    dropped, and then shows as not approved or as added, never as approved. The rows are read with checks of
    kind, of length in characters and in bytes, of a NUL, and of a key's and a fingerprint's form, and with a
    bound on their count. A name, a version, and an identity are read as bytes and decoded strictly: bytes
    that are not text are not understood, and a replacement character that was written stays apart from one a
    decoder would put in. The tables refuse what fails those checks of kind, length, NUL, and form. They do
    not bound the count, cannot tell that a text's bytes are text, and take values the model then refuses,
    such as a name with a space before it or a number that is no watched set.
  - Not getting a lock the store needs within its allowance, as an approval does that waits for the lock
    another program holds for writing, a store that cannot be opened, and one that does not hold the
    baseline's tables are answered as unavailable, and nothing of an approval is stored. A reading beside
    another program's write takes no such lock, and is not refused: it reads the store as it was before that
    write.
  - A member's identity is a map of this Mac's weak places. It is in no log line, no exception, and no
    `ToString` of the model, of the records the API answers with, or of a row read from the store. A source
    that fails, and the reading of the version of macOS, are logged by the kind of the failure, not its text.
  - Two limits are known and accepted, and are said wherever an approval is described. An approval binds to
    the reading it took, member for member, and not to this Mac as it is when the approval is stored: what
    changes after the sources answered is seen at the next reading, as a change. And an approval and its entry
    in the audit trail are two writes, as they are for every audited command: a program stopped between them
    leaves the approval stored with no entry, and an entry that cannot be written leaves the approval stored
    while whoever approved is told it failed.
  - "On" is not good news for every protection. What is shown as good or bad goes by a reading's `Standing`,
    which the model works out from which way the protection's switch means: a sharing service that is on
    stands exposed.
- What this Mac's own routes show, `GET /v1/network/routes`, is read from this Mac alone, and nothing is acted
  on because of it: no route is removed, no network is left, nothing is restarted, and the monitor does not
  go by it. Its rules, each with a test that fails without it:
  - It starts no program. The route table, with the neighbours' entries in it, is one call into the kernel.
    The lease of the primary link is SystemConfiguration's one public call for it, and the router the system
    resolved for that link is SystemConfiguration's public call for a value of its dynamic store. All are in
    `SwitchBoard.Network.MacOS`, each library named by its full path, each signature, layout, and constant
    checked against the SDK's headers for both kinds of Mac. The one rule of the layout that is in no header,
    that consecutive socket addresses are each rounded up to four bytes, is held by every record itself. The
    two names the resolved router is kept under are in no header of the SDK either: they are in Apple's
    published source and are no interface Apple promises, so a value that is not there is only that.
  - Unreadable is never "no such route". A call that fails or is refused, a table that is too large or cannot
    be understood, a lease that cannot be read, a source that throws, and one that does not answer within its
    deadline are each not read, with the reason, and every check that needs what was not read says that it
    cannot tell. A table with no route in it is not a table. Before the first reading every check says that
    nothing was read. Nothing is in order that was not looked at, a table that was cut at its cap included.
  - What the kernel hands over is input. Every record's own length is honoured and bounded: a record shorter
    than its header, longer than what is left, of another version or kind, or whose addresses do not end
    exactly where it ends, ends the reading as not read, and nothing read until then is kept. Nothing is
    allocated from a size the kernel reports without a bound. The routes taken, the routes one option of a
    lease carries, and an option's bytes each have a cap, and what was cut says so.
  - What the system's configuration hands over is input, and is released on every path. Its kind is checked
    before it is treated as that kind, what it holds is copied into plain values within a bound before it is
    let go, and a text is held to exactly the form it is written in: a hardware address, an address, an
    interface's name, or not understood.
  - Only "there is no such entry" is taken for a link without a lease or a router that was not resolved, and
    only from the question that was itself answered so. Why a call handed nothing over is a status the
    system's library keeps for each thread, which an earlier call may have left: it is asked only straight
    after the one call for a value that handed nothing over, and never for the call that reads the lease.
    A lease that is kept and was not handed over was not read.
  - The source states the versions of macOS it was verified on, as `VerifiedOn`, and is asked on every
    version. A reading on a version it does not list, or on one that cannot be told, is unverified:
    `verified` is false at the top of the answer, a finding still stands and says so in its words, and
    nothing is in order. What looked in order cannot be told, for the reason `UnverifiedVersion`, with what
    was read beside it. `RouteRecord` decides that, not the source. Reading on such a version does not
    hurt: a library, a symbol, or a call that is not there is that part not read, and never a failure.
  - The gateway's hardware address is the kernel's own neighbour entry whenever the kernel tells it. Where it
    does not, as for an account macOS does not tell neighbours to, it is what the system resolved when it
    configured the link, used only for that very gateway on that very link, and never on a table that was
    cut short and shows no entry for the gateway. The answer says which it was, `hardwareAddressSource`,
    and whatever is said by the second says what it is worth: it shows a gateway that is another machine
    than when the network was first seen, and it may not move when only this Mac's neighbour cache is
    deceived. Where neither tells, the check cannot tell.
  - A finding has one of two levels. `Now` is for what takes traffic to the Internet past the tunnel, or may:
    the tunnel not holding the default for addresses of the Internet, a route narrower than the tunnel's for
    such addresses by a link that is no tunnel, a lease that pushes one, a public range as a link's own, a
    gateway at another hardware address. `WorthKnowing` is for what an honest network or another tunnel
    leaves: a private, shared, or unique-local range by a gateway, another tunnel's routes, a lease that
    pushes only a route for everything. A range counts as never of the Internet by a list in the model, and
    what is not on it counts as of the Internet. What matters now is shown first, and only it is a warning
    in the log.
  - What is no route around the tunnel is a list in `RouteRules`, each entry with its case in a test: the
    range the primary link is directly on, a private range another link is directly on, a neighbour's entry,
    a gateway's own route, link-local, multicast, and broadcast destinations, loopback, this Mac's own
    addresses, a route the kernel cloned, a route only for traffic bound to its interface, and the tunnel's
    own. A route is set aside for what it is, never for what it says of itself.
  - A network is known by its gateway's address and its range, which can be forged. Knowing one never puts a
    finding in order: a network seen for the first time is not told. The kernel's stand-in for a hardware
    address it held back is never compared as an address.
  - What the engine names as its tunnel's device is input: it becomes an interface's name or nothing. An
    engine that could not be asked has not said that its tunnel is off.
  - Addresses, hardware addresses, and the names of interfaces are in the answer, for a caller that holds
    `Observe`, and in no line of a log, an exception's text included. A line says that something changed,
    which check, and when: once, when it changes.
  - It is kept in memory and nowhere else, and what is kept has caps: the newest 200 changes, and 64 networks.
    That a check could not look again is not that its finding went: what it last told stays in place.
- The dashboard reaches the system only through the daemon's API, sends its token only in the `Authorization`
  header, and renders text only.
- The web gateway is what a browser talks to, so it stays small and holds nothing: no token, no secret, no
  reference to any other SwitchBoard assembly. It passes on only `/health` and `/v1/`, adds nothing to a
  request, and listens on loopback only. Do not give it a setting that names another machine, a credential of
  its own, or an endpoint of its own. If the dashboard needs something, the daemon's API gains it.
- The daemon serves no files. Static content belongs to the web gateway.

## Defensive design and code at a boundary

`AGENTS.md` says that a security boundary is built defensively, and lists what that means. This is how each
point is met here, so that new code at a boundary is written the same way. The boundaries are: a caller and the
daemon; a browser and the web gateway; the daemon and the engine's controller; the unprivileged side and
anything that runs as root; a release and the machine it is installed on; and SwitchBoard and the network.

- **Parse at the edge, into a type that cannot hold a bad value.** A name, an address, a port, a path, and a
  mode each become a value object or an enum the moment they arrive, by a `Create` or a validator that returns
  a failure. Past that point nothing handles the text they came as. An options class is validated when the
  program starts, and a program that is given settings it refuses does not start.
- **Never build a path, a command line, a query, a header, or a rule from what a caller sent.** A name that has
  to go into a URL is one escaped segment. A file is found by a name from a fixed list. What cannot be done
  that way is not done.
- **Check again on the far side.** The side that enforces does not trust the side that asked, whoever wrote
  it. What the daemon limits, a program that runs as root limits again for itself. An adapter checks what the
  engine answered before the model sees it.
- **Fail closed, and say so.** An error, a timeout, an answer that cannot be read, and a state nobody planned
  for each take the branch that opens nothing, starts nothing, and restarts nothing. Unknown never counts as
  either yes or no. A layout that cannot be classified is refused.
- **Bound what comes in**: a request's size, a list's length, how long a call may take, and how often
  something may be asked or done. Every wait has a deadline, and every loop that acts has a budget.
- **Hand each part only what it needs.** A constructor's parameters are the whole of what a class can do. A
  part that watches is given nothing it could act with; a part that serves files is given no token.
- **Allow by list.** Controller calls, relayed routes, installed files, permissions, pages, and package
  references are lists of what is allowed, each with a test that fails when something joins it unannounced.
- **Keep secrets out of reach by construction.** A secret is a type whose `ToString` reveals nothing, is
  compared in constant time, lives only as long as it is needed, and is never part of a message that is queued.
- **Design for the part that has been taken over.** The design of anything at a boundary says what that part
  could do if an opponent ran it, and the answer is made as small as it can be before any code is written.
- **Every boundary has tests that try to cross it**: a name with a path in it, a value that is too large, a
  request without its token, a request out of order, a redirect, an answer that is not what was asked for. A
  security property is not done until its test has been seen to fail without it.
