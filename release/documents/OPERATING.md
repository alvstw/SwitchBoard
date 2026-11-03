# Operating SwitchBoard

Day-to-day use once it is installed.

Commands that start with `sudo ./installer/switchboard-install` are run inside the release folder,
`@RELEASE@`, which you kept: checking, upgrading, and removing the installation are done from it.

## The three things that are different now

1. **Do not start the engine by hand any more.** It starts at boot. A second copy would fight the first for the
   same ports.
2. **The engine runs from a copy of your configuration.** Editing your original file changes nothing. See
   "Changing the engine's configuration" below.
3. **The engine runs from a copy of its binary.** Updating mihomo through your package manager does not change
   the engine that is running. This release cannot upgrade that copy for you; see "Limits" at the end.

## Access tokens

Tokens are issued from an **administrator account** with the `switchboard` command. A word that reads or
changes what SwitchBoard keeps says why, then asks for your administrator's password every time, also when
you gave `sudo` your password a moment ago. If Touch ID is switched on for `sudo` on this Mac, that is a touch
each time. Bare invocation, `--version` as the sole word, an exact `--help`, `-h`, or `-?` before the first `--`
(or with no `--`), the dashboard's certificate words, and `machine posture show` run as your own account
without asking for an administrator or opening a store. A help word after that terminator is an argument.
The command does not expand `@` response files.

```sh
# Issue. The token is printed once and cannot be shown again.
switchboard platform access token issue --name my-dashboard --permission Observe --permission Control

# A read-only token that expires in a week.
switchboard platform access token issue --name status-widget --permission Observe --expires-in-days 7

switchboard platform access token list
switchboard platform access token revoke <id>
```

| Permission | Allows |
| --- | --- |
| `Observe` | Seeing the engine's state, the proxy groups, the leak audit, this Mac's routes, and its posture |
| `Control` | Changing which proxy a group uses |
| `Administer` | Seeing the audit trail; opening and closing the engine's own web interface; with `Observe`, the engine's own detail in the leak audit and the administrators' names |

- Permissions are independent. `Control` without `Observe` can change a selection but cannot list the groups, so
  a dashboard token normally needs both.
- Give each person, browser, or script its own token, with only what it needs. Then you can revoke one without
  disturbing the others, and the audit trail tells them apart by name.
- A token expires after 90 days unless you say otherwise. `--never-expires` exists; prefer not to use it.
- A revoked or expired token stops working on the next request.
- A token is removed 90 days after it expired or was revoked, and is then no longer listed. A token that is
  still valid is never removed. The audit trail goes on naming a removed token, by its name and its id, in
  every entry it made.
- **Another account on this Mac** that is not an administrator cannot issue tokens. Issue one for it and hand it
  over; it then uses the dashboard and the API like anyone else.

## The dashboard

Open `https://switchboard.localhost:7781` on this Mac and paste a token. It is remembered for that browser tab
only; closing the tab forgets it. The address is that name and no other: the web gateway answers nothing
asked for as `127.0.0.1` or `localhost`. Run `switchboard platform dashboard trust` as your own account;
Safari then accepts the certificate, but Chrome keeps its warning because it does not read a trust limited
to one name. `INSTALL.md` says what the command does.

It is laid out as SwitchBoard is: the rail on the left names each part by its owner, the bar at the top has one
lamp with a word for each part, and the line at the bottom says when the daemon last answered. A page's address
is the same words as its route in the API and its word in the `switchboard` command.

| Page | Shows | Needs |
| --- | --- | --- |
| Home | One line for each part, with what it would have you look at first. The leak audit has no line there, because it is asked by hand and never on a timer | `Observe` |
| Network, Managed network | The recovery mode, and the switch for it. In `Watch`: the diagnosis, what it would call for, every signal grouped by how far from this Mac it reaches, and the changes of diagnosis it remembers | `Observe`; `Administer` to switch |
| Network, Routing | Each group, its members, and the one in use, followed through groups that select groups. Choose a member, confirm, and what the engine then says is read back | `Observe`; `Control` to switch |
| Network, Engine | Version, mode, tunnel, proxy port, whether anything besides SwitchBoard can reach the engine's controller, and the switch for mihomo's own web interface | `Observe`; `Administer` to open or close |
| Network, Leaks | The leak audit, asked when the page is opened and by **Ask again**, never on a timer: findings, a leak or an exposure now first, each with what was seen, the engine's own words, and what it means; the checks found in order; the checks that cannot be told, each with why. All three are always shown with their counts. An engine that does not answer is shown as that, not as an audit with nothing found | `Observe` |
| Network, Routes | Whether anything on this Mac sends traffic around the tunnel, as the daemon last read it: what was found, what matters now first; what was looked at and is in order; what could not be told, and why; and the gateway, with where its hardware address was read from. A reading more than 90 seconds old is said to be overdue and is not shown as good | `Observe` |
| Machine, Posture | Every protection of this Mac with its latest reading, what stands exposed first: on, off, a version, or how many members; how it stands; where it was read from and when; and why one was not read. Who administers the Mac is counted, and named only to a token that also holds `Administer` | `Observe`; `Administer` as well for the administrators' names |
| Platform, Access | The token this tab holds: its id, what it may do, and how that is known. **Forget token** ends the session | any token |
| Platform, Audit | Who changed what, newest first, with a filter and each entry's detail | `Administer` |

A page your token may not use says which permission it lacks. Groups in which the engine chooses by itself,
such as fallback and url-test groups, are shown but cannot be switched by hand. Every change asks first, and
what it will send is shown before you confirm. `?` lists the keys.

It asks the daemon again every five seconds, and stops while its tab is hidden. The daemon trims the audit
trail at startup and then daily to the newest 100,000 entries within the last year, unless set otherwise;
entries can exceed that count between trims. When it has dropped older ones, the page says
how many and where the trail now begins. An answer the dashboard cannot make sense of, from a daemon of
another release for instance, is shown as a failure of that one read, named `UnreadableAnswer`, and the rest
of the page goes on.

If the bar or the Engine page warns that the controller can be reached without SwitchBoard, something has
opened a control port on the engine again. Run `sudo ./installer/switchboard-install verify`.

## The API

For scripts. Send the token in the `Authorization` header. The daemon answers over TLS only, with a
certificate made on this Mac that no authority signed, so a script names that certificate's file and takes an
answer from nothing else. Every account can read the file; it holds no key.

```sh
TOKEN='sb_...'
CERT='/Library/Application Support/SwitchBoard/identity/daemon.crt'
curl -s --cacert "$CERT" https://127.0.0.1:7780/health
curl -s --cacert "$CERT" -H "Authorization: Bearer $TOKEN" https://127.0.0.1:7780/v1/network/engine
curl -s --cacert "$CERT" -H "Authorization: Bearer $TOKEN" https://127.0.0.1:7780/v1/network/routing/proxy-groups
curl -s --cacert "$CERT" -H "Authorization: Bearer $TOKEN" https://127.0.0.1:7780/v1/network/leaks
curl -s --cacert "$CERT" -H "Authorization: Bearer $TOKEN" https://127.0.0.1:7780/v1/network/routes

# Switch a group to another member. Needs Control.
curl -s --cacert "$CERT" -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"proxy":"<member>"}' 'https://127.0.0.1:7780/v1/network/routing/proxy-groups/<group>/selection'

curl -s --cacert "$CERT" -H "Authorization: Bearer $TOKEN" 'https://127.0.0.1:7780/v1/platform/audit?limit=20'

# Whether this Mac's own protections are on. Needs Observe.
curl -s --cacert "$CERT" -H "Authorization: Bearer $TOKEN" https://127.0.0.1:7780/v1/machine/posture
```

| Endpoint | Needs |
| --- | --- |
| `GET /health` | nothing |
| `GET /v1/network/engine` | `Observe` |
| `GET /v1/network/engine/lifecycle` | `Observe` |
| `POST /v1/network/engine/restart-reservations` | `Administer` |
| `PUT /v1/network/engine/restart-operations/{requestId}` | `Administer` |
| `GET /v1/network/leaks` | `Observe` |
| `GET /v1/network/routes` | `Observe` |
| `GET /v1/network/routing/proxy-groups` | `Observe` |
| `PUT /v1/network/routing/proxy-groups/{group}/selection` | `Control` |
| `GET /v1/network` | `Observe` |
| `GET /v1/network/recovery/mode` | `Observe` |
| `PUT /v1/network/recovery/mode` | `Administer` |
| `GET /v1/network/engine/ui` | `Observe` |
| `POST /v1/network/engine/ui/open` | `Administer` |
| `POST /v1/network/engine/ui/close` | `Administer` |
| `GET /v1/machine/posture` | `Observe` |
| `GET /v1/platform/audit` | `Administer` |

| Answer | Meaning |
| --- | --- |
| 401 | No token, or one that is unknown, expired, or revoked |
| 403 | The token is valid but lacks the permission |
| 404 | No such group |
| 400 | The request has an invalid shape or value |
| 409 | The request conflicts with the operation or group state |
| 503 | The engine or the requested lifecycle authority is unavailable |

URL-encode group names that contain spaces or symbols.

`GET /v1/network/engine/lifecycle` reports lifecycle evidence separately from the engine's controller status.
Until privileged lifecycle control is connected, it returns HTTP 200 with `proof` set to `Unavailable`,
`receipt` set to `null`, and `unavailableReason` explaining why. This does not mean the network is stopped.
`Unknown` also carries no current receipt. A `Current` receipt contains the reported state, generation,
fencing epoch and UTC observation time. This route only reads; it starts or stops nothing.

The two Restart routes currently return 503 for a valid request because no lifecycle authority is
connected. They perform no engine action. The reservation request body contains `intent`, with
`expectedState` set to `Running` or `Sealed`, and positive `expectedGeneration` and `expectedFencingEpoch`.
These are caller preconditions, not evidence that the network has that state.

A connected reservation authority must acknowledge `requestId`, `operationId`, the exact intent,
`reservedAt` and `expiresAt` before submission. Retain that answer before sending the PUT. Its route uses
the acknowledged `requestId`; its body contains `operationId` and the unchanged `intent`. Every replay
requires a currently authorized `Administer` token. Any current administrator can replay that exact request.
Submission must refuse unknown or retired identifiers rather than allocate another operation.

An operation observation contains both identifiers, the intent, `state`, `observedAt` and an optional
`reason`. `Accepted` returns 202 and means completion has not been observed. `Completed`, `Uncertain` and
`Failed` return 200. `Uncertain` does not establish failure or absence of effects. `Failed` reports a
conclusive failure, which does not establish rollback. Retry with the retained identifiers and exact
intent after a lost reply. A reservation alone never restarts the engine.

The audit trail answers with four values: `entries`, the most recent actions, newest first; `dropped`, how
many entries the trail has dropped since it began; `oldestKeptAt`, the time of the oldest entry it still
holds, which is `null` when it holds none; and `integrity`, what the daemon found when it last verified the
trail. "What is kept, and for how long" below says when entries are dropped, and "Checking the audit trail"
what `integrity` means.

An entry records one attempt or observation. Repeated observations can share nullable `requestId` and
`operationId`; the row count is not a count of physical restarts. `Accepted` is pending and `Uncertain`
is unconfirmed. An observed completed operation uses `Succeeded`. For `ReserveEngineRestart`, `Succeeded`
means the reservation was acknowledged, not that the engine restarted. The dashboard shows these outcomes
and lets you filter by either identifier. `encodingVersion` names the entry's chain encoding; migrated
entries retain version 1, and new entries use version 2. The API appends each attempt before returning.
Automatic terminal delivery is required before real Restart acceptance is enabled.

## The network monitor

SwitchBoard can watch whether your network works and say where it does not. **It is installed switched off**,
and while it is off it asks nothing of the engine or of the network.

Switching it to `Watch` makes the daemon send requests of its own, every few seconds:

- to the engine, through its control socket, and through its proxy port;
- to three small pages on the Internet, of Google, Cloudflare, and Apple, over TLS, through the engine;
- and, **only while something is failing**, to the same pages around the tunnel, to tell a fault of the
  engine from a fault of the network. Those requests leave from your Mac's own address.

A request says which page it is for and nothing of who sent it. In `Watch` the monitor diagnoses and does
nothing else: what a diagnosis would call for is shown and recorded, and nothing is restarted or changed.

To switch it, with the highest permission:

```sh
switchboard network recovery mode show
switchboard network recovery mode set Watch
switchboard network recovery mode set Off
```

or in the dashboard, with an `Administer` token: **Network monitor**, **Switch to Watch**, read what it says,
and confirm. From a script:

```sh
curl -s --cacert "$CERT" -H "Authorization: Bearer $TOKEN" https://127.0.0.1:7780/v1/network/recovery/mode
curl -s --cacert "$CERT" -X PUT -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"mode":"Watch"}' https://127.0.0.1:7780/v1/network/recovery/mode
curl -s --cacert "$CERT" -H "Authorization: Bearer $TOKEN" https://127.0.0.1:7780/v1/network
```

- The mode is kept in SwitchBoard's database, and survives a restart. It is not a setting: nothing in the
  daemon's environment switches the monitor on.
- The command takes effect within about five seconds, which is how often the daemon reads the mode. The
  dashboard and the API take effect at once.
- A mode is given by its name, exactly: `Off` or `Watch`. It is taken from the request's body and from nowhere
  else: a mode in the address is ignored.
- Every change is in the audit trail, with who made it and what the mode was before.
- Switched off, the monitor stops asking at once and forgets what it knew. Switched on again, it starts afresh.
- If the mode ever cannot be read, the monitor is off, and the daemon's log says so.

## This Mac's posture

SwitchBoard reads whether your Mac's own protections are on, and shows each with where it was read from and
when. It reads as the daemon starts and then every fifteen minutes. It needs no switching on, and it only reads:
**nothing on your Mac is ever changed because of what it finds.**

```sh
switchboard machine posture show
curl -s --cacert "$CERT" -H "Authorization: Bearer $TOKEN" https://127.0.0.1:7780/v1/machine/posture
```

What is read, and from where:

| Protection | Read from |
| --- | --- |
| System integrity protection | one call into macOS, `csr_get_active_config` |
| Sealed system volume | one call, how `/` is mounted |
| Gatekeeper | one value of the kernel's, `security.mac.asp.policy.gatekeeper_enabled` |
| Malware definitions and remover, as versions | the `Info.plist` of the two XProtect bundles |
| The five automatic update switches | `/Library/Preferences/com.apple.SoftwareUpdate.plist` |
| Remote Login, Screen Sharing, File Sharing, Remote Apple Events | launchd's record of overrides, `disabled.plist`, and each service's own job file |
| Remote Management | whether the file that keeps its agent running is there, in the folder it belongs in |
| Automatic login, the guest account | `/Library/Preferences/com.apple.loginwindow.plist` |
| Administrators | the members of the `admin` group by name, as macOS's directory service lists them |

- A reading is `On`, `Off`, a version, the members of a group, or `NotRead`. `NotRead` comes with its reason and
  is never taken for on or off: the daemon's account may be refused a file that your own account can read.
- **"On" is not good news for every line.** For a sharing service, automatic login, and the guest account, on
  means exposed. Each reading says how it stands, `Protected`, `Exposed`, or `Unverified`, and that is what to
  go by.
- Each source was verified on particular versions of macOS, and says which. After an update of macOS it is
  still read, and what it reads is marked unverified until a release of SwitchBoard has looked at it on the new
  version: `verified` is false, `verifiedOn` says where it was verified, the detail begins "Read on macOS …,
  which its source was not verified on", and a switch that reads the right way stands `Unverified`, never
  `Protected`. An exposure is shown as `Exposed` all the same. A version is what is compared, as 27.0.1: two
  builds that share it are not told apart.
- The administrators are the group's members by name. Whoever is a member through a nested group, or by
  identifier alone, is not counted. When the answer could be the flat file `/etc/group`'s, which is what macOS
  falls back on when its directory service does not answer, it is `NotRead`: a failure is never shown as a
  shorter list.
- A sharing service reads as launchd is told, in its record of overrides and the job's own file, and not as
  what is listening: a job loaded past its override reads off. What a configuration profile manages in place
  of the update and login-window files is not read.
- A switch a file does not state is `NotRead`, not guessed from macOS's default.
- The versions of the malware data are shown, and not judged: this release does not know which is the latest.
- Who administers the Mac is named to a token that holds `Administer` as well as `Observe`, and to the command.
  A token that may only observe is told how many administrators there are.
- No program is started to read any of this, no file is read through a link or beyond a size limit, and nothing
  that is read is sent anywhere. FileVault, the firewall, and the boot policy are not shown: macOS offers them
  only through tools of its own.

## The leak audit

SwitchBoard can tell you where the engine, as it is running now, lets traffic leave another way than your rules
say, or lets something reach this Mac. It reads the engine and changes nothing: it is advice. It is made when
you ask for it, and at no other time.

```sh
curl -s --cacert "$CERT" -H "Authorization: Bearer $TOKEN" https://127.0.0.1:7780/v1/network/leaks
```

The daemon asks the engine four things, once: its version, its settings in force, its rules, and its proxies.
The call needs `Observe`. The answer has three parts, and every check is in exactly one of them:

| Part | Holds |
| --- | --- |
| Findings | What was found: what is a leak or an exposure now first, then what is worth knowing. Each says what was seen, shows the engine's own value beside it, and says what it means |
| In order | What was looked at and found in order |
| Cannot be told | What could not be told, and why |

**"Cannot be told" is not "in order".** A setting the engine did not answer, or answered in a way SwitchBoard
does not understand, is there. So is what only your configuration shows, because SwitchBoard never reads that
file: listeners and tunnels to fixed targets, which accept connections from every address unless told
otherwise, and the DNS settings. An audit without findings has looked at what it lists as in order, and at
nothing else.

| Check | It is a finding when |
| --- | --- |
| `RoutingMode` | The routing mode is not Rule, so no rule applies |
| `Tunnel` | The tunnel is off, or the engine does not set this Mac's routes to it, so traffic does not enter the engine |
| `InboundPorts` | An inbound port accepts connections from other machines, with or without a user name and password |
| `InboundServers` | The engine runs a server of its own for another protocol |
| `Ipv6` | The tunnel carries no IPv6. It is a leak now when this Mac has a global IPv6 address |
| `Udp` | UDP passes over a rule whose proxy carries none, or no rule takes the UDP that is left, which the engine then sends directly. A rule that refuses UDP before the final match puts it in order |
| `IcmpEcho` | The tunnel forwards ICMP echo directly, outside the rules |
| `EmptyProxyGroups` | A proxy group has no member: the engine sends directly what is routed to it |
| `FinalMatch` | No final match is in force, so what no rule matches leaves directly |
| `RulesInForce` | A rule has been switched off while the engine runs |
| `LogLevel` | The engine runs at its debug log level |
| `Listeners`, `Dns` | Never. Only the engine's configuration shows them, so they cannot be told |

- A rule is named by its index, counted from 0 as the engine counts.
- The UDP check goes by what each proxy carries now, so its answer changes when a group's selection does. A
  rule counts as refusing UDP when it is written for UDP alone, and names a proxy that refuses. A rule that says
  the same through AND, OR, or NOT is taken for a rule that matches some connections, and rules that hand over
  to sub-rules cannot be followed: the audit then says what it could not tell.
- Whether IPv6 around the tunnel is a leak now depends on this Mac. With a global IPv6 address it is. Without
  one it is worth knowing. When this Mac's addresses could not be read, the finding says so.
- The engine's answers were read against mihomo v1.19.31. On another version, a setting the engine leaves out
  of its answer while it is off, such as the one for ICMP echo, cannot be told, and the audit says that.
- A value of the engine's that holds a key, such as the address of a server it runs, is never shown: the audit
  says that it is set.
- **How much of the engine's own words you see depends on the token.** With `Observe` alone a rule is shown by
  its kind and the proxy it names, and an address by what it is, not by its value. A token that also holds
  `Administer` sees what the rule matches and the addresses themselves. A key, a password, and a user name
  are shown to nobody.
- If the engine does not answer there is no audit: the call answers 503.

## This Mac's routes

A tunnel only carries what this Mac's own route table sends into it. SwitchBoard reads that table and says
whether anything on this Mac sends traffic around the tunnel, and whether the gateway of the network you are
on is still the machine it was. It reads and changes nothing: no route is removed and no network is left.

```sh
curl -s --cacert "$CERT" -H "Authorization: Bearer $TOKEN" https://127.0.0.1:7780/v1/network/routes
```

The daemon reads as it starts and then every 30 seconds, and answers from what it last read. The call needs
`Observe`. As with the leak audit, every check is in exactly one of three parts, findings, in order, and
cannot be told, and **"cannot be told" is not "in order"**. A finding says how much it matters: `Now`, when
traffic to the Internet can leave around the tunnel as things stand, or `WorthKnowing`. Findings that matter
now come first.

| Check | It is a finding when |
| --- | --- |
| `TunnelHoldsDefault` | The tunnel is on and does not hold this Mac's route for everything |
| `AroundTunnel` | A route sends a range by another link than the tunnel. It matters now when that range holds addresses of the Internet and the link is not a tunnel |
| `PushedByNetwork` | The network you joined handed this Mac routes with its lease. It matters now when one of them takes a part of the Internet the network's way |
| `OwnRange` | The network calls a public range its own, so traffic to those addresses stays outside the tunnel |
| `Gateway` | The gateway's hardware address is another than when this network was first seen. That is what an impostor on the network looks like, and also what a replaced router looks like |

- **The gateway's hardware address has two possible sources, and the answer says which.** macOS does not hand
  its list of neighbours to an account without privilege, which is what the daemon runs as. So the daemon
  usually goes by what macOS itself resolved when it set the link up, `SystemConfiguration` in the answer.
  That shows a gateway that is another machine than before. It may not move when only this Mac's own list of
  neighbours has been deceived, so a gateway that reads as unchanged this way does not rule that out.
- **After an update of macOS, nothing is "in order" until a release has looked at the new version.** The
  answer then says `"verified": false`. What is found is still shown; what would have been in order is shown
  as cannot be told.
- What it remembers is kept in memory only: the newest 200 changes, and each network's gateway as first seen.
  A restart of the daemon forgets them, and the next reading is the first again.
- The daemon's log says that something changed, and when. It never holds an address.

## mihomo's own web interface

It is closed unless you open it. In the dashboard, with an `Administer` token: **Engine's own web UI**, choose
the number of minutes, **Open**. It shows where to open it, the backend address to enter there, and a secret.
**The secret is shown once.** It closes by itself when the time is up, or when you press **Close now**.

From a script:

```sh
curl -s --cacert "$CERT" -X POST -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"lifetimeMinutes":30}' https://127.0.0.1:7780/v1/network/engine/ui/open
curl -s --cacert "$CERT" -X POST -H "Authorization: Bearer $TOKEN" https://127.0.0.1:7780/v1/network/engine/ui/close
```

While it is open, whoever has that secret can steer the engine through that interface. Keep it open only as
long as you need it.

Not everything that interface shows works through SwitchBoard, and what does not answers 403. Changing the
routing mode works; every other setting on its settings page is refused. Testing one proxy works; the button
that tests a whole group, a provider's health check, and a provider's update are refused. `HOW-IT-WORKS.md`
says why.

## Looking after it

**Is everything all right?**

```sh
sudo ./installer/switchboard-install verify
```

It asks the daemon and the web gateway over TLS and takes an answer only from the key of the certificate that
was made for each on this Mac. Something else on port 7780 or 7781 is reported as a failed check, with the key
it presented.

**The dashboard's certificate holds for a year.** From 30 days before it runs out, `verify` prints `warn` with
the date, and still passes. Renew it from this folder, the one of the release that is installed:

```sh
sudo ./installer/switchboard-install upgrade
```

That installs nothing. It makes a new key and certificate, keeps the old certificate, and loads the web gateway
again; tokens and everything else stay as they are. Each account that trusted the old certificate then runs
`switchboard platform dashboard trust` for the new one, as itself, and can take the old trust away with:

```sh
switchboard platform dashboard untrust --certificate "/Library/Application Support/SwitchBoard/identity/dashboard.previous.crt"
```

Before the renewal `plan`, run from this folder, says that `upgrade` would do it.

**Logs.** Readable by administrators:

```sh
tail -f /Library/Logs/SwitchBoard/engine.log
tail -f /Library/Logs/SwitchBoard/daemon/daemon.log
tail -f /Library/Logs/SwitchBoard/web/web.log
```

The daemon and the web gateway each roll their own log at 10 MiB, keep five files, and remove rolled files
older than 30 days. Their startup output goes to `/Library/Logs/SwitchBoard/daemon.log` and `web.log`; the
engine's output goes to `engine.log`, which is not rotated, so check its size now and then.
The daemon writes no line for a request it refuses or a connection it turns away. It says once a minute how many there were and why, and names a valid token that asked for something it
may not do, with the route:

```
[2026-10-11 08:00:00.000Z WRN] SwitchBoard.Daemon.Security.RefusalLog: Requests refused in 60 s: 12. Without a token: 10. With a token that is not valid: 0. With a token that lacks the permission: 2.
[2026-10-11 08:00:00.000Z WRN] SwitchBoard.Daemon.Security.RefusalLog: Access token 0192f0c1a2b37c4d8e5f60718293a4b5 (my-dashboard) lacks "Control" for PUT /v1/network/routing/proxy-groups/{groupName}/selection. Requests refused: 2.
```

**Checking the audit trail.** Every entry carries a link to the entry before it, so an entry that was changed,
removed, or put in another order in the database, around SwitchBoard, shows. The daemon checks the whole
trail as it starts and then once a day, and answers what it found with the trail, as `integrity`:

```
"integrity": { "intact": true, "asOf": "2026-10-11T08:00:00+00:00", "entriesChecked": 1234, "firstBreak": null }
```

`asOf` is when the daemon checked, not when you asked: an entry recorded since is not covered. `integrity` is
`null` until the daemon has checked once after it started. When the trail does not verify, `intact` is
`false`, `entriesChecked` is how many entries before the break follow from each other, and `firstBreak` names
the first place: `"firstBreak": { "sequence": 57, "kind": "Altered" }`. Only the first break is looked for.

| `kind` | What was found |
| --- | --- |
| `Altered` | What that entry says does not match its link: it was changed after it was recorded. For the oldest entry the trail holds it can also be the kept link of the last entry dropped that was changed |
| `Removed` | That number is missing: an entry was taken out, between two others or at the end |
| `ReorderedOrReplaced` | That entry has no link, or one that does not follow from the entry before it: it is not the entry that was recorded there |

To check now, without the daemon, from an administrator account:

```sh
switchboard platform audit verify
```

It reads the database itself and exits with 0 when the trail is intact, with 3 when it is not, and with 2 when
the database could not be read. A trail that does not verify stops nothing: the daemon keeps running and keeps
recording, and its log says so once, as an error, and again only when what it finds changes:

```
[2026-10-11 08:00:00.000Z ERR] SwitchBoard.Platform.Application.Audit.RefreshAuditIntegrity: The audit trail does not verify. The first break is at entry 57, and is of the kind Altered: what the entry says does not match the link it carries. The 56 entries before it follow from each other; what the trail holds from that entry on is not vouched for. Entries go on being recorded.
```

**What this does not protect against.** Whoever can write the database, which is the daemon's account and
root, can also make every link again after the entry they changed, and the trail then verifies. The chain
shows a change made by something that did not do that, and an entry that was removed or put in another order.
A record of the newest link kept where the daemon cannot write it would close this. It is planned, and this
release does not have it.

**What is kept, and for how long.** The database does not grow without limit:

- The audit trail is trimmed to the newest 100,000 entries within the last year at startup and then daily;
  entries can exceed that count between trims. The oldest entries go first, and none goes silently: `dropped`
  and `oldestKeptAt` in its answer say how many are gone and where what is left begins.
- An access token is removed 90 days after it expired or was revoked.
- The daemon does both as it starts, and then once a day. When it removed something, its log says how much,
  in one line that begins "The store was trimmed"; on a day with nothing to remove it writes nothing. If the
  database is in use at that moment, the log says that the store was not trimmed, and the daemon tries again
  the next day.
- When the oldest entries are dropped, the link of the last one dropped is kept, so what is left can still be
  checked from its beginning. The daemon checks the trail in the same step, after it trimmed.
- The database file does not get smaller when entries are dropped. The room they took is used again by what is
  recorded next, so the file stops growing.

**Restart one part.** Restarting the engine interrupts the network for a moment; the other two do not.

```sh
sudo launchctl kickstart -k system/local.switchboard.daemon
sudo launchctl kickstart -k system/local.switchboard.web
sudo launchctl kickstart -k system/local.switchboard.engine
```

**See whether a part is running.**

```sh
sudo launchctl print system/local.switchboard.engine | head -20
```

**Stop a part until the next restart of the Mac, and start it again.**

```sh
sudo launchctl bootout system/local.switchboard.web
sudo launchctl bootstrap system /Library/LaunchDaemons/local.switchboard.web.plist
```

## Changing the engine's configuration

The engine reads `/Library/Application Support/SwitchBoard/config/engine/config.yaml`, which only root can read
or write. To change proxies, rules, or anything else:

```sh
P="/Library/Application Support/SwitchBoard"
sudo cp "$P/config/engine/config.yaml" "$P/config/engine/config.yaml.before"   # a way back
sudo nano "$P/config/engine/config.yaml"
sudo "$P/engine/current/mihomo" -t -d "$P/engine-home" -f "$P/config/engine/config.yaml"   # must say the test is successful
sudo launchctl kickstart -k system/local.switchboard.engine                    # interrupts the network briefly
```

Two rules:

- **Check before you restart.** If the check fails and you restart anyway, the engine will not come up, and it
  will keep being restarted and failing until the file is right. Copy the `.before` file back if in doubt.
- **Do not put the controller settings back**: `external-controller`, `secret`, and the others listed in
  `HOW-IT-WORKS.md`. The engine would open a control port again, the dashboard would warn, and `verify` would
  fail. Leave the lines that begin with `# [switchboard: controller closed]` as they are.

## Upgrading SwitchBoard

Read `RELEASE-NOTES.md` in the newer release first: it says what changed and whether moving to it needs
anything more than this. Then compare the newer zip's SHA-256, unzip it next to this folder as in
`INSTALL.md`, go into **the new folder**, and run its installer with `upgrade`:

```sh
cd /path/to/switchboard-<new version>-<kind of Mac>
sudo ./installer/switchboard-install upgrade
```

It installs the new release beside the current one and restarts the daemon and the web gateway. The engine is
not touched, so the network is not interrupted. If either does not come up on the new release, it says what it
saw, the check, the key it expected, and the last lines the program wrote, and goes back by itself, loading
again every job it unloaded from its earlier definition. It says if launchd cannot start a job on the earlier
release. Tokens and the audit trail are kept.

An upgrade from a release that kept its store under another name, as 0.2.1 did, does not carry that store
over: once the new release is up the installer deletes it and says so, and tokens are issued again.
`RELEASE-NOTES.md` says which releases those are.

Every upgrade makes the daemon's key and certificate again. Nothing has to be done about that: the web gateway
and the installer read the new certificate, and so does a script that names the certificate's file. The
dashboard's certificate is kept while it still holds and has more than thirty days left. With thirty days or less
left, the installer makes a new one, and each account trusts that new one: [Looking after it](#looking-after-it) above says how
to trust it and take the old trust away.

Read the audit-format compatibility steps below before rolling back from this release.
To go back by hand later: `rollback`, from either folder. It goes back one release, to the one that was
installed before, and to nothing older. The job definitions and the `switchboard` command that release was
started with are put back with it. Release 0.2.1 runs on the .NET 10 runtime of the Mac, in
`/usr/local/share/dotnet`, which its job definitions name and this release's do not: do not remove that runtime
while 0.2.1 is the release `rollback` would go back to. The keys and certificates stay as they are, also when the release gone back
to does not use them. After going back, check the installation with the installer in the folder of the release
that now runs.

An installation keeps the current release and the one before. `upgrade` deletes the others, and `plan`, run
from the new folder first, names each directory it will delete.

`upgrade` never goes backwards. From the folder of a release older than the one installed it says so and
changes nothing, and so does `stage`. `rollback` is the way back. A beta is older than the version it leads to,
and an alpha older than a beta: `0.3.0-beta.1`, then `0.3.0-beta.2`, then `0.3.0`. A build whose name ends in
`-dev.` and a time is on the way to the version before that ending: it goes over the release before that
version, and that version goes over it.

Upgrading in place is supported from release 0.2.1 onwards. A build named in the former
`<version>-adhoc.<time>` form cannot be placed in the order of releases, so `upgrade` refuses it.
For an installation older than that, `upgrade` says
so and changes nothing: remove it with its own installer's `uninstall`, which keeps your configuration, start
your engine by hand as you used to, and then run `stage` and `cutover` from this folder. This release keeps a
store of its own, so tokens are issued again; the takeover deletes the store the older release left.

**Coming from release 0.1.0**, whose programs were run through `dotnet` and not directly: it cannot be upgraded
in place, and `upgrade` will say so and change nothing. Remove it with its own installer's `uninstall`, which
keeps your configuration, start your engine by hand as you used to, and then run `stage` and `cutover` from
this folder. Tokens are issued again, as above.

### Audit verification after rollback to 0.3.0-beta.4

This procedure covers returning to beta.4 while retaining the current `switchboard-2.db`. The database
keeps post-upgrade token revocations and audit history. The installer switches programs and job definitions;
it does not restore an older database or undo its migration.

This release writes audit encoding v2. Beta.4's verifier cannot interpret those entries and can report a
chain break. Its audit API and dashboard also omit the new correlation fields and action meanings. Use
this release's retained verifier to check the history. It does not repair or clear beta.4's warning.
A failure from the newer verifier still needs investigation.

1. Before upgrading, keep both verified release folders and their checksums. Run
   `switchboard platform audit verify` and require success before treating a later warning as a format issue.
2. After upgrading, run the new installer's `verify` and `switchboard platform audit verify`. Both must pass.
3. To return to the previous release, run this from the verified newer release folder:

```sh
sudo ./installer/switchboard-install rollback
```

4. Confirm that `/Library/Application Support/SwitchBoard/current` selects `releases/0.3.0-beta.4`.
   Run `sudo ./installer/switchboard-install verify` from the beta.4 folder. If another version was selected,
   this beta.4-specific procedure does not establish its compatibility.
5. For the default prefix and account, run the retained newer verifier from a trusted working directory:

```sh
P="/Library/Application Support/SwitchBoard"
(
cd / || exit 1
/usr/bin/sudo -k -u _switchboard \
  DOTNET_EnableDiagnostics=0 \
  Storage__DataDirectory="$P/data" \
  Mihomo__Controller="unix:$P/run/engine/mihomo.sock" \
  SWITCHBOARD_CLI_STARTUP=InstalledStore \
  "$P/releases/@VERSION@/cli/switchboard" platform audit verify
)
```

Use the actual account and prefix for a custom installation. The binary must remain the installer's
retained, root-owned copy. Do not substitute an arbitrary downloaded or user-writable program. The verify
handler reads the chain and keeps no integrity observation. CLI startup still performs normal migration
and permission maintenance, so this command is not generally read-only.

6. Require successful verification. Never dismiss a failure from the newer verifier as beta.4's expected
   format limitation. Ordinary actions performed while beta.4 runs stay in the same history.
7. To return to this release, run its installer `upgrade`, then repeat installation and audit verification.
   Keep its retained programs available until compatible audit verification is available again.

Do not apply the EF Down migration after v2 writes: it removes information covered by the hashes. Do not
replace the current database with an older snapshot as a routine rollback step. That can undo token
revocations and other access changes. The engine and its configuration are unchanged by this procedure.
Returning to 0.2.1 uses its separate-store behavior above; this beta.4 procedure does not cover it.

## Removing it

```sh
sudo ./installer/switchboard-install uninstall            # stops and removes the three jobs and the switchboard command; keeps everything else
sudo ./installer/switchboard-install uninstall --purge    # also removes the copied configuration, the database, the logs, and both accounts
```

If you stopped at staging, your hand-started engine is still running; if the takeover stopped it, start it
the way you did before SwitchBoard. Your original directory and configuration were never changed.

**An account's trust in the dashboard's certificate is not removed by either.** The installer never reads or
changes an account's trust settings. Before removing SwitchBoard for good, each account that ran
`switchboard platform dashboard trust` runs `switchboard platform dashboard untrust`, as itself. Without
`--purge` the keys and certificates are kept with the rest, and installing again serves the dashboard with the
same certificate.

`--purge` has already unloaded the three jobs and removed their definitions and the command when it waits
for processes of `_switchboard` and `_switchboard_web` to end. If one still runs, or they cannot be listed, it
stops and keeps the remaining data, configuration, releases, keys and certificates, logs, and both accounts;
end what still runs and run it again.

## When something is wrong

| What you see | Likely cause | What to do |
| --- | --- | --- |
| No network after a restart of the Mac | The engine did not start | `tail /Library/Logs/SwitchBoard/engine.log`; `sudo ./installer/switchboard-install verify`. To get online at once: `sudo ./installer/switchboard-install uninstall`, then start your engine the old way |
| A service does not start, and System Settings, General, Login Items & Extensions shows it switched off under "Allow in the Background" | The background item was switched off | Switch it on, then restart that part as shown above |
| The dashboard does not load | The web gateway is not running | `tail /Library/Logs/SwitchBoard/web.log`; `sudo launchctl kickstart -k system/local.switchboard.web` |
| The dashboard loads but says the daemon did not answer | The daemon is not running | `curl --cacert "/Library/Application Support/SwitchBoard/identity/daemon.crt" https://127.0.0.1:7780/health`; `tail /Library/Logs/SwitchBoard/daemon.log` |
| "The access token was not accepted" | Expired, revoked, or mistyped | `switchboard platform access token list`; issue a new one |
| "This access token lacks the … permission" | The token was issued without it | Issue a token that has it |
| The Engine section shows nothing and the API answers 503 | The engine is not running, or not answering on its socket | `tail /Library/Logs/SwitchBoard/engine.log` |
| A warning that the controller can be reached without SwitchBoard | A controller setting is back in the configuration | Remove it, check, restart the engine; see above |
| `verify` says a job definition or generated file is not current | Something edited it | `sudo ./installer/switchboard-install stage` puts it back. A release's own files that are missing or changed are refused: find out why, run `uninstall`, remove the damaged release directory it names, and run `stage` and `cutover` from a freshly unpacked, verified zip |
| `verify` says `FAILED  the daemon answers` or `the dashboard is served`, and names "another key" | The program serves with a key other than the one in its file, or something else has the port | `sudo ./installer/switchboard-install upgrade` from this folder loads the program's job again. If it still fails, `sudo lsof -nP -iTCP:7780 -iTCP:7781 -sTCP:LISTEN` shows what listens there |
| `verify` says `change` for "has a key and a certificate of its own" | A key or a certificate is not as the installer made it. The line says how | `sudo ./installer/switchboard-install stage` makes it again, then `upgrade` from this folder starts the program on it. For the dashboard's, each account trusts the new certificate |
| `verify` says `warn` about a certificate | It runs out within 30 days, or has | `sudo ./installer/switchboard-install upgrade` from this folder; see "Looking after it" |
| `rollback` says nothing is kept of what a release was started with | That release's job definitions were not kept, so it would be started on another release's | `uninstall`, which keeps the configuration, then install that release from its own folder |
| `verify` says the engine binary "is not the engine binary that was staged" | The copy of the engine that root runs no longer has the SHA-256 recorded when it was installed | Find out what changed it before anything else. `sudo ./installer/switchboard-install stage --engine-binary <the engine binary you adopted>` installs the copy again; restart the engine afterwards |
| `cutover` said "The takeover was undone" and there is no network through the engine | No engine is running. The installer stopped yours, turned its own down, and does not start yours again | Start your engine the way you did before; `cutover` printed the command. Fix what it named, then run `cutover` again |
| `switchboard: command not found` | `/usr/local/bin` is not on your `PATH` | Run `/usr/local/bin/switchboard` |
| The daemon does not start, or a `switchboard` command stops after half a minute, and says the store "was not brought up to date" and names the table `__EFMigrationsLock` | A program was stopped at the moment it was updating the database after an upgrade, and left its mark there | Make sure no `switchboard` command is running, then `sudo -u _switchboard sqlite3 "/Library/Application Support/SwitchBoard/data/switchboard-2.db" 'DELETE FROM "__EFMigrationsLock";'` and start again. Nothing else in the database is touched |
| The network monitor shows `Off` although you set `Watch`, and the daemon's log says the recovery mode "could not be read" | The daemon could not read its database | Look at the log line after it for the reason. The monitor stays off until it can read the mode, and then takes it up by itself |
| The daemon's log, the trail's `integrity`, or `switchboard platform audit verify` says the audit trail does not verify | An entry was changed, removed, or put in in the database around SwitchBoard. | Nothing stops, and nothing puts it right: it is evidence. Read the entry it names and the ones around it, and find out what wrote the database. Entries before the one it names are as they were recorded; from that entry on the chain vouches for nothing until the trim has dropped it |

## Limits of this release

- **The engine binary cannot be upgraded through SwitchBoard.** It keeps running the copy made at installation.
  To move to a newer mihomo today: `sudo ./installer/switchboard-install uninstall`, update mihomo, start it by hand as you used to,
  then run `stage` and `cutover` again. Tokens, the audit trail, and the installed configuration are kept.
- The engine cannot be started, stopped, or reconfigured from the dashboard. Use the commands above.
- **The network monitor watches and does nothing else.** It is installed switched off. Switched to `Watch`, it
  diagnoses, and shows what a diagnosis would call for; it does not restart the engine or change anything.
  Without the engine's tunnel it cannot ask about the tunnel, and says that those questions do not apply.
  What it has seen is kept in memory only, and is gone when the daemon restarts or the monitor is switched off.
- **Posture is read as the daemon's own account**, a service account that launchd starts. macOS may refuse it
  what your own account is given, and that has not been tried on an installed Mac yet: a line that says
  "not read: macOS refused" is the honest answer there. `switchboard machine posture show` reads as your own
  account, without asking for an administrator or opening a store, and shows what that account may read.
  FileVault, the firewall, and the boot policy are not read at all.
- **The watch on this Mac's routes advises and does nothing else.** A network is known by its gateway's
  address and its range, which many networks share, so a gateway that changed between two such networks reads
  as a change. A route that is tied to one link is not counted, because a program that asks for a link by
  name goes around any tunnel.
- **The leak audit advises and does nothing else.** It reads the engine as it runs and never your
  configuration, so it cannot tell you about listeners, tunnels to fixed targets, or the DNS settings, and it
  says so every time. It repairs nothing, and it is made only when you ask for it.
- The dashboard shows state and proxy groups. It does not yet show live traffic, connections, or logs; open
  mihomo's own web interface for those.
- The engine's log is not rotated.
- How long the audit trail and dead tokens are kept cannot be changed on an installed system: the installer
  has no option for it.
- A group whose name contains `/` cannot be switched through the API.
- Everything is reachable from this Mac only, by design.
