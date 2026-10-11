# SwitchBoard dashboard

SwitchBoard's user interface: a React app that uses the daemon's API and nothing else. It never talks to the
proxy engine and knows nothing of the engine's protocol. Whatever it can do, it can do because an access token
allows it.

It is not a .NET project and is not part of `SwitchBoard.slnx`.

## How it reaches a browser

Through SwitchBoard's **web gateway**, a small unprivileged .NET program (`src/executables/SwitchBoard.WebGateway`)
that serves the built files in `dist/` and passes `/v1` and `/health` on to the daemon. To the browser the
dashboard and the API are one origin, so no cross-origin rule exists anywhere. On an installed system the gateway
runs from boot and the dashboard is at `https://switchboard.localhost:7781`: the gateway serves over TLS,
under that one name, with a certificate made on the Mac.

```sh
npm ci && npm run build
dotnet run --file ../tools/identity.cs     # once: throwaway identities, and the settings below with their paths
Transport__Certificate="$PWD/../local/identity/dashboard.crt" Transport__Key="$PWD/../local/identity/dashboard.key" \
  Web__DaemonCertificate="$PWD/../local/identity/daemon.crt" Web__DashboardDirectory="$PWD/dist" \
  dotnet run --project ../src/executables/SwitchBoard.WebGateway
```

The gateway serves the dashboard under a content security policy that allows scripts, styles, and requests from
its own origin only. Keep the dashboard free of inline scripts, inline styles, and anything loaded from
elsewhere, or it will not run there.

## Work on it

Start the daemon (see the repository README), then:

```sh
npm ci
SWITCHBOARD_DAEMON_CERTIFICATE="$PWD/../local/identity/daemon.crt" npm run dev
```

Open `http://127.0.0.1:5173` and paste an access token. The development server stands in for the gateway: it
passes `/v1` and `/health` on to the daemon in the same way, and only to the daemon whose certificate it was
given. With no certificate named it passes nothing on.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SWITCHBOARD_API_PORT` | 7780 | The daemon's port |
| `SWITCHBOARD_DAEMON_CERTIFICATE` | none | The daemon's certificate. Calls are passed on only to the daemon that holds its key |
| `SWITCHBOARD_DASHBOARD_PORT` | 5173 | The development server's port. It never falls back to another one; if the port is taken, name a free one |

## What it shows

SwitchBoard manages this Mac, and the dashboard has the system's own shape: modules, then their features, on a
platform every module stands on. A page's address, its route in the API, and its command word are the same
words in the same order. Pages are addressed after the `#`, so the gateway serves one page and no address
reaches a server. There is no page for what the daemon cannot answer.

| Address | Page | Needs | Uses |
| --- | --- | --- | --- |
| `#/` | Home: one line for each feature that exists, with its state and its facts. Leaks has none, and says why there | | Each feature's own calls |
| `#/network` | Managed network: the recovery mode and its switch, the diagnosis and what it would call for, the signals by the stretch of the path each is about, and the changes of diagnosis with the evidence for each | `Observe`; `Administer` to switch | `GET /v1/network`, `GET` and `PUT /v1/network/recovery/mode` |
| `#/network/routing` | Routing: proxy groups, their members, the selection, and changing it | `Observe`; `Control` to change a selection | `GET /v1/network/routing/proxy-groups`, `PUT .../{groupName}/selection`, and the routing mode from `GET /v1/network/engine` |
| `#/network/engine` | Engine: who can steer it, what it reports about itself, and the switch for the engine UI | `Observe`; `Administer` to open or close | `GET /v1/network/engine`, `GET /v1/network/engine/ui`, `POST .../open`, `POST .../close` |
| `#/network/leaks` | Leaks: the leak audit, in its three parts, each always shown with its count. The findings, what is a leak or an exposure now first, each with what was seen, the engine's own words set apart, and what it means; the checks found in order; and the checks that cannot be told, each with why. Asked when the page is opened and by "Ask again", and at no other time | `Observe` | `GET /v1/network/leaks` |
| `#/network/routes` | Routes: this Mac's own. Whether anything sends traffic around the tunnel by the kernel's route table, and whether the gateway is still the machine it was. The first line is the answer and how old it is; the list is the five checks in three parts, what was found first, then what is in order, then what cannot be told; the chosen check shows what it means, the routes it is about, and for the gateway where its hardware address was read and what that is worth. Under it, what changed between readings | `Observe` | `GET /v1/network/routes` |
| `#/machine/posture` | Posture: every protection of this Mac with its latest reading, what stands exposed first: its state, how it stands, the detail, where it was read from and when, and why one was not read. Who administers the Mac is counted, and named only when the answer names them | `Observe`; the names take `Administer` as well | `GET /v1/machine/posture` |
| `#/platform/access` | Access: this session, what is known of its token, and forgetting it | | `GET /v1/platform/access/session` when the daemon has it; the calls already made when it does not |
| `#/platform/audit` | Audit: the control actions, newest first | `Administer` | `GET /v1/platform/audit?limit=` |

What follows an address's page names the chosen row, in the API's words: `#/network/signals/EngineDns`,
`#/network/routing/proxy-groups/<name>`, `#/network/engine/ui`, `#/network/leaks/findings/Udp`,
`#/network/routes/checks/AroundTunnel`, `#/machine/posture/RemoteLogin`, `#/platform/audit/<id>`. A change on
Routes is named by the instant of its reading, so that no address of the network is written into the page's.

Every page is one pattern: a first row with a filter or the state and its action, a list with one row chosen,
and the chosen row's detail beside it. Around it stands the frame: the rail, which is the tree above; a bar
with one lamp for each feature that has a line on home; and a line at the bottom that says how fresh the page
is and the time on this Mac and in UTC.

- **A status is a shape, a word, and a colour**, never one alone: ● up, ▲ attention, ✕ down, ○ idle, – not
  asked, ? unknown. The word is the API's own name for the state where it has one.
- **A change is asked for and then confirmed**, at the place of the change: what is now, what will be, the
  command and the call that do the same, confirm, cancel. Afterwards the thing is read back and shown as the
  daemon reports it.
- **What the session may not do is shown, struck through, with the permission it lacks.** It is known from the
  session's own route when the daemon has one. Until then it is known from how the daemon answered the calls
  already made, and a permission no read needs, `Control`, is not known until a change is tried.
- **`{ }` on a panel shows the calls that filled it**: status, duration, trace id and `asOf` when the daemon
  gives them, and the answer as it came. The answer that carries the engine UI's secret is never kept, so it
  is never shown there.
- **The page asks every 5 seconds and says so.** It does not ask while it is hidden, and stops asking for what
  the daemon has refused for want of a permission. When the daemon does not answer, the last values stay,
  dimmed, with the instant they were true.
- **The leak audit is the one thing asked by hand.** Each ask makes the daemon read the engine four times, and
  nothing asks for it on a timer: it is asked when Leaks is opened and when a person asks again there, one ask
  for a press. So it is not among the readings the session keeps, home has no line for it, and the bar no
  lamp. `src/network/leaks/leaks.test.ts` fails when anything but that page asks for it.
- **An audit with no finding is not "all clear".** The three parts of the leak audit are always shown, each
  with its count; what cannot be told is never drawn as good, and keeps the whole from being so.
- **On Routes, in order has to be earned.** A check is drawn as good only when the daemon says it is in order,
  on a reading taken on a version of macOS its source was verified on (`verified true`), and taken lately. Before
  the first reading, on an unverified version, and when a reading is overdue, a finding still stands and
  nothing is drawn as in order; each is said above the list. A row is named by its check, so the chosen row
  stays chosen when a check moves from one part to another.
- **The daemon reads this Mac's routes every 30 seconds on its own clock**, and answers from what it last read:
  asking again reads nothing anew, so Routes is among the readings the session keeps, with a line on home and a
  lamp in the bar. A reading more than 90 seconds old is overdue: it says what was, as after a sleep.
- **A gateway known only by what the system resolved is said to be weaker evidence**, in the row of the check
  and beside `hardwareAddressSource`. How the check ended is the daemon's to say; the page adds to it and
  decides nothing.
- **On Posture, good or bad goes by how a reading stands**, never by on or off: a sharing service that is on
  stands `Exposed` and is drawn as a fault. What was not read is neither, and is never counted as protected.
- **Instants are in UTC.** This Mac's time stands beside one where there is room, and a relative time only
  beside its instant.
- **A token that stops being accepted ends the session at once**, and the gate says why.

### Keys

Every action is reachable without a pointer and shows its key. `?` lists them all.

| Key | Does |
| --- | --- |
| `1` to `9` | Open a page, in the order of the rail |
| `↑` `↓`, `k` `j`, `Home` `End` | Move the chosen row |
| `→` `⏎`, `←` `esc` | Into the chosen row, and back out |
| `/` | Filter the list |
| `{` | Show the calls that filled the page |
| `r`, `t` | Ask again now, and on Leaks the leak audit with the rest, once for a press however long the key is held; theme: system, dark, light |
| `m`, `s`, `o` `c`, `f` | On their pages: switch the recovery mode, select the chosen member, open or close the engine UI, forget the token. Each asks first |
| `⏎`, `esc` | Confirm or cancel a change that was asked for |

## How it is laid out

```
src/api.ts            the one place that makes a request; the contracts' shapes; what a refusal is, by kind
src/useResource.ts    reading something now, again when asked, and again every interval
src/useOnDemand.ts    reading something when its page is opened and when a person asks again, and never otherwise
src/lib/              logic with no rendering: addresses, keys, statuses, time, the calls behind a page,
                      permissions, the theme's arithmetic, filters, what is asked by hand
src/ui/               components, as source: button, lamp, panel, table, the question before a change, a refusal
src/frame/            what belongs to no module: the gate, the bar, the rail, the alerts, the line at the bottom
src/home/             home, and the one line each feature brings to it
src/network/          the Network module's pages, as the API has them: the managed network, routing/, engine/,
                      leaks/, routes/
src/machine/          the Machine module's pages: posture/
src/platform/         the platform's pages: access/, audit/
```

An owner has a folder, as it has in the API. Logic stands apart from rendering, in `.ts` files, so that it is
tested without a browser; a `.tsx` file draws what a `.ts` file decided.

### The look

Tailwind builds to one stylesheet, and Base UI's primitives are styled in `src/ui/`, taken as source one at a
time when a screen needs one. The colours are tokens at the top of `src/styles.css`, each written once as
`light-dark(light, dark)`. `src/lib/theme.test.ts` reads that file and holds every status colour to a contrast
of 4.5 to 1 for text and 3 to 1 for a mark, on every surface, in both themes: change a colour there and the
test decides. Charts, when there are any, are the dashboard's own SVG.

The gateway's policy allows no inline style. Nothing here writes a `style` attribute or a style element: a
style that depends on data is a class, or geometry in SVG attributes, and Base UI is told to write no style
element (`CSPProvider` in `src/App.tsx`).

## Check it

```sh
npm run check    # types, lint, tests, build
```

Warnings are errors here as in the rest of the service: TypeScript is strict, the linter allows no warning and
no inline exemption, and a bundle that produces a bundler warning is not built.

## Rules

- **The API is the only way in.** `src/api.ts` is the one place that makes a request, always by relative path.
  If the dashboard needs something the API does not offer, the API gains an endpoint.
- **The token travels in the `Authorization` header and nowhere else**: never in a URL, a cookie, or a request
  body. It is kept for the browser tab only.
- **Text only.** Nothing the daemon or the engine reports is ever rendered as markup or run as code. The lint
  forbids the ways to do it.
- **Nothing from elsewhere.** No script, style, or font is loaded from another origin.
- **Few dependencies.** At run time React and Base UI's primitives; everything else, Tailwind among it, is for
  building and checking. Versions are pinned exactly, and packages are installed from the lock file without
  running their install scripts, which `.npmrc` switches off for every install made here.
- **A command shown beside a change is never built from a name the engine gave.** A proxy's name can come
  from anywhere, and a line someone may paste into a shell is no place for it. Such a change shows its call,
  with the body as JSON.

## Not built yet

- The daemon's side of what the fetch layer already takes: a refusal's `kind`, `asOf`, the `Trace-Id` header,
  and `GET /v1/platform/access/session`. The dashboard uses each when the daemon gives it.
- Older entries of the audit trail: the daemon takes a limit and no cursor.
- The instant a leak audit was made: its answer carries no `asOf`, so Leaks shows when this browser read the
  answer, and says that it is the browser's clock.
- How often the daemon reads this Mac's routes: the answer does not carry it, so Routes goes by the thirty
  seconds the contracts name, both to say it and to tell a reading that is overdue.
- On Leaks, whether the engine's own words were given in detail or plainly: the daemon gives the detail only to
  a session that also holds `Administer`, and its answer does not say which telling it is, so the page cannot.
- Members with their kind and delay, exits, the routing mode's switch, tokens listed and revoked, components,
  a burst on request, and the pages of modules that do not exist yet.
- A test in a browser for what only a browser can show, the confirmation before a change among it. Which
  browser, as a test dependency, is undecided; until then it is looked at by hand against a stand-in.
