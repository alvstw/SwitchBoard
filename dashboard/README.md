# SwitchBoard dashboard

SwitchBoard's user interface: a React app that uses the daemon's API and nothing else. It never talks to the
proxy engine and knows nothing of the engine's protocol. Whatever it can do, it can do because an access token
allows it.

It is not a .NET project and is not part of `SwitchBoard.slnx`.

## How it reaches a browser

Through SwitchBoard's **web gateway**, a small unprivileged .NET program (`src/executables/SwitchBoard.WebGateway`)
that serves the built files in `dist/` and passes `/v1` and `/health` on to the daemon. To the browser the
dashboard and the API are one origin, so no cross-origin rule exists anywhere. On an installed system the gateway
runs from boot and the dashboard is at `http://127.0.0.1:7781`.

```sh
npm ci && npm run build
Web__DashboardDirectory="$PWD/dist" dotnet run --project ../src/executables/SwitchBoard.WebGateway
```

The gateway serves the dashboard under a content security policy that allows scripts, styles, and requests from
its own origin only. Keep the dashboard free of inline scripts, inline styles, and anything loaded from
elsewhere, or it will not run there.

## Work on it

Start the daemon (see the repository README), then:

```sh
npm ci
npm run dev
```

Open `http://127.0.0.1:5173` and paste an access token. The development server stands in for the gateway: it
passes `/v1` and `/health` on to the daemon in the same way.

| Variable | Default | Meaning |
| --- | --- | --- |
| `SWITCHBOARD_API_PORT` | 7780 | The daemon's port |
| `SWITCHBOARD_DASHBOARD_PORT` | 5173 | The development server's port. It never falls back to another one; if the port is taken, name a free one |

## What it shows

| Section | Needs | Uses |
| --- | --- | --- |
| Engine | `Observe` | `GET /v1/engine`. Warns while the engine's own controller can be reached without SwitchBoard |
| Proxy groups | `Observe`; `Control` to change a selection | `GET /v1/routing/proxy-groups`, `PUT .../selection`. A selection is asked for and then confirmed |
| Engine's own web UI | `Observe`; `Administer` to open or close it | `GET /v1/engine/ui`, `POST .../open`, `POST .../close` |
| Control audit | `Administer` | `GET /v1/admin/control-audit` |

A section the token may not use says which permission it lacks. A token that stops being accepted ends the
session at once.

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
- **Few dependencies.** React at runtime; everything else is for building and checking. Packages are installed
  from the lock file without running their install scripts.

## Not built yet

- Routing mode and tunnel controls, live traffic and connections, token administration.
- Knowing in advance what the token may do; it finds out by being refused.
