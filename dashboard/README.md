# SwitchBoard Dashboard

Run `switchboard ui` on this Mac to open the Dashboard through the installed service. The single-use link expires in 30 seconds. The Dashboard removes the fragment before exchanging it for a secure session. Retry checks the existing session. For a new link, run the command again.

Signal uses seven destinations and a dark workspace. Use 1–7 to navigate and ? for shortcuts. The frame shows session access, stream state, exposed protections and verified update availability. The task pages are placeholders. Flow’s routing layout follows selected members, with separate bands at shared destinations. Width conveys no traffic measurement.

## Development

Use the Node version in `.node-version`. Run `npm ci`, then `npm run check` for TypeScript, lint, Node tests and a production build in `dist/`. The production bundle loads its own font and stylesheet. Serve it through `switchboard-daemon` for same-origin session checks.

`npm run dev` binds to 127.0.0.1 on port 5173. Set `SWITCHBOARD_DASHBOARD_PORT` to change it. The optional development proxy requires `SWITCHBOARD_DAEMON_CERTIFICATE` (a PEM certificate) and uses `SWITCHBOARD_API_PORT` (default 7780). The daemon still enforces its HTTPS host and origin checks. Never paste a login link into a development server.

## Page integration

Use named exports and `PageProps` from `src/pages/types.ts`. The shell owns the page heading. `useSession()` exposes the session-bound `api`. Calls return `{ ok: true, data, status }` or `{ ok: false, error }`. Check capabilities and refresh the relevant snapshot when its tick changes. A tick invalidates a reading. It does not verify an operation. Suspend dependent changes during stream gaps and until readback succeeds. Never replay a write after an uncertain result.

Mark a filter with `data-filter`, focusable rows with `data-list-item` and a clear-selection button with `data-clear-selection`. Use the existing CSS classes or Tailwind utilities and SVG geometry attributes. Render service values as text.
