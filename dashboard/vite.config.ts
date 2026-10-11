import { readFileSync } from 'node:fs'
import tailwindcss from '@tailwindcss/vite'
import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// While developing, the browser talks to this server only, and this server passes API calls on to the daemon.
// To the browser the dashboard and the API are one origin, so the daemon needs no cross-origin rules.
const daemon = `https://127.0.0.1:${process.env['SWITCHBOARD_API_PORT'] ?? '7780'}`

// SECURITY INVARIANT: the daemon is accepted by its own certificate and by nothing else, here as everywhere.
// A token a developer pastes is passed on only to the daemon whose certificate was named; with none named
// nothing is passed on at all. tools/identity.cs makes one and says where it is.
const daemonCertificatePath = process.env['SWITCHBOARD_DAEMON_CERTIFICATE']
const daemonCertificate = daemonCertificatePath === undefined || daemonCertificatePath === '' ? null : readFileSync(daemonCertificatePath, 'utf8')
const toDaemon =
  daemonCertificate === null
    ? undefined
    : {
        '/v1': { target: daemon, changeOrigin: true, secure: true, ca: daemonCertificate },
        '/health': { target: daemon, changeOrigin: true, secure: true, ca: daemonCertificate },
      }

// The port is fixed rather than "the next free one", so the dashboard is never opened on a port something else
// answers. When 5173 is taken, name another.
const port = Number.parseInt(process.env['SWITCHBOARD_DASHBOARD_PORT'] ?? '5173', 10)

export default defineConfig({
  // Tailwind builds to one stylesheet, served from the dashboard's own origin. Nothing is written into the page.
  plugins: [react(), tailwindcss()],
  server: {
    host: '127.0.0.1',
    port,
    strictPort: true,
    ...(toDaemon === undefined ? {} : { proxy: toDaemon }),
  },
  preview: { host: '127.0.0.1', port: 4173, strictPort: true },
  build: {
    outDir: 'dist',
    sourcemap: false,
    // Warnings are errors here too: a bundle that warns is not built.
    rollupOptions: {
      onwarn(warning) {
        throw new Error(warning.message)
      },
    },
  },
})
