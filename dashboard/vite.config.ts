import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// While developing, the browser talks to this server only, and this server passes API calls on to the daemon.
// To the browser the dashboard and the API are one origin, so the daemon needs no cross-origin rules.
const daemon = `http://127.0.0.1:${process.env['SWITCHBOARD_API_PORT'] ?? '7780'}`

// The port is fixed rather than "the next free one", so the dashboard is never opened on a port something else
// answers. When 5173 is taken, name another.
const port = Number.parseInt(process.env['SWITCHBOARD_DASHBOARD_PORT'] ?? '5173', 10)

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port,
    strictPort: true,
    proxy: {
      '/v1': { target: daemon, changeOrigin: true },
      '/health': { target: daemon, changeOrigin: true },
    },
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
