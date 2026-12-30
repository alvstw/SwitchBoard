import assert from 'node:assert/strict'
import { once } from 'node:events'
import { mkdtemp, readdir, readFile, rm, stat } from 'node:fs/promises'
import { createServer } from 'node:http'
import { extname, join, resolve } from 'node:path'
import { test } from 'node:test'
import ts from 'typescript'
import { build } from 'vite'
import { destinations } from './lib/address.ts'

const root = resolve(import.meta.dirname, '..')
const pages = ['/', '/engine', '/routing', '/recovery', '/security', '/audit', '/settings']
const jargon = /\b(?:mihomo|bounded\s*context[s]?|SwitchBoard\.(?:Network|Machine|Platform|Daemon)|aggregate root|command handler)\b/i

void test('browser sources keep credentials in memory, use external styles and speak dashboard language', async () => {
  const source = join(root, 'src')
  const violations: string[] = []
  for (const file of await readdir(source, { recursive: true })) {
    if (!/\.[cm]?[jt]sx?$/.test(file) || /\.test\.[jt]sx?$/.test(file)) continue
    const tree = ts.createSourceFile(file, await readFile(join(source, file), 'utf8'), ts.ScriptTarget.Latest)
    const ui = /^(pages|components)\/.*\.[jt]sx$/.test(file)
    function visit(node: ts.Node) {
      const report = (rule: string) => {
        const { line } = tree.getLineAndCharacterOfPosition(node.getStart(tree))
        violations.push([file, line + 1, rule].join(':'))
      }
      if (ts.isJsxAttribute(node) && node.name.getText(tree) === 'style') report('JSX style prop')
      if (ts.isIdentifier(node) && /^(local|session)Storage$/.test(node.text)) report('browser storage')
      if (ts.isStringLiteralLike(node) || ts.isTemplateLiteralToken(node) || ts.isJsxText(node)) {
        if (/\b(?:local|session)Storage\b/.test(node.text)) report('browser storage')
        if (/\bBearer\s/i.test(node.text)) report('token authorization')
        if (ui && jargon.test(node.text)) report('backend term')
      }
      ts.forEachChild(node, visit)
    }
    visit(tree)
  }
  assert.deepEqual(violations, [])
})

// DashboardStaticAssets media types, with the stricter release rule that source maps never ship.
const types = new Map([
  ['.html', 'text/html; charset=utf-8'], ['.js', 'text/javascript; charset=utf-8'],
  ['.mjs', 'text/javascript; charset=utf-8'], ['.css', 'text/css; charset=utf-8'],
  ['.svg', 'image/svg+xml'], ['.png', 'image/png'], ['.ico', 'image/x-icon'],
  ['.woff2', 'font/woff2'], ['.json', 'application/json; charset=utf-8'], ['.txt', 'text/plain; charset=utf-8'],
])
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'"
const immutable = 'public, max-age=31536000, immutable'
type Bundle = Map<string, Buffer>

async function readBundle(directory: string) {
  const files: Bundle = new Map()
  for (const entry of await readdir(directory, { recursive: true, withFileTypes: true })) {
    if (entry.isDirectory()) continue
    assert.ok(entry.isFile(), entry.name)
    const path = join(entry.parentPath, entry.name)
    const url = path.slice(directory.length)
    assert.ok(types.has(extname(url)), url)
    const { size } = await stat(path)
    assert.ok(size > 0 && size <= 8 * 1024 * 1024, url)
    files.set(url, await readFile(path))
  }
  assert.ok(files.size <= 256)
  return files
}

function checkReferences(files: Bundle) {
  const html = files.get('/index.html')?.toString()
  assert.ok(html)
  assert.match(html, /<meta\s+name="referrer"\s+content="no-referrer"\s*\/?>/i)
  assert.doesNotMatch(html, /https?:|\/\/|\s(?:style|on\w+)\s*=|<style\b/i)
  const scripts = [...html.matchAll(/<script\b([^>]*)>\s*<\/script>/gi)]
  assert.ok(scripts.length > 0)
  assert.equal(scripts.length, html.match(/<script\b/gi)?.length)
  for (const [, attrs] of scripts) {
    assert.match(attrs ?? '', /\stype="module"/)
    assert.match(attrs ?? '', /\ssrc="\/assets\/[\w.-]+-[\w-]{8,}\.js"/)
  }
  assert.match(html, /<link\b[^>]*rel="stylesheet"[^>]*href="\/assets\/[\w.-]+-[\w-]{8,}\.css"/)
  const urls = [...html.matchAll(/\s(?:src|href)\s*=\s*"([^"]+)"/gi)]
  assert.equal(urls.length, html.match(/\s(?:src|href)\s*=/gi)?.length)
  for (const [, url = ''] of urls) {
    assert.ok(url && /^\/assets\/[\w.-]+-[\w-]{8,}\.(js|css|woff2)$/.test(url) && files.has(url), url)
  }
  const fonts = new Set<string>()
  for (const [url, bytes] of files) {
    if (/\.(css|m?js)$/.test(url)) assert.doesNotMatch(bytes.toString(), /sourceMappingURL=/, url)
    if (!url.endsWith('.css')) continue
    const css = bytes.toString()
    assert.doesNotMatch(css, /@import\b/i)
    for (const [, target = ''] of css.matchAll(/url\(\s*["']?([^"'\s)]+)["']?\s*\)/gi)) {
      assert.ok(target.startsWith('/assets/') && files.has(target), target)
      if (/^\/assets\/space-grotesk-latin-[\w-]{8,}\.woff2$/.test(target)) fonts.add(target)
    }
  }
  assert.ok(fonts.size > 0)
  for (const font of fonts) assert.equal(files.get(font)?.toString('ascii', 0, 4), 'wOF2')
}

// A loopback stand-in for the daemon's static responses. Only serve files from this build.
async function checkHttp(files: Bundle) {
  assert.deepEqual(destinations.map(d => d.path), pages)
  const server = createServer((request, response) => {
    const path = request.url ?? ''
    const asset = path.startsWith('/assets/')
    const fallback = !asset && !path.includes('.') && !path.startsWith('/v1/')
    const file = fallback ? '/index.html' : path
    const bytes = files.get(file)
    const type = types.get(extname(file))
    if (!bytes || !type) {
      response.writeHead(404).end()
      return
    }
    response.writeHead(200, {
      'Content-Type': type, 'Content-Length': bytes.length, 'Content-Security-Policy': csp,
      'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY',
      'Cache-Control': fallback ? 'no-store' : asset ? immutable : 'no-cache',
    }).end(bytes)
  })
  server.listen(0, '127.0.0.1')
  try {
    await once(server, 'listening')
    const address = server.address()
    assert.ok(address && typeof address !== 'string')
    const get = (path: string) => fetch('http://127.0.0.1:' + String(address.port) + path, {
      redirect: 'error', signal: AbortSignal.timeout(5000), headers: { Origin: 'https://other.test' },
    })
    for (const path of [...pages, ...files.keys()]) {
      const response = await get(path)
      const file = pages.includes(path) ? '/index.html' : path
      const expected = files.get(file)
      assert.ok(expected)
      assert.equal(response.status, 200, path)
      const headers = response.headers
      assert.equal(headers.get('content-type'), types.get(extname(file)), path)
      assert.equal(headers.get('content-length'), String(expected.length))
      assert.equal(headers.get('content-security-policy'), csp)
      assert.equal(headers.get('x-content-type-options'), 'nosniff')
      assert.equal(headers.get('referrer-policy'), 'no-referrer')
      assert.equal(headers.get('x-frame-options'), 'DENY')
      assert.equal(headers.get('cache-control'), pages.includes(path) ? 'no-store'
        : path.startsWith('/assets/') ? immutable : 'no-cache')
      assert.ok(![...headers.keys()].some(name => name.startsWith('access-control-')))
      assert.ok(expected.equals(Buffer.from(await response.arrayBuffer())), path)
    }
    for (const path of ['/assets/missing.js', '/v1/network/config']) assert.equal((await get(path)).status, 404)
  } finally {
    await new Promise<void>(done => {
      server.close(() => { done() })
      server.closeAllConnections()
    })
  }
}

void test('production Vite bundle loads on every dashboard route under the daemon static policy', async () => {
  const outDir = await mkdtemp('/tmp/switchboard-dashboard-e2e-')
  try {
    await build({ root, configFile: join(root, 'vite.config.ts'), logLevel: 'silent', build: { outDir } })
    const files = await readBundle(outDir)
    checkReferences(files)
    await checkHttp(files)
  } finally {
    await rm(outDir, { recursive: true, force: true })
  }
})
