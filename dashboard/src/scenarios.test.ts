import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import {
  canonicalEnums as e, createApi, exchangeLoginNonce, extractFragmentNonce, openEventStream,
  type AccessPermission, type ApiResult, type AuditSummary, type ConfigApplyResultDto,
  type ConfigOperationStatusDto, type ConfigSnapshot, type ConnectionState, type DomainEvent,
  type ExitFields, type MachinePostureDto, type MachineTamperingDto, type RouteSummary,
  type RouteTraceResultDto, type RoutingMapSnapshotDto, type SecretChangeDto, type SessionIdentity,
  type StreamEventData, type StreamWatermarkDto,
} from './api.ts'
import {
  cloneSnapshot, computeConfigDiff, createClientRequestKey, createItemId, createMatcher,
  sectionKeys, setSecretChange, updateMatcher, updateSection, validPayload,
} from './components/configEditorModel.ts'
import { parseSnapshot, withProtocol } from './components/configEditorSchema.ts'
import { approvalCommand, postureSummary, readingValue } from './components/macSecurityModel.ts'
import { appendPage, draftPaths, routingIndex } from './components/routingMapModel.ts'
import { capabilities, hasCapability, type Capability } from './lib/permissions.ts'
import { connectedPath, routingLayout } from './lib/routingLayout.ts'

const at = '2026-12-12T18:00:00Z'
const epoch = 'fixture'
const configPath = '/v1/network/config'
const authPath = '/v1/platform/auth'
const cookie = '__Host-sb_session=fixture-session'
const forbidden = () => Response.json({ code: 'Forbidden', message: 'Access denied.' }, { status: 403 })
const unauthorized = () => new Response(null, { status: 401 })
const empty = () => new Response(null, { status: 204 })

// Independent permission matrix from ADR-013 and IdentityResponse. Never derive grants by slicing the UI list.
const observe = [
  'network.status.read', 'network.routing.read', 'network.config.read_summary', 'network.assets.read',
  'network.recovery.read', 'network.guard.read_summary', 'network.routes.read_summary',
  'network.leak_audit.run_summary', 'machine.posture.read', 'platform.audit.read_summary',
  'platform.transitions.read_summary', 'platform.events.stream', 'platform.update.read', 'platform.preferences.read',
]
const operate = [...observe, 'network.engine.control', 'network.routing.select', 'network.routing.delay',
  'network.guard.unseal', 'machine.posture.scan']
const administer = [
  ...operate, 'network.routing.read_detail', 'network.routing.trace', 'network.config.read_detail',
  'network.config.validate', 'network.config.write', 'network.config.rollback', 'network.config.export',
  'network.config.import', 'network.assets.manage', 'network.recovery.write', 'network.guard.read_detail',
  'network.routes.read_detail', 'network.leak_audit.read_detail', 'machine.posture.read_admin_names',
  'machine.tampering.read', 'machine.tampering.scan', 'platform.audit.read_detail', 'platform.audit.verify',
  'platform.transitions.read_detail', 'platform.tokens.list', 'platform.tokens.revoke', 'platform.update.check',
  'platform.preferences.write',
]
const grants = { Observe: observe, Operate: operate, Administer: administer }

function success<T>(result: ApiResult<T>, status = 200) {
  if (!result.ok) assert.fail(result.error.kind + ' ' + result.error.message)
  assert.equal(result.status, status)
  return result.data
}

function denied(result: ApiResult<unknown>, status = 403) {
  assert.equal(result.ok, false)
  assert.equal(result.error.status, status)
  assert.equal(result.error.kind, status === 401 ? 'unauthorized' : 'forbidden')
}

type Handler = (body: unknown) => Response | Promise<Response>

async function login(t: TestContext, permission: AccessPermission = 'Administer') {
  const identity: SessionIdentity = {
    actor: { kind: 'LocalOperator', identifier: 'fixture', permission }, permission,
    authKind: 'BrowserSession', expiresAtUtc: '2099-01-01T00:00:00Z',
    capabilities: grants[permission], csrfToken: 'proof-' + permission,
  }
  const routes = new Map<string, { grant: Capability; handle: Handler }>()
  function route(path: string, grant: Capability, handle: Handler) {
    routes.set(path, { grant, handle })
  }
  let exchanged = false
  let active = false
  let jar = ''
  const calls: string[] = []
  const bodies = new Map<string, unknown>()
  function respond(path: string, headers: Headers, body: unknown) {
    if (path === 'POST ' + authPath + '/exchange') {
      if (exchanged) return unauthorized()
      assert.deepEqual(body, { nonce: 'launch-1' })
      assert.ok(!headers.has('X-SwitchBoard-Csrf'))
      exchanged = active = true
      return Response.json(identity, { headers: { 'Set-Cookie': cookie + '; Path=/; Secure; HttpOnly; SameSite=Strict' } })
    }
    if (!active || headers.get('Cookie') !== cookie) return unauthorized()
    if (!path.startsWith('GET ') && headers.get('X-SwitchBoard-Csrf') !== identity.csrfToken) return forbidden()
    if (path === 'GET ' + authPath + '/me') return Response.json(identity)
    if (path === 'POST ' + authPath + '/logout') {
      active = false
      return new Response(null, { status: 204, headers: { 'Set-Cookie': '__Host-sb_session=; Max-Age=0; Path=/' } })
    }
    const endpoint = routes.get(path)
    assert.ok(endpoint, path)
    return identity.capabilities.includes(endpoint.grant) ? endpoint.handle(body) : forbidden()
  }
  t.mock.method(globalThis, 'fetch', async (url: string, init: RequestInit) => {
    const headers = new Headers(init.headers)
    assert.equal(init.credentials, 'same-origin')
    assert.equal(init.cache, 'no-store')
    assert.equal(init.redirect, 'error')
    assert.ok(!headers.has('Authorization') && !headers.has('Cookie'))
    if (jar) headers.set('Cookie', jar)
    const path = String(init.method) + ' ' + url
    calls.push(path)
    const body: unknown = typeof init.body === 'string' ? JSON.parse(init.body) : undefined
    bodies.set(path, body)
    if (body !== undefined) assert.equal(headers.get('Content-Type'), 'application/json')
    const response = await respond(path, headers, body)
    const set = response.headers.get('Set-Cookie')
    if (set) jar = set.includes('Max-Age=0') ? '' : set.split(';')[0] ?? ''
    return response
  })
  const nonce = extractFragmentNonce('#nonce=launch%2D1')
  assert.ok(nonce)
  const session = success(await exchangeLoginNonce(nonce))
  const api = createApi(session.csrfToken)
  assert.deepEqual(success(await api.getSessionIdentity()), session)
  return { session, api, route, calls, bodies, revoke() { active = false }, hasCookie: () => jar === cookie }
}
type Browser = Awaited<ReturnType<typeof login>>

// EventSource owns the reconnection header. The daemon filters replay by permission.
function live(t: TestContext, browser: Browser) {
  const sources: Source[] = []
  class Source extends EventTarget {
    static CLOSED = 2
    readyState = 1
    onerror?: () => void
    lastEventId = ''
    constructor(url: string) {
      super()
      assert.equal(url, '/v1/events/stream')
      assert.ok(browser.hasCookie())
      sources.push(this)
    }
    close() { this.readyState = Source.CLOSED }
    send(kind: string, data: unknown, sequence: number) {
      this.lastEventId = epoch + ':' + String(sequence)
      this.dispatchEvent(new MessageEvent(kind, {
        data: typeof data === 'string' ? data : JSON.stringify(data), lastEventId: this.lastEventId,
      }))
    }
  }
  const original = Object.getOwnPropertyDescriptor(globalThis, 'EventSource')
  Object.defineProperty(globalThis, 'EventSource', { configurable: true, value: Source })
  t.after(() => {
    if (original) Object.defineProperty(globalThis, 'EventSource', original)
    else Reflect.deleteProperty(globalThis, 'EventSource')
  })
  const states: ConnectionState[] = []
  const events: StreamEventData[] = []
  const endings: string[] = []
  const resyncs: (string | null)[] = []
  const cursors: StreamWatermarkDto[] = []
  const handshakes: AccessPermission[] = []
  const lifetime = new AbortController()
  const advance = ({ epoch, sequence }: StreamWatermarkDto) => { cursors.push({ epoch, sequence }) }
  const close = openEventStream({
    onState(state) { states.push(state) },
    onConnected(data) { handshakes.push(data.permission); advance(data) },
    onEvent(event) { events.push(event); advance(event) },
    onResync(data) { resyncs.push(data?.reason ?? null) },
    onSessionEnd(kind) { endings.push(kind); lifetime.abort() },
  })
  t.after(close)
  const source = sources[0] ?? assert.fail('Missing event stream')
  const api = createApi(browser.session.csrfToken, {
    signal: lifetime.signal, onWatermark: advance,
    onUnauthorized() { endings.push('401'); close() },
  })
  let sequence = 10
  const cursor = () => ({ epoch, sequence })
  const send = (kind: string, data: unknown) => { source.send(kind, data, sequence) }
  function connect() {
    source.readyState = 1
    send('stream.connected', { ...cursor(), permission: browser.session.permission })
  }
  connect()
  const backlog: StreamEventData[] = []
  function publish(eventKind: DomainEvent, summary: string, required: AccessPermission = 'Observe') {
    sequence++
    const rank = { Observe: 0, Operate: 1, Administer: 2 }
    if (rank[required] > rank[browser.session.permission]) return
    const event = { ...cursor(), eventKind, summary, occurredAtUtc: at, payload: null }
    if (source.readyState === 0) backlog.push(event)
    else send(eventKind, event)
  }
  function disconnect() { source.readyState = 0; source.onerror?.() }
  function reconnect() {
    const headers = new Headers({ 'Last-Event-ID': source.lastEventId })
    const last = headers.get('Last-Event-ID')
    connect()
    for (const event of backlog.splice(0)) {
      if (event.sequence > Number(last?.split(':')[1])) source.send(event.eventKind, event, event.sequence)
    }
    return last
  }
  return { api, cursor, states, events, handshakes, endings, resyncs, cursors, send, publish, disconnect, reconnect,
    closed: () => source.readyState === Source.CLOSED }
}

function exit(name: string, protocol: ExitFields['protocol']) {
  const item = withProtocol({ id: createItemId(), name, server: name.toLowerCase() + '.test', port: 443,
    excludeFromAutoProbe: false, udp: true, hasSecret: false }, protocol)
  switch (item.protocol) {
    case e.ExitProtocol.Shadowsocks: item.options.cipher = 'aes-256-gcm'; item.hasSecret = true; break
    case e.ExitProtocol.VLess: item.options.tls = true; item.options.serverName = item.server; break
    case e.ExitProtocol.WireGuard:
      item.options.ip = '192.0.2.2'
      item.options.publicKey = Buffer.alloc(32, 3).toString('base64')
      break
    case e.ExitProtocol.Hysteria2: item.options.sni = item.server; item.options.alpn = ['h3']; break
  }
  return item
}

function snapshot(): ConfigSnapshot {
  const group = { kind: e.ProxyGroupKind.Select, useProviders: [], healthCheckUrl: null,
    healthCheckIntervalSeconds: null, healthCheckTimeoutMs: null, lazy: false, loadBalanceStrategy: null }
  return {
    configId: createItemId(), schemaVersion: 1,
    traffic: { mode: e.TrafficMode.SystemProxy, guardMode: e.GuardMode.Off,
      guardFaultPolicy: e.GuardFaultPolicy.HoldUntilUnseal, guardFaultReleaseTimeout: '00:01:00',
      blockIpv6WhenEngineIpv6Disabled: true, systemProxyBypassHosts: ['localhost'] },
    basic: { proxyPort: 7890, httpPort: null, socksPort: null, allowLan: false, bindAddress: '127.0.0.1',
      interfaceName: null, mode: e.RoutingMode.Rule, ipv6: false, logLevel: e.EngineLogLevel.Warning,
      unifiedDelay: true, tcpConcurrent: false, keepAliveIntervalSeconds: 60, geodataMode: false },
    profile: { storeSelected: false, storeSyntheticIpMap: false },
    tunnel: { enable: false, stack: e.TunnelStack.System, autoRoute: false, autoRedirect: false,
      autoDetectInterface: false, strictRoute: false, mtu: 1400, dnsHijack: [], routeAddresses: [],
      routeExcludeAddresses: [], endpointIndependentNat: false },
    dns: { enable: true, listen: '127.0.0.1:1053', ipv6: false, resolutionMode: e.DnsResolutionMode.SyntheticIp,
      syntheticIpPool: '198.18.0.0/16', syntheticIpBypassPatterns: [], defaultNameservers: ['192.0.2.1'],
      proxyServerNameservers: [], nameservers: ['192.0.2.1'], fallback: [],
      fallbackFilter: { geoIp: false, geoIpCode: 'US', geoSite: [], ipCidr: [], domain: [] } },
    sniffer: { enable: false, forceDnsMapping: false, parsePureIp: true, overrideDestination: false,
      protocols: [{ protocol: e.SniffProtocol.Tls, ports: ['443'], overrideDestination: null }],
      skipDomains: [], forceDomains: [] },
    exits: [exit('North', e.ExitProtocol.Shadowsocks)], proxyProviders: [], ruleProviders: [],
    proxyGroups: [
      { ...group, id: createItemId(), name: 'Work', proxies: ['Main'] },
      { ...group, id: createItemId(), name: 'Main', proxies: ['North'] },
    ],
    rules: [
      { matcher: { ...createMatcher(), value: 'work.test' }, target: 'Work' },
      { matcher: { ...createMatcher(), value: 'home.test' }, target: 'Main' },
      { matcher: createMatcher(e.RuleKind.Match), target: 'DIRECT' },
    ],
  }
}

function edit(base: ConfigSnapshot, retained: ExitFields) {
  const draft = cloneSnapshot(base)
  draft.basic.proxyPort = 8181
  draft.profile.storeSelected = true
  draft.dns.nameservers.push('192.0.2.53')
  draft.dns.syntheticIpBypassPatterns.push('*.lan')
  draft.sniffer.enable = true
  const [north] = draft.exits
  const main = draft.proxyGroups[1]
  assert.ok(north && main)
  north.port = 8443
  const east = exit('East', e.ExitProtocol.VLess)
  const west = exit('West', e.ExitProtocol.WireGuard)
  const south = exit('South', e.ExitProtocol.Hysteria2)
  draft.exits.push(east, west, south, retained)
  main.proxies.push('East', 'West', 'South', retained.name)
  const local = { sourceKind: e.ProviderSourceKind.LocalFile, refreshIntervalSeconds: null, hasSecret: false }
  draft.proxyProviders.push({ ...local, id: createItemId(), name: 'Regional', localFilePath: 'regional.yaml',
    healthCheckIntervalSeconds: null, healthCheckUrl: null, healthCheckLazy: false })
  draft.ruleProviders.push({ ...local, id: createItemId(), name: 'Worksites', localFilePath: 'work.txt',
    behavior: e.RuleSetBehavior.Domain, format: e.RuleSetFormat.PlainText })
  let matcher = updateMatcher(createMatcher(e.RuleKind.And), [0], { ...createMatcher(e.RuleKind.DomainSuffix), value: 'work.test' })
  matcher = updateMatcher(matcher, [1], createMatcher(e.RuleKind.Not))
  matcher = updateMatcher(matcher, [1, 0], { ...createMatcher(), value: 'local.work.test' })
  const updated = updateSection(draft, 'rules', draft.rules.with(0, { matcher, target: 'Work' }))

  const replacements = [
    { id: north.id, payload: { schemaVersion: 1, password: 'north-fixture' } },
    { id: east.id, payload: { schemaVersion: 1, uuid: createItemId() } },
    { id: west.id, payload: { schemaVersion: 1, privateKey: Buffer.alloc(32, 7).toString('base64'), preSharedKey: Buffer.alloc(32, 9).toString('base64') } },
    { id: south.id, payload: { schemaVersion: 1, password: 'south-fixture' } },
  ]
  let changes: SecretChangeDto[] = []
  for (const { id, payload } of replacements) {
    changes = setSecretChange(changes, { ownerId: id, ownerKind: 'Exit', action: 'Replace', secretPayload: JSON.stringify(payload) })
  }
  changes = setSecretChange(changes, { ownerKind: 'Exit', ownerId: retained.id, action: 'Replace',
    secretPayload: '{"schemaVersion":1,"password":"discard-fixture"}' })
  changes = setSecretChange(changes, { ownerKind: 'Exit', ownerId: retained.id, action: 'Keep' })
  const wire = replacements.map(({ id, payload }) => ({
    ownerKind: 'Exit', ownerId: id, action: 'Replace', payloadJson: JSON.stringify(payload),
  }))
  return { draft: updated, changes, wire }
}

type Live = ReturnType<typeof live>

function revisions(browser: Browser, stream: Live, initial: ConfigSnapshot) {
  const history = new Map([[4, initial]])
  let active = 4
  let previous: number | null = null
  let reject = false
  const operations = configPath + '/operations/'
  const conflict = () => Response.json({ code: 'Conflict', message: 'Stale base.' }, { status: 409 })
  function submit(body: unknown, rollback: boolean) {
    assert.ok(body && typeof body === 'object' && 'expectedActiveRevision' in body)
    if (body.expectedActiveRevision !== active) return conflict()
    assert.ok('clientRequestKey' in body && typeof body.clientRequestKey === 'string' && body.clientRequestKey)
    const target = 'targetRevision' in body && typeof body.targetRevision === 'number' ? body.targetRevision : null
    assert.equal(target !== null, rollback)
    const candidate = target ?? active + 1
    const config = target === null
      ? parseSnapshot('canonicalSnapshotJson' in body && typeof body.canonicalSnapshotJson === 'string' ? body.canonicalSnapshotJson : null)
      : history.get(target)
    assert.ok(config)
    const operationId = createItemId()
    const accepted: ConfigApplyResultDto = { operationId, activeRevision: active, candidateRevision: candidate,
      outcome: 'Pending', requiresRestart: true, detail: null, warnings: [] }
    const status: ConfigOperationStatusDto = {
      operationId, operationVersion: 1, phase: rollback ? 'RollingBack' : 'Verifying', outcome: 'Pending', candidateRevision: candidate,
      committedRevision: active, previousGoodRevision: previous, effectiveRevision: candidate, engineGeneration: 8,
      rollbackTargetRevision: target, failureCode: null, startedAtUtc: at, completedAtUtc: null,
      verificationDurationSeconds: 0, liveEvidenceReady: false, observedAtUtc: at, detail: null, streamWatermark: stream.cursor(),
    }
    const read = () => Response.json({ ...status, streamWatermark: stream.cursor() })
    let polled = false
    browser.route('GET ' + operations + 'by-key/' + body.clientRequestKey, 'network.config.read_detail', read)
    browser.route('GET ' + operations + operationId, 'network.config.read_summary', () => {
      if (polled && status.outcome === 'Pending') {
        status.operationVersion++
        status.completedAtUtc = at
        if (reject) {
          status.outcome = 'Rejected'
          status.failureCode = 'Rejected'
          status.detail = 'Candidate verification failed.'
        } else {
          if ('secretChanges' in body && Array.isArray(body.secretChanges)) {
            for (const change of body.secretChanges as unknown[]) {
              assert.ok(change && typeof change === 'object' && 'ownerId' in change && 'action' in change)
              const owner: ExitFields | undefined = config.exits.find(item => item.id === change.ownerId)
              assert.ok(owner && change.action === 'Replace')
              owner.hasSecret = true
            }
          }
          previous = active
          active = candidate
          history.set(active, config)
          status.outcome = rollback ? 'RolledBack' : 'Committed'
          status.committedRevision = active
          status.previousGoodRevision = previous
          status.liveEvidenceReady = !rollback
        }
        status.phase = 'Idle'
        status.effectiveRevision = active
        stream.publish('network.config', 'Revision ' + String(candidate) + ' ' + status.outcome + '.')
      }
      polled = true
      return read()
    })
    return Response.json(accepted, { status: 202, headers: { Location: operations + operationId } })
  }
  browser.route('PUT ' + configPath, 'network.config.write', body => submit(body, false))
  browser.route('POST ' + configPath + '/rollback', 'network.config.rollback', body => submit(body, true))
  browser.route('POST ' + configPath + '/export', 'network.config.export', () => Response.json(history.get(active)))
  return { rejectNext() { reject = true } }
}

async function poll(stream: Live, result: ApiResult<ConfigApplyResultDto>, key: string) {
  const accepted = success(result, 202)
  assert.equal(accepted.outcome, 'Pending')
  const pending = success(await stream.api.getConfigOperationByKey(key))
  assert.equal(pending.operationId, accepted.operationId)
  assert.equal(pending.candidateRevision, accepted.candidateRevision)
  assert.equal(pending.outcome, 'Pending')
  const first = success(await stream.api.getConfigOperation(accepted.operationId))
  assert.equal(first.outcome, 'Pending')
  const terminal = success(await stream.api.getConfigOperation(accepted.operationId))
  assert.equal(terminal.operationId, accepted.operationId)
  assert.ok(terminal.operationVersion > first.operationVersion)
  return terminal
}

void test('an administrator imports, edits all sections, validates, applies, follows the stream and rolls back', async t => {
  const browser = await login(t)
  const stream = live(t, browser)
  const { api } = stream
  const initial = snapshot()
  const retained = exit('Retained', e.ExitProtocol.Shadowsocks)
  initial.exits = [retained]
  const main = initial.proxyGroups[1]
  assert.ok(main)
  main.proxies = [retained.name]
  revisions(browser, stream, initial)
  const raw = `mixed-port: 7890
proxies:
  - {name: North, type: ss, server: north.test, port: 443, cipher: aes-256-gcm, password: preview-only}
proxy-groups:
  - {name: Work, type: select, proxies: [Main]}
  - {name: Main, type: select, proxies: [North]}
rules:
  - DOMAIN,work.test,Work
  - DOMAIN,home.test,Main
  - MATCH,DIRECT`
  browser.route('POST ' + configPath + '/import', 'network.config.import', () => Response.json({
    valid: true, canonicalSnapshotJson: JSON.stringify(snapshot()), extractedSecretCount: 1,
    strippedManagedKeys: [], warnings: [], errors: [],
  }))
  const preview = success(await api.importNetworkConfigPreview(raw))
  assert.deepEqual(browser.bodies.get('POST ' + configPath + '/import'), { rawEngineConfigPayload: raw })
  assert.ok(preview.valid)
  assert.equal(preview.extractedSecretCount, 1)
  const imported = parseSnapshot(preview.canonicalSnapshotJson)
  assert.ok(imported)
  // Loading a preview discards imported credentials. Keep applies to an existing owner only.
  for (const item of imported.exits) item.hasSecret = false
  const base = success(await api.exportNetworkConfig())
  assert.deepEqual(base, initial)
  const { draft, changes, wire } = edit(imported, retained)
  assert.equal(changes.length, 4)
  assert.ok(changes.every(validPayload))
  const diff = computeConfigDiff(base, draft, changes)
  assert.equal(sectionKeys.length, 10)
  assert.deepEqual(new Set(diff.map(d => d.section)), new Set(sectionKeys))
  assert.ok(diff.some(d => d.section === 'rules' && d.description.includes('And(DomainSuffix work.test, Not(Domain local.work.test))')))
  assert.deepEqual(diff.filter(d => d.description.endsWith(' credential')).map(d => d.description),
    ['North · Replace credential', 'East · Replace credential', 'West · Replace credential', 'South · Replace credential'])
  const json = JSON.stringify(draft)
  assert.deepEqual(parseSnapshot(json), draft)
  const publicText = json + JSON.stringify(diff)
  assert.doesNotMatch(publicText, /secretId|secretPayload|payloadJson|password|private-?key|pre-?shared-?key|discard-fixture|preview-only/i)
  for (const change of wire) {
    const payload = JSON.parse(change.payloadJson) as Record<string, unknown>
    for (const [key, value] of Object.entries(payload)) {
      if (key !== 'schemaVersion' && typeof value === 'string') assert.ok(!publicText.includes(value))
    }
  }
  const validate = 'POST ' + configPath + '/validate'
  browser.route(validate, 'network.config.validate', () =>
    Response.json({ valid: true, requiresRestart: true, errors: [], warnings: [] }))
  const validation = success(await api.validateNetworkConfig(json, undefined, changes))
  assert.deepEqual(browser.bodies.get(validate), { canonicalSnapshotJson: json, secretChanges: wire })
  assert.ok(validation.valid && validation.requiresRestart)

  const input = { expectedActiveRevision: 4, clientRequestKey: createClientRequestKey(),
    summary: 'Update regional exits', canonicalSnapshotJson: json }
  const apply = await api.applyNetworkConfig({ ...input, secretChanges: changes })
  assert.deepEqual(browser.bodies.get('PUT ' + configPath), { ...input, secretChanges: wire })
  const committed = await poll(stream, apply, input.clientRequestKey)
  assert.equal(committed.outcome, 'Committed')
  assert.equal(committed.committedRevision, 5)
  assert.equal(committed.previousGoodRevision, 4)
  assert.deepEqual(stream.events.map(evt => [evt.eventKind, evt.summary]), [['network.config', 'Revision 5 Committed.']])
  assert.deepEqual(stream.cursors.map(c => c.sequence), [10, 10, 10, 11, 11])
  assert.deepEqual(committed.streamWatermark, { epoch, sequence: 11 })
  const exported = success(await api.exportNetworkConfig())
  assert.deepEqual(exported, { ...draft, exits: draft.exits.map(item => ({ ...item, hasSecret: true })) })

  const undo = { expectedActiveRevision: committed.committedRevision,
    targetRevision: committed.previousGoodRevision, clientRequestKey: createClientRequestKey() }
  const restored = await poll(stream, await api.rollbackNetworkConfig(undo), undo.clientRequestKey)
  assert.deepEqual(browser.bodies.get('POST ' + configPath + '/rollback'), undo)
  assert.equal(restored.outcome, 'RolledBack')
  assert.equal(restored.effectiveRevision, 4)
  assert.deepEqual(success(await api.exportNetworkConfig()), initial)
  assert.equal(stream.events.at(-1)?.sequence, 12)
  success(await api.logoutSession(), 204)
  assert.ok(!browser.hasCookie())
  denied(await api.getSessionIdentity(), 401)
  assert.ok(stream.closed())
})

void test('stale and rejected changes preserve the active revision and private responses fail closed', async t => {
  const browser = await login(t)
  const stream = live(t, browser)
  const active = snapshot()
  const daemon = revisions(browser, stream, active)
  const { api } = stream
  const input = { summary: 'New port', expectedActiveRevision: 3, clientRequestKey: createClientRequestKey(),
    canonicalSnapshotJson: JSON.stringify(updateSection(active, 'basic', { ...active.basic, proxyPort: 8123 })) }
  assert.deepEqual(await api.applyNetworkConfig(input), {
    ok: false, error: { kind: 'conflict', code: 'Conflict', status: 409, message: 'Stale base.' },
  })
  assert.equal(stream.events.length, 0)
  daemon.rejectNext()
  const key = createClientRequestKey()
  const result = await api.applyNetworkConfig({ ...input, expectedActiveRevision: 4, clientRequestKey: key })
  const rejected = await poll(stream, result, key)
  assert.equal(rejected.outcome, 'Rejected')
  assert.equal(rejected.detail, 'Candidate verification failed.')
  assert.equal(rejected.effectiveRevision, 4)
  assert.equal(rejected.committedRevision, 4)
  assert.deepEqual(success(await api.exportNetworkConfig()), active)
  const contaminated = { ...active, exits: active.exits.map(item => ({ ...item, secretId: createItemId() })) }
  browser.route('POST ' + configPath + '/export', 'network.config.export', () => Response.json(contaminated))
  assert.equal(parseSnapshot(JSON.stringify(success(await api.exportNetworkConfig()))), null)
  browser.route('POST ' + configPath + '/import', 'network.config.import', () => Response.json({
    valid: true, canonicalSnapshotJson: JSON.stringify(contaminated), warnings: [], errors: [],
    extractedSecretCount: 0, strippedManagedKeys: [],
  }))
  assert.equal(parseSnapshot(success(await api.importNetworkConfigPreview('rules: []')).canonicalSnapshotJson), null)
})

function posture(names: boolean): MachinePostureDto {
  const common = { source: 'fixture', atUtc: at, detail: '', verified: true, verifiedOnRange: null,
    notReadBecause: null, version: null, members: null, memberCount: null }
  return { phase: 'Ready', lastScanAtUtc: at, runningMacOsVersion: '27.0.1', protectedCount: 1,
    exposedCount: 1, unverifiedCount: 0, notReadCount: 0, notJudgedCount: 1, readings: [
      { ...common, protection: 'Gatekeeper', name: 'Gatekeeper', sense: 'OnProtects', state: 'On', standing: 'Protected' },
      { ...common, protection: 'Administrators', name: 'Administrators', sense: 'NotASwitch', state: 'Members',
        standing: 'NotJudged', members: names ? ['alex', 'sam'] : null, memberCount: 2 },
      { ...common, protection: 'RemoteLogin', name: 'Remote Login', sense: 'OnExposes', state: 'On', standing: 'Exposed' },
    ] }
}

const digest = 'A1bc'.repeat(16)
function tampering(): MachineTamperingDto {
  return {
    phase: 'Ready', lastScanAtUtc: at, observedInventoryDigest: digest, baselineAnchorDigest: null,
    rootPinnedDigest: null, anchorStatus: null, notUnderstoodRowCount: 0, sets: [{
      set: 'LaunchItems', state: 'Changed', source: 'fixture', observedAtUtc: at, verified: true,
      verifiedOnRange: null, notReadReason: null, approvedAtUtc: at, approvedBy: 'fixture', approvedOnMacOsVersion: '27.0.1',
      observedMemberCount: 1, withNewMacOs: false,
      changes: [{ kind: 'Added', identity: 'example.test', approvedFingerprint: null, currentFingerprint: digest }],
    }],
  }
}

for (const permission of ['Observe', 'Operate', 'Administer'] as const) {
  void test(permission + ' receives only its grants, visible fields and permitted actions', async t => {
    const { route, session, bodies } = await login(t, permission)
    const updates: DomainEvent[] = []
    const api = createApi(session.csrfToken, { onInvalidate: event => { updates.push(event) } })
    assert.deepEqual(new Set(capabilities), new Set(administer))
    assert.equal(capabilities.length, 42)
    for (const capability of capabilities) {
      assert.equal(hasCapability(session, capability), grants[permission].includes(capability), capability)
      assert.equal(hasCapability(session, capability, Date.parse(session.expiresAtUtc)), false)
    }
    const full = permission === 'Administer'
    const streamWatermark = { epoch, sequence: 15 }
    const summary: RouteSummary = { observedAtUtc: at, primaryInterfacePresent: true, hasDefaultIpv4: true,
      hasDefaultIpv6: false, hasTunnelRoute: false, routeCount: 1, truncated: false, routes: null, streamWatermark }
    const audit: AuditSummary = { entries: [{ sequence: 1, occurredAtUtc: at, actionKind: 'ProxySelected',
      targetCategory: 'ProxyGroup', succeeded: true }], tipSequence: 1, droppedWithinFloorCount: 0,
      rootAnchorAvailable: false, streamWatermark }
    route('GET /v1/network/routes', 'network.routes.read_summary', () => Response.json(summary))
    route('GET /v1/platform/audit', 'platform.audit.read_summary', () => Response.json(audit))
    route('GET /v1/machine/posture', 'machine.posture.read', () => Response.json({ ...posture(full), streamWatermark }))
    route('GET /v1/machine/tampering', 'machine.tampering.read', () => Response.json({ ...tampering(), streamWatermark }))
    const membersPath = 'GET /v1/machine/tampering/sets/LaunchItems/members'
    const membersPage = (offset: number) => {
      const all = [
        { identity: 'system-daemon/a.plist', fingerprint: digest, detail: null },
        { identity: 'system-daemon/b.plist', fingerprint: digest, detail: 'Symlink' },
      ]
      const members = all.slice(offset, offset + 1)
      const more = offset + members.length < all.length
      return Response.json({
        set: 'LaunchItems', state: 'Changed', source: 'fixture', observedAtUtc: at,
        observedInventoryDigest: digest, notReadReason: null, totalMemberCount: all.length,
        returnedMemberCount: members.length, nextCursor: more ? digest + ':' + String(offset + 1) : null,
        truncated: more, members, streamWatermark,
      })
    }
    route(membersPath, 'machine.tampering.read', () => membersPage(0))
    route(membersPath + '?limit=1', 'machine.tampering.read', () => membersPage(0))
    route(membersPath + '?cursor=' + encodeURIComponent(digest + ':1') + '&limit=1', 'machine.tampering.read', () => membersPage(1))
    route('POST /v1/machine/posture/scan', 'machine.posture.scan', () => Response.json(posture(full)))
    const select = 'PUT /v1/network/routing/groups/Work%20Group/select'
    route(select, 'network.routing.select', () => Response.json({ groupName: 'Work Group', selectedProxy: 'North',
      selectionSource: 'Observed', selectionVersion: 3, observedAtUtc: at, manualOverridePauseUntilUtc: null }))
    route('POST /v1/network/routing/delay', 'network.routing.delay', () => Response.json(31))
    route('POST /v1/network/guard/unseal', 'network.guard.unseal', empty)
    route('PUT ' + configPath, 'network.config.write', () => assert.fail('unprivileged config write'))
    const postureData = success(await api.getMachinePosture())
    const { ordered, counts } = postureSummary(postureData.readings)
    assert.deepEqual(ordered.map(item => item.standing), ['Exposed', 'NotJudged', 'Protected'])
    assert.equal(counts.Exposed, postureData.exposedCount)
    const admins = ordered.find(item => item.protection === 'Administrators')
    assert.ok(admins)
    assert.equal(readingValue(admins, hasCapability(session, 'machine.posture.read_admin_names')),
      full ? 'alex, sam' : '2 members')
    if (!full) {
      assert.equal(admins.members, null)
      assert.deepEqual(success(await api.getRoutes()), summary)
      assert.deepEqual(success(await api.queryAuditLog()), audit)
      denied(await api.getMachineTampering())
      denied(await api.getWatchedSetMembers('LaunchItems'))
      denied(await api.applyNetworkConfig({ expectedActiveRevision: 4, clientRequestKey: createClientRequestKey(),
        canonicalSnapshotJson: JSON.stringify(snapshot()), summary: 'Refused' }))
    }
    denied(await createApi('wrong-proof').unsealGuard())
    const selection = await api.selectProxy('Work Group', 'North')
    const delay = await api.testExitDelay('North', 'https://probe.test/', 2500)
    const scan = await api.scanMachinePosture()
    const unseal = await api.unsealGuard()
    if (permission === 'Observe') {
      for (const result of [selection, delay, scan, unseal]) denied(result)
      assert.deepEqual(updates, [])
    } else {
      assert.equal(success(selection).selectedProxy, 'North')
      assert.deepEqual(bodies.get(select), { proxyName: 'North' })
      assert.equal(success(delay), 31)
      assert.deepEqual(bodies.get('POST /v1/network/routing/delay'),
        { exitName: 'North', testUrl: 'https://probe.test/', timeoutMilliseconds: 2500 })
      assert.deepEqual(success(scan), posture(full))
      assert.deepEqual(updates, ['machine.posture.updated'])
      success(unseal, 204)
    }
    const id = createItemId()
    const token = { id, label: 'Example', permission: 'Observe', createdAtUtc: at, expiresAtUtc: null, revokedAtUtc: null as string | null }
    route('GET /v1/platform/tokens', 'platform.tokens.list', () => Response.json([token]))
    route('DELETE /v1/platform/tokens/' + id, 'platform.tokens.revoke', () => { token.revokedAtUtc = at; return empty() })
    route('GET /v1/platform/preferences', 'platform.preferences.read', () => Response.json({ timeZone: 'Local', updatedAtUtc: null, streamWatermark }))
    route('PUT /v1/platform/preferences', 'platform.preferences.write', () => Response.json({ timeZone: 'Asia/Taipei', updatedAtUtc: at, streamWatermark }))
    assert.equal(success(await api.getUserPreferences()).timeZone, 'Local')
    if (!full) {
      denied(await api.listAccessTokens())
      denied(await api.revokeAccessToken(id))
      denied(await api.updateUserPreferences('Asia/Taipei'))
      return
    }
    assert.equal(success(await api.updateUserPreferences('Asia/Taipei')).timeZone, 'Asia/Taipei')
    assert.ok(updates.includes('platform.preferences.changed'))
    const comparison = success(await api.getMachineTampering())
    const page1 = success(await api.getWatchedSetMembers('LaunchItems', undefined, 1))
    assert.deepEqual(page1.members.map(m => m.identity), ['system-daemon/a.plist'])
    assert.equal(page1.nextCursor, digest + ':1')
    assert.equal(page1.truncated, true)
    const page2 = success(await api.getWatchedSetMembers('LaunchItems', page1.nextCursor, 1))
    assert.deepEqual(page2.members.map(m => [m.identity, m.detail]), [['system-daemon/b.plist', 'Symlink']])
    assert.equal(page2.nextCursor, null)
    assert.equal(page2.truncated, false)
    const [item] = comparison.sets
    assert.ok(item)
    for (const state of ['Changed', 'NotApproved', 'NotRead', 'Unverified', 'AsApproved'] as const) {
      const sets: MachineTamperingDto['sets'] = [{ ...item, state }]
      assert.equal(approvalCommand({ ...comparison, sets }), state === 'Changed' || state === 'NotApproved'
        ? 'switchboard machine tampering approve --seen-digest ' + digest : null)
      for (const bad of [null, digest.slice(1), digest + 'a', 'z' + digest.slice(1), digest + ' --force']) {
        assert.equal(approvalCommand({ sets, observedInventoryDigest: bad }), null)
      }
    }
    assert.equal(success(await api.listAccessTokens())[0]?.revokedAtUtc, null)
    success(await api.revokeAccessToken(id), 204)
    assert.equal(success(await api.listAccessTokens())[0]?.revokedAtUtc, at)
  })
}

for (const ending of ['session.changed', 'session.revoked'] as const) {
  void test('permission-filtered replay, resync and ' + ending + ' share the API lifetime', async t => {
    const browser = await login(t, 'Operate')
    const stream = live(t, browser)
    browser.route('GET /v1/machine/posture', 'machine.posture.read', () =>
      Response.json({ ...posture(false), streamWatermark: stream.cursor() }))
    assert.deepEqual(stream.states, ['connecting', 'live'])
    assert.deepEqual(stream.handshakes, ['Operate'])
    stream.publish('machine.tampering.updated', 'Restricted', 'Administer')
    stream.publish('network.routing.changed', 'Selected')
    assert.deepEqual(stream.events.map(event => event.sequence), [12])
    assert.deepEqual(stream.states, ['connecting', 'live'])
    stream.disconnect()
    stream.publish('machine.tampering.updated', 'Restricted', 'Administer')
    stream.publish('machine.posture.updated', 'Scan complete')
    assert.equal(stream.events.length, 1)
    assert.equal(stream.reconnect(), 'fixture:12')
    assert.deepEqual(stream.states, ['connecting', 'live', 'reconnecting', 'live'])
    assert.deepEqual(stream.handshakes, ['Operate', 'Operate'])
    assert.deepEqual(stream.events.map(event => [event.eventKind, event.sequence]),
      [['network.routing.changed', 12], ['machine.posture.updated', 14]])
    assert.deepEqual(stream.cursors.map(c => c.sequence), [10, 12, 14, 14])
    stream.send('network.config', '{')
    stream.send('resync.required', { ...stream.cursor(), reason: 'cursor_expired_or_epoch_changed' })
    assert.deepEqual(stream.resyncs, [null, 'cursor_expired_or_epoch_changed'])
    assert.deepEqual(stream.states.slice(-2), ['resync_required', 'resync_required'])
    const refreshed = success(await stream.api.getMachinePosture())
    assert.deepEqual(stream.cursors.at(-1), refreshed.streamWatermark)
    stream.send(ending, stream.cursor())
    assert.ok(stream.closed())
    assert.equal(stream.states.at(-1), 'ended')
    stream.send('session.revoked', stream.cursor())
    stream.publish('network.config', 'Late revision')
    assert.deepEqual(stream.endings, [ending])
    assert.equal(stream.events.length, 2)
    const before = browser.calls.length
    denied(await stream.api.getMachinePosture(), 401)
    assert.equal(browser.calls.length, before)
  })
}

void test('a concurrent 401 closes the stream, drops a late snapshot and prevents client reuse', async t => {
  const browser = await login(t)
  const stream = live(t, browser)
  let release!: (response: Response) => void
  const pending = new Promise<Response>(resolve => { release = resolve })
  browser.route('GET /v1/machine/posture', 'machine.posture.read', () => pending)
  const late = stream.api.getMachinePosture()
  assert.equal(browser.calls.at(-1), 'GET /v1/machine/posture')
  browser.revoke()
  denied(await stream.api.getRoutes(), 401)
  assert.ok(stream.closed())
  assert.deepEqual(stream.endings, ['401'])
  const before = browser.calls.length
  release(Response.json({ ...posture(true), streamWatermark: { epoch, sequence: 99 } }))
  denied(await late, 401)
  stream.publish('network.config', 'Stale')
  assert.deepEqual(stream.cursors, [{ epoch, sequence: 10 }])
  denied(await stream.api.unsealGuard(), 401)
  assert.equal(browser.calls.length, before)
  assert.deepEqual(stream.endings, ['401'])
})

function routingPage(offset: number): RoutingMapSnapshotDto {
  const rules: RoutingMapSnapshotDto['rules'] = [
    { ruleIndex: 0, targetRef: 'group-01', targetKind: 'Group', matcherSummary: 'Domain', kind: 'Domain',
      matchValue: 'work.test', noResolve: false },
    { ruleIndex: 1, targetRef: 'group-02', targetKind: 'Group', matcherSummary: 'Domain', kind: 'Domain',
      matchValue: 'home.test', noResolve: false },
    { ruleIndex: 2, targetRef: 'DIRECT', targetKind: 'Direct', matcherSummary: 'Match', kind: 'Match',
      matchValue: null, noResolve: false },
  ]
  const more = offset + 1 < rules.length
  return {
    snapshotId: '4-8-1', routingMode: 'Rule', activeRevision: 4, effectiveRevision: 4, engineGeneration: 8,
    selectionVersion: 1, configUpdatedAtUtc: at, selectionObservedAtUtc: at, freshness: 'Live',
    totalRuleCount: rules.length, returnedRuleCount: 1, nextCursor: more ? '4-8-1:' + String(offset + 1) : null,
    truncated: more, destinationCounts: { 'exit-01': 2, DIRECT: 1 }, rules: rules.slice(offset, offset + 1),
    groups: [
      { id: 'group-01', label: 'Work', kind: 'Select', memberRefs: ['group-02'], selectedRef: 'group-02',
        selectionSource: 'Observed', selectedObservedAtUtc: at, resolutionStatus: 'Resolved', nestedChain: ['group-01', 'group-02'] },
      { id: 'group-02', label: 'Main', kind: 'Select', memberRefs: ['exit-01'], selectedRef: 'exit-01',
        selectionSource: 'Observed', selectedObservedAtUtc: at, resolutionStatus: 'Resolved', nestedChain: ['group-02'] },
    ],
    destinations: [
      { id: 'exit-01', label: 'North', kind: 'Exit', protocol: 'Shadowsocks', port: 443,
        serverHost: 'north.test', hasSecret: true, referringRuleCount: 2 },
      { id: 'DIRECT', label: 'DIRECT', kind: 'Direct', protocol: null, port: null,
        serverHost: null, hasSecret: false, referringRuleCount: 1 },
      { id: 'REJECT', label: 'REJECT', kind: 'Reject', protocol: null, port: null,
        serverHost: null, hasSecret: false, referringRuleCount: 0 },
    ],
    streamWatermark: { epoch, sequence: 20 },
  }
}

void test('join only contiguous live pages, compare the draft flow and trace the selected rule', async t => {
  const { api, route, bodies } = await login(t)
  const map = 'GET /v1/network/routing/map?'
  route(map + 'limit=1', 'network.routing.read', () => Response.json(routingPage(0)))
  route(map + 'cursor=4-8-1%3A1&limit=1', 'network.routing.read', () => Response.json(routingPage(1)))
  route(map + 'cursor=4-8-1%3A2&limit=1', 'network.routing.read', () => Response.json(routingPage(2)))
  const first = success(await api.getRoutingMap(undefined, 1))
  assert.ok(first.nextCursor)
  const second = success(await api.getRoutingMap(first.nextCursor, 1))
  assert.ok(second.nextCursor)
  const last = success(await api.getRoutingMap(second.nextCursor, 1))
  assert.equal(appendPage(first, last), null)
  assert.equal(appendPage(first, first), null)
  assert.equal(appendPage(first, { ...second, engineGeneration: 9 }), null)
  assert.equal(appendPage(first, { ...second, snapshotId: '4-8-2' }), null)
  const partial = appendPage(first, second)
  assert.ok(partial)
  const all = appendPage(partial, last)
  assert.ok(all)
  assert.equal(all.nextCursor, null)
  assert.equal(all.truncated, false)
  assert.equal(all.returnedRuleCount, 3)
  assert.deepEqual(all.rules.map(r => r.ruleIndex), [0, 1, 2])
  assert.equal(first.rules.length, 1)
  assert.equal(routingIndex(all).path('group-01').text, 'Work → Main → North')
  const liveLayout = routingLayout(all)
  assert.deepEqual(connectedPath(liveLayout, 'rule-0'), new Set(['rule-0', 'group-01', 'group-02', 'exit-01']))
  assert.deepEqual(connectedPath(liveLayout, 'exit-01'), new Set(['rule-0', 'rule-1', 'group-01', 'group-02', 'exit-01']))

  const draft = snapshot()
  const preview = draftPaths(draft, 4)
  assert.ok(preview)
  const [work, main] = preview.groups
  const [north] = preview.destinations
  assert.ok(work && main && north)
  assert.equal(work.selectionSource, 'Inferred')
  const layout = routingLayout(preview)
  assert.equal(layout.counts.byDestination[north.id], 2)
  assert.deepEqual(connectedPath(layout, 'rule-0'), new Set(['rule-0', work.id, main.id, north.id]))
  assert.deepEqual(connectedPath(layout, north.id), new Set(['rule-0', 'rule-1', work.id, main.id, north.id]))
  const input = { input: 'work.test', network: 'tcp', dstPort: 443, baseRevision: 4,
    draftCanonicalSnapshotJson: JSON.stringify(draft) }
  const trace: RouteTraceResultDto = { sourceRevision: 4, engineGeneration: 8, routingMode: 'Rule',
    outcome: 'Matched', winningRuleIndex: 0, evaluatedSteps: [{ ruleIndex: 0, kind: 'Domain', evaluation: 'True',
      reasonCode: 'Matched', target: 'Work' }], skippedMatchingRuleIndices: [], missingEvidence: [],
    unsupportedPredicates: [], localAddressBypass: false, groupChain: ['Work', 'Main'],
    resolvedDestination: 'North', destinationStatus: 'Resolved' }
  const path = 'POST /v1/network/routing/trace'
  route(path, 'network.routing.trace', () => Response.json(trace))
  const result = success(await api.traceRoute(input))
  assert.deepEqual(bodies.get(path), input)
  assert.equal(result.winningRuleIndex, 0)
  assert.equal([...result.groupChain, result.resolvedDestination].join(' → '), routingIndex(preview).path(work.id).text)
  assert.equal(result.evaluatedSteps[0]?.target, work.label)
})
