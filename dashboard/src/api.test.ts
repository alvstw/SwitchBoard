import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  canonicalEnums, createApi, domainEvents, exchangeLoginNonce, extractFragmentNonce, getSessionIdentity,
  logoutSession, openEventStream, type ConfigApplyResultDto, type ConnectionState, type SessionIdentity,
} from './api.ts'

const identity: SessionIdentity = {
  authKind: 'BrowserSession', actor: { kind: 'LocalOperator', identifier: 'fixture', permission: 'Operate' },
  permission: 'Operate', capabilities: ['network.engine.control'], csrfToken: 'fixture-proof',
  expiresAtUtc: '2099-01-01T00:00:00Z',
}
const cursor = { epoch: 'fixture', sequence: 13 }
const accepted: ConfigApplyResultDto = {
  operationId: '01950000-0000-7000-8000-000000000001', activeRevision: 4, candidateRevision: 5,
  outcome: 'Pending', requiresRestart: false, detail: null, warnings: [],
}

void test('extracts only a single URL-safe nonce from the fragment', () => {
  assert.equal(extractFragmentNonce('#nonce=abc_-9'), 'abc_-9')
  assert.equal(extractFragmentNonce('#nonce=abc%2Dxyz'), 'abc-xyz')
  for (const hash of ['', '?nonce=abc', '#token=abc', '#nonce=', '#nonce=a&nonce=b', '#nonce=%00', '#nonce=%20x'])
    assert.equal(extractFragmentNonce(hash), null)
})

void test('exchange sends only the nonce, reads use the cookie, logout sends proof and accepts 204', async t => {
  const calls: { path: string; init: RequestInit }[] = []
  t.mock.method(globalThis, 'fetch', (path: string, init: RequestInit) => {
    calls.push({ path, init })
    return Promise.resolve(path.endsWith('/logout') ? new Response(null, { status: 204 }) : Response.json(identity))
  })
  assert.deepEqual(await exchangeLoginNonce('test-nonce'), { ok: true, status: 200, data: identity })
  assert.equal((await getSessionIdentity()).ok, true)
  assert.deepEqual(await logoutSession(identity.csrfToken), { ok: true, status: 204, data: undefined })
  assert.deepEqual(calls.map(({ path, init }) => [path, init.method, init.body, new Headers(init.headers).get('X-SwitchBoard-Csrf')]), [
    ['/v1/platform/auth/exchange', 'POST', '{"nonce":"test-nonce"}', null],
    ['/v1/platform/auth/me', 'GET', undefined, null],
    ['/v1/platform/auth/logout', 'POST', undefined, identity.csrfToken],
  ])
  for (const { init } of calls) {
    assert.equal(init.credentials, 'same-origin')
    assert.equal(init.redirect, 'error')
    assert.equal(init.cache, 'no-store')
    assert.equal(new Headers(init.headers).has('Authorization'), false)
  }
})

void test('rejects malformed, expired or non-browser session responses', async t => {
  const responses = [{ ...identity, expiresAtUtc: '2000-01-01Z' }, { ...identity, csrfToken: '' },
    { ...identity, capabilities: [3] }, { ...identity, authKind: 'BearerToken' }]
  t.mock.method(globalThis, 'fetch', () => Promise.resolve(Response.json(responses.shift())))
  while (responses.length) assert.equal((await getSessionIdentity()).ok, false)
})

void test('all writes include CSRF, including the read-only leak audit and commands without bodies', async t => {
  const calls: string[] = []
  t.mock.method(globalThis, 'fetch', (url: string, init: RequestInit) => {
    assert.equal(new Headers(init.headers).get('X-SwitchBoard-Csrf'), identity.csrfToken)
    assert.equal(url.includes(identity.csrfToken), false)
    calls.push(String(init.method) + ' ' + url)
    return Promise.resolve(Response.json(url.endsWith('leak-audit') ? {
      streamWatermark: cursor, clean: false, evaluatedAtUtc: '2026-01-01Z', missingEvidence: ['Routes'], findings: [],
    } : {}))
  })
  const api = createApi(identity.csrfToken)
  assert.equal((await api.runLeakAudit()).ok, true)
  await api.setRecoveryMode('Watch')
  await api.revokeAccessToken('token-id')
  await api.startEngine()
  await api.selectProxy('a /?&', 'b')
  assert.equal((await createApi('').stopEngine()).ok, false)
  assert.deepEqual(calls, [
    'POST /v1/network/leak-audit', 'PUT /v1/network/recovery/mode', 'DELETE /v1/platform/tokens/token-id',
    'POST /v1/network/engine/start', 'PUT /v1/network/routing/groups/a%20%2F%3F%26/select',
  ])
})

void test('apply and rollback return pending 202 operations and serialize only wire fields', async t => {
  const calls: unknown[] = []
  t.mock.method(globalThis, 'fetch', (url: string, init: RequestInit) => {
    calls.push([init.method, url, typeof init.body === 'string' ? JSON.parse(init.body) as unknown : null])
    return Promise.resolve(Response.json(accepted, { status: 202 }))
  })
  const api = createApi('fixture')
  const base = { expectedActiveRevision: 4, clientRequestKey: 'example' }
  const input = { ...base, canonicalSnapshotJson: '{}', summary: 'fixture' }
  const result = await api.applyNetworkConfig({ ...input,
    secretChanges: [{ ownerKind: 'Exit', ownerId: 'owner', action: 'Replace', secretPayload: 'example' }] })
  const rollback = await api.rollbackNetworkConfig({ ...base, targetRevision: 3 })
  assert.deepEqual(result, { ok: true, status: 202, data: accepted })
  assert.deepEqual(rollback, result)
  assert.deepEqual(calls, [
    ['PUT', '/v1/network/config', { ...input, secretChanges: [{ ownerKind: 'Exit', ownerId: 'owner', action: 'Replace', payloadJson: 'example' }] }],
    ['POST', '/v1/network/config/rollback', { ...base, targetRevision: 3 }],
  ])
  assert.equal(canonicalEnums.ExitProtocol.Tuic, 9)
  assert.equal(canonicalEnums.RuleKind.Match, 12)
})

void test('query parameters and probe fields match the daemon', async t => {
  const calls: unknown[] = []
  t.mock.method(globalThis, 'fetch', (url: string, init: RequestInit) => {
    calls.push([url, init.body])
    return Promise.resolve(Response.json(url.endsWith('delay') ? 32 : { streamWatermark: cursor }))
  })
  const api = createApi('fixture')
  await api.getRoutingMap('cursor:5', 25)
  await api.queryAuditLog(0, 7)
  await api.queryFsmTransitions('Engine', 10)
  await api.queryFsmTransitions('RecoveryFsm', 50, true)
  await api.getConfigOperationByKey('test#1')
  assert.deepEqual(await api.testExitDelay('Tokyo', 'https://example.test', 3000), { ok: true, status: 200, data: 32 })
  await api.getUserPreferences()
  await api.updateUserPreferences('Asia/Taipei')
  assert.deepEqual(calls, [
    ['/v1/network/routing/map?cursor=cursor%3A5&limit=25', undefined],
    ['/v1/platform/audit?afterSequence=0&limit=7', undefined],
    ['/v1/platform/transitions?machine=Engine&limit=10', undefined],
    ['/v1/platform/transitions?machine=RecoveryFsm&limit=50&changesOnly=true', undefined],
    ['/v1/network/config/operations/by-key/test%231', undefined],
    ['/v1/network/routing/delay', '{"exitName":"Tokyo","testUrl":"https://example.test","timeoutMilliseconds":3000}'],
    ['/v1/platform/preferences', undefined],
    ['/v1/platform/preferences', '{"timeZone":"Asia/Taipei"}'],
  ])
})

void test('401 invalidates the client synchronously, drops late snapshots and blocks reuse', async t => {
  let resolve!: (value: Response) => void
  const pending = new Promise<Response>(done => { resolve = done })
  let calls = 0
  let cleared = 0
  const api = createApi('fixture', {
    onUnauthorized: () => { cleared++ },
    onWatermark: () => assert.fail('stale response escaped'),
  })
  t.mock.method(globalThis, 'fetch', () => ++calls === 1 ? pending : Promise.resolve(new Response('', { status: 401 })))
  const late = api.getMachineTampering()
  const result = await api.getNetworkStatus()
  assert.equal(result.ok, false)
  assert.equal(result.error.kind, 'unauthorized')
  assert.equal(cleared, 1)
  resolve(Response.json({ streamWatermark: cursor }))
  assert.equal((await late).ok, false)
  assert.equal((await api.startEngine()).ok, false)
  assert.equal(calls, 2)
})

void test('refusals, malformed bodies and transport failures stay values', async t => {
  const responses = [
    new Response('html'), new Response(null, { status: 204 }), new Response('html', { status: 403 }),
    Response.json({ code: 'Conflict', message: 'Stale cursor' }, { status: 409 }),
    Response.json({ code: 'InvalidValue', message: 'Invalid' }, { status: 400 }),
    new Response('html', { status: 503 }),
  ]
  t.mock.method(globalThis, 'fetch', () => {
    const response = responses.shift()
    return response ? Promise.resolve(response) : Promise.reject(new Error('private detail'))
  })
  for (const kind of ['protocol', 'protocol', 'forbidden', 'conflict', 'validation', 'unavailable', 'network']) {
    const result = await createApi('fixture').getNetworkStatus()
    if (result.ok) assert.fail('unexpected success')
    assert.equal(result.error.kind, kind)
    assert.doesNotMatch(result.error.message, /html|private/)
  }
})

void test('SSE waits for handshake, accepts filtered IDs, resyncs malformed data and stops on session changes', t => {
  const source = new EventTarget()
  let closed = false
  class FakeSource {
    constructor(url: string) { assert.equal(url, '/v1/events/stream') }
    addEventListener = source.addEventListener.bind(source)
    close() { closed = true }
  }
  const original = Object.getOwnPropertyDescriptor(globalThis, 'EventSource')
  Object.defineProperty(globalThis, 'EventSource', { configurable: true, value: FakeSource })
  t.after(() => {
    if (original) Object.defineProperty(globalThis, 'EventSource', original)
    else Reflect.deleteProperty(globalThis, 'EventSource')
  })
  const states: ConnectionState[] = []
  const events: string[] = []
  const send = (kind: string, data: unknown) => source.dispatchEvent(new MessageEvent(kind, { data: JSON.stringify(data) }))
  openEventStream({
    onState: state => { states.push(state) },
    onEvent: event => { events.push(event.eventKind) },
    onSessionEnd: kind => { events.push(kind) },
  })
  send('stream.connected', { ...cursor, permission: 'Operate' })
  for (const eventKind of domainEvents) {
    send(eventKind, { ...cursor, eventKind, sequence: 21 + events.length * 2, summary: 'fixture', occurredAtUtc: '2026-01-01T00:00:00Z', payload: null })
  }
  source.dispatchEvent(new MessageEvent('network.config', { data: '{' }))
  send('resync.required', { ...cursor, reason: 'queue_overflow' })
  send('session.changed', cursor)
  send('session.revoked', cursor)
  assert.equal(closed, true)
  assert.deepEqual(events, [...domainEvents, 'session.changed'])
  assert.deepEqual(states, ['connecting', 'live', 'resync_required', 'resync_required', 'ended'])
})
