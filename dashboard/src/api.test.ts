import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { CallRecord } from './api.ts'
import { ApiError, SwitchBoardApi, UnreachableError, asOfOf, describeFailure, isForbidden, isSilence, isUnauthenticated, kindOfFailure } from './api.ts'

const Token = 'sb_0123456789abcdef0123456789abcdef_secretsecretsecretsecretsecretsecretsecret1'

interface Call {
  path: string
  init: RequestInit
}

function fake(status: number, body: unknown): { api: SwitchBoardApi; calls: Call[] } {
  const calls: Call[] = []
  const api = new SwitchBoardApi(Token, (path, init) => {
    calls.push({ path, init })
    return Promise.resolve(new Response(body === undefined ? null : JSON.stringify(body), { status }))
  })
  return { api, calls }
}

function only(calls: Call[]): Call {
  assert.equal(calls.length, 1)
  return calls[0] as Call
}

// SECURITY INVARIANT: the token travels in the Authorization header and nowhere else.
await test('the token is sent in the authorization header and nowhere else', async () => {
  const { api, calls } = fake(200, { name: 'Exit', kind: 'Selector', acceptsManualSelection: true, selected: 'tokyo', members: ['tokyo'] })

  await api.selectProxy('Exit', 'tokyo')

  const call = only(calls)
  assert.equal((call.init.headers as Record<string, string>)['Authorization'], `Bearer ${Token}`)
  assert.ok(!call.path.includes(Token))
  assert.equal(typeof call.init.body, 'string')
  assert.ok(!(call.init.body as string).includes(Token))
  assert.equal(call.init.credentials, 'omit')
  assert.equal(call.init.cache, 'no-store')
  assert.equal(call.init.redirect, 'error')
})

await test('every call goes to this origin by a relative path', async () => {
  const { api, calls } = fake(200, { groups: [], entries: [] })

  await api.listProxyGroups()
  await api.listControlAudit(20)

  assert.deepEqual(calls.map((call) => call.path), ['/v1/network/routing/proxy-groups', '/v1/platform/audit?limit=20'])
})

await test('what the network monitor knows is read with one call, and as the daemon gave it', async () => {
  const answer = { recoveryMode: 'Off', diagnosis: null, wouldFollow: null, since: null, settling: false, bursting: false, network: 'NotAsked', signals: [], recent: [] }
  const { api, calls } = fake(200, answer)

  const watch = await api.getNetworkWatch()

  const call = only(calls)
  assert.equal(call.path, '/v1/network')
  assert.equal(call.init.method, 'GET')
  assert.equal(call.init.body, undefined)
  assert.deepEqual(watch, answer)
})

await test('the recovery mode is read and set at the one address, and set by its name', async () => {
  const stored = { mode: 'Watch', changedAt: '2026-10-11T08:00:00+00:00' }
  const { api, calls } = fake(200, stored)

  const read = await api.getRecoveryMode()
  const set = await api.setRecoveryMode('Watch')

  assert.deepEqual(read, stored)
  assert.deepEqual(set, stored)
  assert.deepEqual(
    calls.map((call) => [call.init.method, call.path, call.init.body]),
    [
      ['GET', '/v1/network/recovery/mode', undefined],
      ['PUT', '/v1/network/recovery/mode', '{"mode":"Watch"}'],
    ],
  )
})

await test('a token that may not switch the recovery mode is told which permission it lacks', async () => {
  const { api } = fake(403, undefined)

  const refused = await api.setRecoveryMode('Watch').then(
    () => null,
    (error: unknown) => error,
  )

  assert.equal(describeFailure(refused, 'Administer'), 'This access token lacks the Administer permission.')
})

await test('a group name is encoded so it cannot change the path', async () => {
  const { api, calls } = fake(200, {})

  await api.selectProxy('Exit/../../admin?x=1', 'tokyo')

  const call = only(calls)
  assert.equal(call.path, '/v1/network/routing/proxy-groups/Exit%2F..%2F..%2Fadmin%3Fx%3D1/selection')
  assert.equal(call.init.method, 'PUT')
  assert.equal(call.init.body, JSON.stringify({ proxy: 'tokyo' }))
})

await test('the engine ui is opened with a lifetime only when one was chosen', async () => {
  const { api, calls } = fake(200, { engineUi: { state: 'Open', address: null, url: null, expiresAt: null }, secret: 's' })

  await api.openEngineUi(null)
  await api.openEngineUi(15)

  assert.deepEqual(calls.map((call) => call.init.body), ['{}', '{"lifetimeMinutes":15}'])
})

await test('a refusal the daemon explains keeps its status and its explanation', async () => {
  const { api } = fake(409, { title: 'The request is not allowed in the current state.', detail: "'Auto' does not take a manual selection.", status: 409 })

  const refusal = await api.selectProxy('Auto', 'tokyo').then(
    () => assert.fail('the call should have been refused'),
    (error: unknown) => error,
  )

  assert.ok(refusal instanceof ApiError)
  assert.equal(refusal.status, 409)
  assert.equal(describeFailure(refusal, 'Control'), "'Auto' does not take a manual selection.")
})

await test('a refusal without a body is described by what the token lacks', async () => {
  const forbidden = await fake(403, undefined).api.getEngine().catch((error: unknown) => error)
  const unauthenticated = await fake(401, undefined).api.getEngine().catch((error: unknown) => error)

  assert.equal(describeFailure(forbidden, 'Observe'), 'This access token lacks the Observe permission.')
  assert.equal(describeFailure(unauthenticated, 'Observe'), 'The access token was not accepted.')
  assert.equal(isUnauthenticated(unauthenticated), true)
  assert.equal(isUnauthenticated(forbidden), false)
})

await test('a daemon that does not answer is told apart from a refusal', async () => {
  const api = new SwitchBoardApi(Token, () => Promise.reject(new TypeError('fetch failed')))

  const failure = await api.getEngine().catch((error: unknown) => error)

  assert.ok(failure instanceof UnreachableError)
  assert.equal(describeFailure(failure, 'Observe'), 'The daemon did not answer. Is it running?')
})

// ---------- what is designed and not built yet: the fetch layer takes it when it comes ----------

interface Answer {
  status: number
  body?: unknown
  headers?: Record<string, string>
}

function observed(...answers: Answer[]): { api: SwitchBoardApi; calls: Call[]; records: CallRecord[] } {
  const calls: Call[] = []
  const records: CallRecord[] = []
  const queue = [...answers]
  const api = new SwitchBoardApi(
    Token,
    (path, init) => {
      calls.push({ path, init })
      const answer = queue.shift() ?? { status: 500 }
      return Promise.resolve(new Response(answer.body === undefined ? null : JSON.stringify(answer.body), { status: answer.status, headers: answer.headers ?? {} }))
    },
    (record) => records.push(record),
  )
  return { api, calls, records }
}

/** The record at a place in the list, which must be there. */
function recordAt(records: CallRecord[], index: number): CallRecord {
  const record = records[index]
  assert.ok(record !== undefined, `there is no record ${String(index)}`)
  return record
}

function refusal(status: number, body?: unknown): Promise<unknown> {
  return observed({ status, body })
    .api.getEngine()
    .then(
      () => assert.fail('the call should have been refused'),
      (error: unknown) => error,
    )
}

// A refusal is decided by its kind when the daemon names one, and by its status only when it does not. Never
// by its text.
await test('a refusal is known by the kind the daemon names, whatever its status', async () => {
  const forbidden = await refusal(403, { title: 'Forbidden', status: 403, kind: 'Forbidden', requires: 'Administer' })
  const crossOrigin = await refusal(403, { title: 'The call came from another page.', status: 403, kind: 'CrossOrigin' })
  const away = await refusal(503, { title: 'The daemon did not answer.', status: 503, kind: 'DaemonUnreachable' })
  const notSelectable = await refusal(409, { title: 'Not allowed.', detail: "'Auto' does not take a manual selection.", status: 409, kind: 'ProxyGroupNotSelectable' })

  assert.equal(kindOfFailure(forbidden), 'Forbidden')
  assert.equal(kindOfFailure(crossOrigin), 'CrossOrigin')
  assert.equal(kindOfFailure(away), 'DaemonUnreachable')
  assert.equal(kindOfFailure(notSelectable), 'ProxyGroupNotSelectable')
  assert.equal(describeFailure(notSelectable, 'Control'), "'Auto' does not take a manual selection.")
})

// The gateway's own 403, for a call from another page, must never read as "lacks the permission".
await test('the gateway\u2019s own refusal is not taken for a missing permission', async () => {
  const crossOrigin = await refusal(403, { title: 'The call came from another page.', status: 403, kind: 'CrossOrigin' })

  assert.equal(isForbidden(crossOrigin), false)
  assert.doesNotMatch(describeFailure(crossOrigin, 'Observe'), /lacks/)
  assert.match(describeFailure(crossOrigin, 'Observe'), /web gateway refused/)
})

await test('a refusal that names the permission it requires is told with that permission', async () => {
  const forbidden = await refusal(403, { title: 'Forbidden', status: 403, kind: 'Forbidden', requires: 'Administer' })

  assert.equal(isForbidden(forbidden), true)
  assert.equal(describeFailure(forbidden, 'Observe'), 'This access token lacks the Administer permission.')
})

await test('a daemon that names no kinds yet is read by its status', async () => {
  const kinds = await Promise.all([400, 401, 403, 404, 409, 502, 503, 504, 500].map(async (status) => kindOfFailure(await refusal(status))))

  assert.deepEqual(kinds, ['InvalidValue', 'Unauthenticated', 'Forbidden', 'NotFound', 'HTTP 409', 'DaemonUnreachable', 'EngineUnavailable', 'DaemonUnreachable', 'HTTP 500'])
})

// A token that is not accepted ends the session, whichever way the daemon says so.
await test('a token that is not accepted is known by kind and by status alike', async () => {
  assert.equal(isUnauthenticated(await refusal(401)), true)
  assert.equal(isUnauthenticated(await refusal(401, { title: 'Not authenticated.', status: 401, kind: 'Unauthenticated' })), true)
  assert.equal(isUnauthenticated(await refusal(403, { title: 'Forbidden', status: 403, kind: 'Forbidden' })), false)
  assert.equal(isUnauthenticated(new UnreachableError()), false)
})

await test('the gateway answering without the daemon is silence, and is told apart from a refusal', async () => {
  const gateway = await refusal(502, { title: 'The daemon did not answer.', status: 502 })

  assert.equal(isSilence(gateway), true)
  assert.equal(isSilence(new UnreachableError()), true)
  assert.equal(isSilence(await refusal(503, { title: 'The engine is unavailable.', status: 503 })), false)
  assert.equal(kindOfFailure(new UnreachableError()), 'NoAnswer')
})

await test('what is wrong with each field of an invalid request is kept, in either shape it comes in', async () => {
  const listed = await refusal(400, { title: 'One or more validation errors occurred.', status: 400, errors: [{ name: 'mode', reason: 'The mode must be one of: Off, Watch.' }] })
  const keyed = await refusal(400, { title: 'Invalid.', status: 400, kind: 'ValidationFailed', errors: { lifetimeMinutes: ['Must be between 1 and 480.'] } })

  assert.ok(listed instanceof ApiError)
  assert.deepEqual(listed.fields, ['mode: The mode must be one of: Off, Watch.'])
  assert.equal(describeFailure(listed, 'Administer'), 'mode: The mode must be one of: Off, Watch.')
  assert.ok(keyed instanceof ApiError)
  assert.deepEqual(keyed.fields, ['lifetimeMinutes: Must be between 1 and 480.'])
  assert.equal(kindOfFailure(keyed), 'ValidationFailed')
})

await test('an answer that cannot be read is a failure, and is said as one', async () => {
  const api = new SwitchBoardApi(Token, () => Promise.resolve(new Response('<html>not the daemon</html>', { status: 200 })))

  const failure = await api.getEngine().catch((error: unknown) => error)

  assert.ok(failure instanceof ApiError)
  assert.equal(kindOfFailure(failure), 'UnreadableAnswer')
})

await test('the trace id of an answer is read from its header, and from a problem document when there is no header', async () => {
  const { api, records } = observed(
    { status: 200, body: { mode: 'Off', changedAt: null }, headers: { 'Trace-Id': '4bf92f3577b34da6a3ce929d0e0e4736' } },
    { status: 409, body: { title: 'Not allowed.', status: 409, traceId: '00-aaaa-bbbb-00' } },
    { status: 200, body: { mode: 'Off', changedAt: null } },
  )

  await api.getRecoveryMode()
  const refused = await api.selectProxy('Auto', 'tokyo').catch((error: unknown) => error)
  await api.getRecoveryMode()

  assert.deepEqual(records.map((record) => record.traceId), ['4bf92f3577b34da6a3ce929d0e0e4736', '00-aaaa-bbbb-00', null])
  assert.ok(refused instanceof ApiError)
  assert.equal(refused.traceId, '00-aaaa-bbbb-00')
})

await test('the instant an answer was true is read from the answer itself, when it carries one', async () => {
  const { api, records } = observed({ status: 200, body: { mode: 'Watch', changedAt: null, asOf: '2026-10-11T06:52:07Z' } }, { status: 200, body: { groups: [] } })

  await api.getRecoveryMode()
  await api.listProxyGroups()

  assert.deepEqual(records.map((record) => record.asOf), ['2026-10-11T06:52:07Z', null])
  assert.equal(asOfOf({ asOf: 7 }), null)
  assert.equal(asOfOf([]), null)
  assert.equal(asOfOf(null), null)
})

await test('every call leaves a record of its route, its path, its status, and its answer', async () => {
  const { api, records } = observed({ status: 200, body: { name: 'A/B', kind: 'Selector', acceptsManualSelection: true, selected: 'tokyo', members: ['tokyo'] } }, { status: 403 })

  await api.selectProxy('A/B', 'tokyo')
  await api.listControlAudit(50).catch(() => null)

  const selection = recordAt(records, 0)
  const audit = recordAt(records, 1)
  assert.equal(selection.method, 'PUT')
  assert.equal(selection.route, '/v1/network/routing/proxy-groups/{groupName}/selection')
  assert.equal(selection.path, '/v1/network/routing/proxy-groups/A%2FB/selection')
  assert.equal(selection.status, 200)
  assert.deepEqual(selection.body, { name: 'A/B', kind: 'Selector', acceptsManualSelection: true, selected: 'tokyo', members: ['tokyo'] })
  assert.equal(audit.route, '/v1/platform/audit')
  assert.equal(audit.path, '/v1/platform/audit?limit=50')
  assert.equal(audit.status, 403)
  assert.ok(selection.durationMs >= 0)
})

await test('a call that nothing answered leaves a record that says so', async () => {
  const records: CallRecord[] = []
  const api = new SwitchBoardApi(Token, () => Promise.reject(new TypeError('fetch failed')), (record) => records.push(record))

  await api.getEngine().catch(() => null)

  assert.equal(records.length, 1)
  assert.equal(recordAt(records, 0).status, null)
  assert.equal(recordAt(records, 0).body, null)
})

// SECURITY INVARIANT: what is kept of a call never holds the token.
await test('no record of a call holds the token, whatever was called and however it ended', async () => {
  const { api, records } = observed({ status: 200, body: { groups: [] } }, { status: 401 }, { status: 200, body: { mode: 'Watch', changedAt: null } }, { status: 404 })

  await api.listProxyGroups()
  await api.getEngine().catch(() => null)
  await api.setRecoveryMode('Watch')
  await api.getSession()

  assert.equal(records.length, 4)
  assert.ok(!JSON.stringify(records).includes(Token))
  assert.ok(!JSON.stringify(records).includes('secretsecret'))
  assert.ok(!JSON.stringify(records).toLowerCase().includes('bearer'))
})

// SECURITY INVARIANT: the engine UI's secret is handed to whoever asked and kept nowhere else. The raw view of
// a panel shows what was kept of a call, so the answer that carries the secret is never kept.
await test('the answer that carries the engine ui\u2019s secret is never kept, though the secret reaches whoever asked', async () => {
  const secret = 'engine-ui-secret-9f3c'
  const { api, records } = observed({ status: 200, body: { engineUi: { state: 'Open', address: '127.0.0.1:9091', url: 'http://127.0.0.1:9091/ui', expiresAt: '2026-10-11T07:22:07Z' }, secret } })

  const grant = await api.openEngineUi(30)

  assert.equal(grant.secret, secret)
  assert.equal(records.length, 1)
  assert.equal(recordAt(records, 0).withheld, true)
  assert.equal(recordAt(records, 0).body, null)
  assert.ok(!JSON.stringify(records).includes(secret))
})

await test('a refusal to open the engine ui is recorded by its status and its kind, and nothing of its body is kept', async () => {
  const { api, records } = observed({ status: 403, body: { title: 'Forbidden', status: 403, kind: 'Forbidden', requires: 'Administer' } })

  await api.openEngineUi(null).catch(() => null)

  assert.equal(recordAt(records, 0).status, 403)
  assert.equal(recordAt(records, 0).kind, 'Forbidden')
  assert.equal(recordAt(records, 0).body, null)
  assert.equal(recordAt(records, 0).withheld, false)
})

// The session's route is designed and not built. A daemon without it answers 404, and the dashboard then goes
// by what it can tell for itself; that is not a failure.
await test('a daemon that has no session route answers 404, and that is no session, not a failure', async () => {
  const { api, calls, records } = observed({ status: 404, body: { title: 'Not Found', status: 404 } })

  const session = await api.getSession()

  assert.equal(session, null)
  assert.equal(only(calls).path, '/v1/platform/access/session')
  assert.equal(only(calls).init.method, 'GET')
  assert.equal(recordAt(records, 0).status, 404)
})

await test('a daemon that has the session route is believed: id, name, permissions by name, issued, expires', async () => {
  const { api } = observed({
    status: 200,
    body: { tokenId: '01234567-89AB-cdef-0123-456789abcdef', name: 'laptop-dash', permissions: ['Observe', 'Control'], issuedAt: '2026-10-01T00:00:00+00:00', expiresAt: null },
  })

  assert.deepEqual(await api.getSession(), {
    tokenId: '0123456789abcdef0123456789abcdef',
    name: 'laptop-dash',
    permissions: ['Observe', 'Control'],
    issuedAt: '2026-10-01T00:00:00+00:00',
    expiresAt: null,
  })
})

// Permissions are designed as an array of names. A flags value written as text is what the daemon would give
// before that, and is read the same; anything else is no permission at all.
await test('the session\u2019s permissions are read from names, however they are listed, and never guessed', async () => {
  const flags = await observed({ status: 200, body: { id: 'abc', name: 'x', permissions: 'Observe, Administer' } }).api.getSession()
  const none = await observed({ status: 200, body: { id: 'abc', name: 'x', permissions: 'None' } }).api.getSession()
  const odd = await observed({ status: 200, body: { permissions: [7, 'Observe', null] } }).api.getSession()
  const empty = await observed({ status: 200, body: [] }).api.getSession()

  assert.deepEqual(flags?.permissions, ['Observe', 'Administer'])
  assert.deepEqual(none?.permissions, [])
  assert.deepEqual(odd?.permissions, ['Observe'])
  assert.deepEqual(empty, { tokenId: null, name: null, permissions: [], issuedAt: null, expiresAt: null })
})

await test('a session route that refuses the token ends the session like any other', async () => {
  const refused = await observed({ status: 401 })
    .api.getSession()
    .catch((error: unknown) => error)

  assert.equal(isUnauthenticated(refused), true)
})

// An answer that parses and is not what was asked for is refused where it is met. A page that read it anyway
// would fail somewhere else, and take the dashboard with it.
await test('an answer that is not what was asked for is refused as unreadable, and never handed to a page', async () => {
  const wrong: [string, (api: SwitchBoardApi) => Promise<unknown>, unknown][] = [
    ['groups as a bare list', (api) => api.listProxyGroups(), [{ name: 'Exit', members: [] }]],
    ['groups without members', (api) => api.listProxyGroups(), { groups: [{ name: 'Exit' }] }],
    ['an audit trail with no entries', (api) => api.readControlAudit(50), { dropped: 0 }],
    ['a watch with no signals', (api) => api.getNetworkWatch(), { recoveryMode: 'Watch', recent: [] }],
    ['an engine with no controller', (api) => api.getEngine(), { version: 'v1', tunnel: {}, inbound: {} }],
    ['a mode that is a word alone', (api) => api.getRecoveryMode(), 'Watch'],
    ['nothing at all', (api) => api.getEngineUi(), null],
  ]

  for (const [what, read, body] of wrong) {
    const { api } = fake(200, body)
    const refused = await read(api).then(
      () => null,
      (error: unknown) => error,
    )
    assert.ok(refused instanceof ApiError, what)
    assert.equal(kindOfFailure(refused), 'UnreadableAnswer', what)
  }
})

// ---------- this Mac's posture, and the leak audit ----------

// Every value is made up, in the shapes the daemon gives.
const Sip = { protection: 'SystemIntegrityProtection', name: 'System integrity protection', sense: 'OnProtects', state: 'On', standing: 'Protected', source: 'made-up:kernel', readAt: '2026-10-11T06:45:00Z', detail: 'A made-up answer.', notReadBecause: null, version: null, members: null, memberNames: null, verified: true, verifiedOn: 'macOS 0.0 made up' }
const Administrators = { ...Sip, protection: 'Administrators', name: 'Administrators', sense: 'NotASwitch', state: 'Members', standing: 'NotJudged', source: 'made-up:group', members: 3 }
const LeakAuditAnswer = {
  engineVersion: 'v0.0.0-made-up',
  findings: [{ kind: 'TunnelOff', check: 'Tunnel', severity: 'Now', seen: 'The tunnel is off.', engineSays: 'tun.enable: false', means: 'This Mac’s traffic does not enter the engine.' }],
  inOrder: [{ check: 'RoutingMode', seen: 'The routing mode is Rule.', engineSays: 'mode: rule' }],
  cannotBeTold: [{ check: 'Dns', reason: 'OnlyInConfiguration', because: 'Only the engine’s configuration shows it.', engineSays: '' }],
}

await test('this Mac’s posture is read with one call to its own route, with the instant it was true', async () => {
  const answer = { asOf: '2026-10-11T06:45:00Z', protections: [Sip, { ...Administrators, memberNames: ['made-up-one', 'made-up-two', 'made-up-three'] }] }
  const { api, calls, records } = observed({ status: 200, body: answer })

  const posture = await api.getPosture()

  const call = only(calls)
  assert.equal(call.path, '/v1/machine/posture')
  assert.equal(call.init.method, 'GET')
  assert.equal(call.init.body, undefined)
  assert.deepEqual(posture, answer)
  assert.equal(recordAt(records, 0).route, '/v1/machine/posture')
  assert.equal(recordAt(records, 0).asOf, '2026-10-11T06:45:00Z')
})

// SECURITY INVARIANT (the daemon's): the names are given only to a session that also holds Administer. What
// the answer does not hold is null here: the count is kept as it came, and no name is made from anything.
await test('what posture gives only sometimes is null when it is not given, and nothing is put in its place', async () => {
  const bare = { protection: 'Administrators', name: 'Administrators', sense: 'NotASwitch', state: 'Members', standing: 'NotJudged', source: 'made-up:group', readAt: '2026-10-11T06:45:00Z', detail: 'Three accounts.', members: 3 }
  const { api } = fake(200, { asOf: '2026-10-11T06:45:00Z', protections: [Administrators, bare] })

  const posture = await api.getPosture()

  assert.deepEqual(posture.protections.map((reading) => [reading.members, reading.memberNames, reading.version, reading.notReadBecause]), [
    [3, null, null, null],
    [3, null, null, null],
  ])

  // A reading that does not say it was verified is taken as not verified, and never the other way.
  assert.deepEqual(posture.protections.map((reading) => [reading.verified, reading.verifiedOn]), [
    [true, 'macOS 0.0 made up'],
    [false, null],
  ])
})

await test('the leak audit is read with one call to its own route, as the daemon gave it', async () => {
  const { api, calls, records } = observed({ status: 200, body: LeakAuditAnswer })

  const audit = await api.getLeakAudit()

  const call = only(calls)
  assert.equal(call.path, '/v1/network/leaks')
  assert.equal(call.init.method, 'GET')
  assert.equal(call.init.body, undefined)
  assert.deepEqual(audit, LeakAuditAnswer)
  assert.equal(recordAt(records, 0).route, '/v1/network/leaks')

  // The leak audit carries no instant of its own: the record has none, and none is made up for it.
  assert.equal(recordAt(records, 0).asOf, null)
})

// An engine that does not answer is 503, as on the engine's own route: a refusal, and never an empty audit.
await test('an engine that does not answer the leak audit is a refusal by its kind', async () => {
  const named = await observed({ status: 503, body: { title: 'The engine is unavailable.', status: 503, kind: 'EngineUnavailable' } })
    .api.getLeakAudit()
    .catch((error: unknown) => error)
  const bare = await observed({ status: 503 })
    .api.getLeakAudit()
    .catch((error: unknown) => error)
  const forbidden = await observed({ status: 403 })
    .api.getLeakAudit()
    .catch((error: unknown) => error)

  assert.ok(named instanceof ApiError)
  assert.equal(kindOfFailure(named), 'EngineUnavailable')
  assert.equal(kindOfFailure(bare), 'EngineUnavailable')
  assert.equal(isSilence(named), false)
  assert.equal(describeFailure(forbidden, 'Observe'), 'This access token lacks the Observe permission.')
})

// A page draws every part of these answers. One part of another kind would take the page down while it is
// drawn, so it is refused here, where it is met, and the page says what it met.
await test('posture or a leak audit that is not what was asked for is refused as unreadable, part by part', async () => {
  const posture = (protections: unknown, asOf: unknown = '2026-10-11T06:45:00Z'): unknown => ({ asOf, protections })
  const wrong: [string, (api: SwitchBoardApi) => Promise<unknown>, unknown][] = [
    ['posture as a bare list', (api) => api.getPosture(), [Sip]],
    ['posture with no protections', (api) => api.getPosture(), { asOf: '2026-10-11T06:45:00Z' }],
    ['posture with no instant', (api) => api.getPosture(), { protections: [Sip] }],
    ['posture whose instant is a number', (api) => api.getPosture(), posture([Sip], 1760165100)],
    ['a reading that is a word', (api) => api.getPosture(), posture(['On'])],
    ['a reading with no standing', (api) => api.getPosture(), posture([{ ...Sip, standing: undefined }])],
    ['a reading whose verified is a word', (api) => api.getPosture(), posture([{ ...Sip, verified: 'yes' }])],
    ['a reading whose name is a list', (api) => api.getPosture(), posture([{ ...Sip, name: ['System', 'integrity'] }])],
    ['a reading whose state is a number', (api) => api.getPosture(), posture([{ ...Sip, state: 1 }])],
    ['a reading whose detail is an object', (api) => api.getPosture(), posture([{ ...Sip, detail: { text: 'x' } }])],
    ['a reading whose reason is a number', (api) => api.getPosture(), posture([{ ...Sip, notReadBecause: 2 }])],
    ['a version that is a number', (api) => api.getPosture(), posture([{ ...Sip, version: 5300 }])],
    ['members as a word', (api) => api.getPosture(), posture([{ ...Administrators, members: 'three' }])],
    ['member names as one word', (api) => api.getPosture(), posture([{ ...Administrators, memberNames: 'made-up-one' }])],
    ['member names that are not names', (api) => api.getPosture(), posture([{ ...Administrators, memberNames: ['made-up-one', { name: 'made-up-two' }] }])],
    ['a leak audit as a bare list', (api) => api.getLeakAudit(), [LeakAuditAnswer]],
    ['a leak audit with no version', (api) => api.getLeakAudit(), { ...LeakAuditAnswer, engineVersion: undefined }],
    ['a leak audit with two parts', (api) => api.getLeakAudit(), { engineVersion: 'v0', findings: [], inOrder: [] }],
    ['a leak audit whose findings are a count', (api) => api.getLeakAudit(), { ...LeakAuditAnswer, findings: 0 }],
    ['a finding with no severity', (api) => api.getLeakAudit(), { ...LeakAuditAnswer, findings: [{ ...LeakAuditAnswer.findings[0], severity: undefined }] }],
    ['a finding whose engine’s words are an object', (api) => api.getLeakAudit(), { ...LeakAuditAnswer, findings: [{ ...LeakAuditAnswer.findings[0], engineSays: { tun: false } }] }],
    ['a finding with no meaning', (api) => api.getLeakAudit(), { ...LeakAuditAnswer, findings: [{ ...LeakAuditAnswer.findings[0], means: null }] }],
    ['a check in order that is a word', (api) => api.getLeakAudit(), { ...LeakAuditAnswer, inOrder: ['RoutingMode'] }],
    ['a check in order whose seen is a list', (api) => api.getLeakAudit(), { ...LeakAuditAnswer, inOrder: [{ ...LeakAuditAnswer.inOrder[0], seen: ['x'] }] }],
    ['a check that cannot be told with no reason', (api) => api.getLeakAudit(), { ...LeakAuditAnswer, cannotBeTold: [{ check: 'Dns', because: 'x', engineSays: '' }] }],
    ['a check that cannot be told whose because is a number', (api) => api.getLeakAudit(), { ...LeakAuditAnswer, cannotBeTold: [{ ...LeakAuditAnswer.cannotBeTold[0], because: 7 }] }],
    ['nothing at all', (api) => api.getLeakAudit(), null],
  ]

  for (const [what, read, body] of wrong) {
    const { api } = fake(200, body)
    const refused = await read(api).then(
      () => null,
      (error: unknown) => error,
    )
    assert.ok(refused instanceof ApiError, what)
    assert.equal(kindOfFailure(refused), 'UnreadableAnswer', what)
  }

  // And the same answers, whole, are read: a name the dashboard does not know is not a wrong shape.
  const newer = { asOf: '2026-10-11T06:45:00Z', protections: [{ ...Sip, protection: 'SomethingNew', standing: 'Hardened', notReadBecause: 'MovedByApple' }] }
  assert.deepEqual(await fake(200, newer).api.getPosture(), newer)
  assert.deepEqual(await fake(200, { asOf: '2026-10-11T06:45:00Z', protections: [] }).api.getPosture(), { asOf: '2026-10-11T06:45:00Z', protections: [] })
  assert.deepEqual(await fake(200, { engineVersion: 'unknown', findings: [], inOrder: [], cannotBeTold: [] }).api.getLeakAudit(), { engineVersion: 'unknown', findings: [], inOrder: [], cannotBeTold: [] })
})

// ---------- this Mac's routes ----------

// Every value is made up, in the shapes the daemon gives: addresses from the documentation ranges, and hardware
// addresses that begin 02:00:00.
const AroundRoute = { destination: '203.0.113.0', prefixLength: 24, interface: 'en0', gateway: '192.0.2.1' }
const GatewayMoved = { address: '192.0.2.1', hardwareAddress: '02:00:00:00:00:99', hardwareAddressBefore: '02:00:00:00:00:01' }
const RoutesAnswer = {
  asOf: '2026-10-11T06:52:00Z',
  verified: true,
  verifiedOn: 'macOS 0.0 made up',
  findings: [
    { check: 'AroundTunnel', severity: 'Now', seen: 'One route leaves by another interface.', means: 'Traffic to it never enters the tunnel.', routes: [AroundRoute, { destination: '198.51.100.0', prefixLength: 24, interface: 'en0', gateway: null }], routesNotListed: 0, gateway: null },
    { check: 'Gateway', severity: 'Now', seen: 'The gateway answers at another hardware address.', means: 'It may be another machine.', routes: [], routesNotListed: 0, gateway: GatewayMoved },
  ],
  inOrder: [{ check: 'TunnelHoldsDefault', seen: 'The route for everything leaves by the tunnel’s device.' }],
  cannotBeTold: [{ check: 'PushedByNetwork', reason: 'Refused', because: 'The lease of the primary link was not read.' }],
  gateway: { address: '192.0.2.1', interface: 'en0', range: '192.0.2.0/24', hardwareAddress: '02:00:00:00:00:99', hardwareAddressFirstSeen: '02:00:00:00:00:01', firstSeenAt: '2026-10-11T06:31:44Z', hardwareAddressSource: 'KernelNeighbourEntry' },
  changes: [
    { at: '2026-10-11T06:52:00Z', kind: 'FindingAppeared', check: 'AroundTunnel', route: AroundRoute, gateway: null },
    { at: '2026-10-11T06:52:00Z', kind: 'GatewayChanged', check: 'Gateway', route: null, gateway: GatewayMoved },
  ],
}

/** Before the first reading, as the daemon answers then. */
const NotReadYetAnswer = { asOf: null, verified: null, verifiedOn: 'macOS 0.0 made up', findings: [], inOrder: [], cannotBeTold: [{ check: 'Gateway', reason: 'NotReadYet', because: 'Not read yet.' }], gateway: null, changes: [] }

await test('this Mac’s routes are read with one call to their own route, with the instant they were true', async () => {
  const { api, calls, records } = observed({ status: 200, body: RoutesAnswer })

  const routes = await api.getRoutes()

  const call = only(calls)
  assert.equal(call.path, '/v1/network/routes')
  assert.equal(call.init.method, 'GET')
  assert.equal(call.init.body, undefined)
  assert.deepEqual(routes, RoutesAnswer)
  assert.equal(recordAt(records, 0).route, '/v1/network/routes')
  assert.equal(recordAt(records, 0).asOf, '2026-10-11T06:52:00Z')

  // Before the first reading the answer has no instant, and none is made up for it.
  const before = observed({ status: 200, body: NotReadYetAnswer })
  assert.deepEqual(await before.api.getRoutes(), NotReadYetAnswer)
  assert.equal(recordAt(before.records, 0).asOf, null)
})

// Only the daemon's own yes is verified. What an answer leaves out is null, and null is never taken for yes.
await test('what the routes’ answer leaves out is null, and an answer that does not say it was verified is not taken to be', async () => {
  const bare = {
    verifiedOn: 'macOS 0.0 made up',
    findings: [{ check: 'PushedByNetwork', severity: 'WorthKnowing', seen: 'The lease carries a route.', means: 'It is worth knowing.', routes: [{ destination: '2001:db8:40::', prefixLength: 48 }], routesNotListed: 3 }],
    inOrder: [{ check: 'OwnRange', seen: 'In order.' }],
    cannotBeTold: [],
    gateway: { address: '192.0.2.1', interface: 'en0' },
    changes: [{ at: '2026-10-11T06:52:00Z', kind: 'FindingAppeared', check: 'PushedByNetwork' }],
  }

  const routes = await fake(200, bare).api.getRoutes()

  assert.deepEqual([routes.asOf, routes.verified], [null, null])
  const [found] = routes.findings
  assert.ok(found !== undefined)
  assert.deepEqual(found.routes, [{ destination: '2001:db8:40::', prefixLength: 48, interface: null, gateway: null }])
  assert.deepEqual([found.routesNotListed, found.gateway], [3, null])
  assert.deepEqual(routes.gateway, { address: '192.0.2.1', interface: 'en0', range: null, hardwareAddress: null, hardwareAddressFirstSeen: null, firstSeenAt: null, hardwareAddressSource: null })
  assert.deepEqual(routes.changes, [{ at: '2026-10-11T06:52:00Z', kind: 'FindingAppeared', check: 'PushedByNetwork', route: null, gateway: null }])
  assert.deepEqual((await fake(200, { ...RoutesAnswer, verified: false }).api.getRoutes()).verified, false)
})

await test('the routes’ route refuses a session that may not observe, by its kind', async () => {
  const forbidden = await observed({ status: 403 })
    .api.getRoutes()
    .catch((error: unknown) => error)
  const unauthenticated = await observed({ status: 401 })
    .api.getRoutes()
    .catch((error: unknown) => error)

  assert.equal(isForbidden(forbidden), true)
  assert.equal(describeFailure(forbidden, 'Observe'), 'This access token lacks the Observe permission.')
  assert.equal(isUnauthenticated(unauthenticated), true)
})

// A page draws every part of this answer, and part of it came from the network this Mac is on. One part of
// another kind is refused here, where it is met, and the page says what it met.
await test('routes that are not what was asked for are refused as unreadable, part by part', async () => {
  const finding = RoutesAnswer.findings[0]
  const wrong: [string, unknown][] = [
    ['a bare list', [RoutesAnswer]],
    ['nothing at all', null],
    ['an instant that is a number', { ...RoutesAnswer, asOf: 1760165520 }],
    ['verified as a word', { ...RoutesAnswer, verified: 'yes' }],
    ['no word on which versions', { ...RoutesAnswer, verifiedOn: undefined }],
    ['two parts', { ...RoutesAnswer, cannotBeTold: undefined }],
    ['findings as a count', { ...RoutesAnswer, findings: 2 }],
    ['a finding with no severity', { ...RoutesAnswer, findings: [{ ...finding, severity: undefined }] }],
    ['a finding with no meaning', { ...RoutesAnswer, findings: [{ ...finding, means: null }] }],
    ['a finding whose routes are a word', { ...RoutesAnswer, findings: [{ ...finding, routes: '203.0.113.0/24' }] }],
    ['a route that is a word', { ...RoutesAnswer, findings: [{ ...finding, routes: ['203.0.113.0/24'] }] }],
    ['a route whose prefix length is a word', { ...RoutesAnswer, findings: [{ ...finding, routes: [{ ...AroundRoute, prefixLength: '24' }] }] }],
    ['a route whose interface is an object', { ...RoutesAnswer, findings: [{ ...finding, routes: [{ ...AroundRoute, interface: { name: 'en0' } }] }] }],
    ['a route whose gateway is a list', { ...RoutesAnswer, findings: [{ ...finding, routes: [{ ...AroundRoute, gateway: ['192.0.2.1'] }] }] }],
    ['a finding that does not say how many routes are not listed', { ...RoutesAnswer, findings: [{ ...finding, routesNotListed: undefined }] }],
    ['a finding whose gateway is a word', { ...RoutesAnswer, findings: [{ ...finding, gateway: '192.0.2.1' }] }],
    ['a finding whose gateway has no hardware address', { ...RoutesAnswer, findings: [{ ...finding, gateway: { address: '192.0.2.1' } }] }],
    ['a check in order that is a word', { ...RoutesAnswer, inOrder: ['OwnRange'] }],
    ['a check that cannot be told with no reason', { ...RoutesAnswer, cannotBeTold: [{ check: 'Gateway', because: 'x' }] }],
    ['a check that cannot be told whose because is a number', { ...RoutesAnswer, cannotBeTold: [{ check: 'Gateway', reason: 'Failed', because: 7 }] }],
    ['a gateway that is a word', { ...RoutesAnswer, gateway: '192.0.2.1' }],
    ['a gateway with no interface', { ...RoutesAnswer, gateway: { ...RoutesAnswer.gateway, interface: undefined } }],
    ['a gateway whose hardware address is a list', { ...RoutesAnswer, gateway: { ...RoutesAnswer.gateway, hardwareAddress: [2, 0, 0, 0, 0, 1] } }],
    ['a gateway whose source is a number', { ...RoutesAnswer, gateway: { ...RoutesAnswer.gateway, hardwareAddressSource: 2 } }],
    ['changes as a count', { ...RoutesAnswer, changes: 0 }],
    ['a change with no instant', { ...RoutesAnswer, changes: [{ kind: 'FindingWent', check: 'OwnRange', route: null, gateway: null }] }],
    ['a change whose route is a word', { ...RoutesAnswer, changes: [{ ...RoutesAnswer.changes[0], route: '203.0.113.0/24' }] }],
  ]

  for (const [what, body] of wrong) {
    const refused = await fake(200, body)
      .api.getRoutes()
      .then(
        () => null,
        (error: unknown) => error,
      )
    assert.ok(refused instanceof ApiError, what)
    assert.equal(kindOfFailure(refused), 'UnreadableAnswer', what)
  }

  // A name the dashboard does not know is not a wrong shape: the sets are the daemon's, and they grow.
  const newer = { ...RoutesAnswer, findings: [{ ...finding, check: 'Dns', severity: 'Later' }], cannotBeTold: [{ check: 'Quic', reason: 'Hidden', because: 'x' }], gateway: { ...RoutesAnswer.gateway, hardwareAddressSource: 'Guessed' }, changes: [{ ...RoutesAnswer.changes[0], kind: 'RouteMoved' }] }
  assert.deepEqual(await fake(200, newer).api.getRoutes(), newer)
})

await test('the audit trail is read with what the daemon says it has dropped', async () => {
  const { api } = fake(200, { entries: [], dropped: 1240, oldestKeptAt: '2026-10-09T06:00:00Z' })
  const before = fake(200, { entries: [] })

  assert.deepEqual(await api.readControlAudit(50), { entries: [], dropped: 1240, oldestKeptAt: '2026-10-09T06:00:00Z', integrity: null })

  // A daemon from before the trail had a window says nothing of it.
  assert.deepEqual(await before.api.readControlAudit(50), { entries: [], dropped: 0, oldestKeptAt: null, integrity: null })

  // What it says of the trail's links is read as input: what has the shape is taken, and nothing else is.
  const linked = fake(200, { entries: [], integrity: { intact: false, asOf: '2026-10-11T08:00:00Z', entriesChecked: 12, firstBreak: { sequence: 9, kind: 'Removed' } } })
  const odd = fake(200, { entries: [], integrity: { intact: 'yes', firstBreak: 3 } })
  assert.deepEqual((await linked.api.readControlAudit(50)).integrity, { intact: false, asOf: '2026-10-11T08:00:00Z', entriesChecked: 12, firstBreak: { sequence: 9, kind: 'Removed' } })
  assert.equal((await odd.api.readControlAudit(50)).integrity, null)
})
