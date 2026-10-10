import assert from 'node:assert/strict'
import { test } from 'node:test'
import { ApiError, SwitchBoardApi, UnreachableError, describeFailure, isUnauthenticated } from './api.ts'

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

  assert.deepEqual(calls.map((call) => call.path), ['/v1/routing/proxy-groups', '/v1/admin/control-audit?limit=20'])
})

await test('a group name is encoded so it cannot change the path', async () => {
  const { api, calls } = fake(200, {})

  await api.selectProxy('Exit/../../admin?x=1', 'tokyo')

  const call = only(calls)
  assert.equal(call.path, '/v1/routing/proxy-groups/Exit%2F..%2F..%2Fadmin%3Fx%3D1/selection')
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
