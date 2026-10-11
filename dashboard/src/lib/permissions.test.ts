import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AccessSession, CallRecord } from '../api.ts'
import { Routes } from '../api.ts'
import { CallLog } from './calls.ts'
import { Demands, Permissions, grantsFromCalls, isConfirmed, isStruck, looksLikeToken, sameToken, shortId, tokenIdOf, viewSession, whatItAllows } from './permissions.ts'

const Id = '0123456789abcdef0123456789abcdef'
const Secret = 'secretsecretsecretsecretsecretsecretsecret1'
const Token = `sb_${Id}_${Secret}`

function calls(...made: [method: string, route: string, status: number | null, kind?: string][]): ReadonlyMap<string, CallRecord> {
  const log = new CallLog()
  made.forEach(([method, route, status, kind], index) => {
    log.record({ method, route, path: route, askedAt: index, durationMs: 1, status, kind: kind ?? null, title: null, traceId: null, asOf: null, body: null, withheld: false })
  })
  return log.read()
}

// SECURITY INVARIANT: the secret part of a token is never shown, kept, or returned.
await test('the id is read from the token’s own shape, and nothing of the secret comes with it', () => {
  assert.equal(tokenIdOf(Token), Id)
  assert.ok(!JSON.stringify(viewSession(Token, null, calls())).includes(Secret))
  assert.ok(!JSON.stringify(viewSession(Token, null, calls())).includes(Secret.slice(0, 8)))
})

await test('text that is not a token has no id, and is not taken for one', () => {
  for (const not of ['', 'sb_', `sb_${Id}`, `sb_${Id}_short`, `sb_${Id.toUpperCase()}_${Secret}`, `xx_${Id}_${Secret}`, `sb_${Id}_${Secret} `, `sb_${Id.slice(1)}_${Secret}x`]) {
    assert.equal(tokenIdOf(not), null, not)
    assert.equal(looksLikeToken(not), false, not)
  }

  assert.equal(looksLikeToken(Token), true)
})

await test('every call the dashboard makes demands exactly one permission, and each permission says what it allows', () => {
  assert.equal(new Set(Demands.map((demand) => `${demand.method} ${demand.route}`)).size, Demands.length)
  assert.ok(Demands.every((demand) => Permissions.includes(demand.needs)))
  assert.ok(Demands.filter((demand) => demand.method !== 'GET').every((demand) => demand.needs !== 'Observe'))
  assert.deepEqual(Demands.filter((demand) => demand.needs === 'Control').map((demand) => demand.route), [Routes.selection])
  assert.ok(Permissions.every((permission) => whatItAllows(permission).length > 0))
})

// Posture and the leak audit are read with Observe, each from its own page. A session without it is refused
// there as on every other page, and what it was refused is what makes the permission known.
await test('this Mac’s posture and the leak audit each demand Observe, from their own pages', () => {
  const posture = Demands.find((demand) => demand.route === Routes.posture)
  const leaks = Demands.find((demand) => demand.route === Routes.leaks)

  assert.deepEqual([posture?.method, posture?.needs, posture?.page], ['GET', 'Observe', 'machine/posture'])
  assert.deepEqual([leaks?.method, leaks?.needs, leaks?.page], ['GET', 'Observe', 'network/leaks'])
  assert.equal(grantsFromCalls(calls(['GET', Routes.posture, 403])).Observe.grant, 'lacking')
  assert.equal(grantsFromCalls(calls(['GET', Routes.leaks, 403])).Observe.grant, 'lacking')

  // An engine that is away answered from past the daemon's check: the permission is held.
  assert.equal(grantsFromCalls(calls(['GET', Routes.leaks, 503])).Observe.grant, 'granted')
})

await test('this Mac’s routes demand Observe, from their own page, and a refusal there makes the permission known', () => {
  const routes = Demands.find((demand) => demand.route === Routes.routes)

  assert.deepEqual([routes?.method, routes?.needs, routes?.page], ['GET', 'Observe', 'network/routes'])
  assert.equal(grantsFromCalls(calls(['GET', Routes.routes, 403])).Observe.grant, 'lacking')
  assert.deepEqual(grantsFromCalls(calls(['GET', Routes.routes, 200])).Observe, { grant: 'granted', evidence: 'GET /v1/network/routes answered 200' })
})

// Until the daemon describes a session, what it may do is known only from how the daemon answered.
await test('a permission is held when a call that needs it was answered, and lacking when one was refused', () => {
  const held = grantsFromCalls(calls(['GET', Routes.network, 200], ['GET', Routes.audit, 403]))

  assert.deepEqual(held.Observe, { grant: 'granted', evidence: 'GET /v1/network answered 200' })
  assert.deepEqual(held.Administer, { grant: 'lacking', evidence: 'GET /v1/platform/audit answered 403' })
  assert.equal(held.Control.grant, 'unknown')
  assert.match(held.Control.evidence, /until a change is tried/)
})

await test('nothing is known of a permission before a call that needs it has been answered', () => {
  const held = grantsFromCalls(calls())

  assert.deepEqual(Permissions.map((permission) => held[permission].grant), ['unknown', 'unknown', 'unknown'])
  assert.match(held.Observe.evidence, /No call that needs it/)
})

// The daemon authorises a call before it runs it. An engine that is away, or a selection the group does not
// take, was still answered by a daemon that had let the call through.
await test('an answer from past the daemon’s check proves the permission, whatever else it says', () => {
  assert.equal(grantsFromCalls(calls(['GET', Routes.engine, 503])).Observe.grant, 'granted')
  assert.equal(grantsFromCalls(calls(['PUT', Routes.selection, 409])).Control.grant, 'granted')
  assert.equal(grantsFromCalls(calls(['PUT', Routes.recoveryMode, 400])).Administer.grant, 'granted')
})

// Silence proves nothing either way, and neither does a refusal that is not about the permission.
await test('silence, a rejected token, and the gateway’s own refusal prove nothing about a permission', () => {
  assert.equal(grantsFromCalls(calls(['GET', Routes.network, null])).Observe.grant, 'unknown')
  assert.equal(grantsFromCalls(calls(['GET', Routes.network, 502])).Observe.grant, 'unknown')
  assert.equal(grantsFromCalls(calls(['GET', Routes.network, 401])).Observe.grant, 'unknown')
  assert.equal(grantsFromCalls(calls(['GET', Routes.network, 403, 'CrossOrigin'])).Observe.grant, 'unknown')
  assert.equal(grantsFromCalls(calls(['GET', Routes.network, 403, 'Forbidden'])).Observe.grant, 'lacking')
})

await test('proof that a permission is held outweighs a refusal on another route', () => {
  const held = grantsFromCalls(calls(['GET', Routes.engineUi, 403], ['GET', Routes.proxyGroups, 200]))

  assert.equal(held.Observe.grant, 'granted')
})

await test('once the daemon describes the session, its word is what holds', () => {
  const session: AccessSession = { tokenId: Id, name: 'laptop-dash', permissions: ['Observe', 'Control', 'Power'], issuedAt: '2026-10-01T00:00:00Z', expiresAt: null }
  const view = viewSession(Token, session, calls(['GET', Routes.audit, 200]))

  assert.equal(view.knownFrom, 'session')
  assert.equal(view.name, 'laptop-dash')
  assert.deepEqual(Permissions.map((permission) => view.holds[permission].grant), ['granted', 'granted', 'lacking'])
  assert.deepEqual(view.others, ['Power'])
  assert.equal(view.holds.Administer.evidence, 'GET /v1/platform/access/session')
})

// What the session may not do is shown struck through; what is not known is offered, and finds out.
await test('an action is struck through only when the session is known to lack what it needs', () => {
  const view = viewSession(Token, null, calls(['GET', Routes.network, 200], ['GET', Routes.audit, 403]))

  assert.equal(view.knownFrom, 'calls')
  assert.equal(isStruck(view, 'Observe'), false)
  assert.equal(isStruck(view, 'Control'), false)
  assert.equal(isStruck(view, 'Administer'), true)
})

await test('a refused change makes its permission known, and the action is struck through from then on', () => {
  const before = viewSession(Token, null, calls(['GET', Routes.proxyGroups, 200]))
  const after = viewSession(Token, null, calls(['GET', Routes.proxyGroups, 200], ['PUT', Routes.selection, 403]))

  assert.equal(isStruck(before, 'Control'), false)
  assert.equal(isStruck(after, 'Control'), true)
})

await test('the audit trail’s id with dashes and the token’s without name the same token', () => {
  assert.equal(sameToken('01234567-89ab-cdef-0123-456789abcdef', Id), true)
  assert.equal(sameToken('01234567-89AB-CDEF-0123-456789ABCDEF', Id), true)
  assert.equal(sameToken('11234567-89ab-cdef-0123-456789abcdef', Id), false)
  assert.equal(sameToken(null, Id), false)
  assert.equal(sameToken(null, null), false)
})

await test('an id is cut short only for a narrow place, and keeps both its ends', () => {
  assert.equal(shortId(Id), '01234567…cdef')
  assert.equal(shortId('abc'), 'abc')
})

// The session's route answers 404 from a daemon that does not have it, whatever the token: it confirms nothing.
await test('the token is known to be accepted once a call that needs a permission was answered, and not by a 404 or by silence', () => {
  assert.equal(isConfirmed(calls()), false)
  assert.equal(isConfirmed(calls(['GET', Routes.session, 404])), false)
  assert.equal(isConfirmed(calls(['GET', Routes.network, null])), false)
  assert.equal(isConfirmed(calls(['GET', Routes.network, 401])), false)
  assert.equal(isConfirmed(calls(['GET', Routes.network, 403])), true)
  assert.equal(isConfirmed(calls(['GET', Routes.engine, 503])), true)
  assert.equal(isConfirmed(calls(['GET', Routes.session, 200])), true)
})
