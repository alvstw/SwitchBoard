import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AccessSession, CallRecord } from '../../api.ts'
import { Routes } from '../../api.ts'
import { CallLog } from '../../lib/calls.ts'
import { viewSession } from '../../lib/permissions.ts'
import { rowsOf, statusOfGrant, wordOfGrant } from './access.ts'

const Id = '0123456789abcdef0123456789abcdef'
const Secret = 'secretsecretsecretsecretsecretsecretsecret1'
const Token = `sb_${Id}_${Secret}`

function calls(...made: [method: string, route: string, status: number][]): ReadonlyMap<string, CallRecord> {
  const log = new CallLog()
  made.forEach(([method, route, status], index) => {
    log.record({ method, route, path: route, askedAt: index, durationMs: 1, status, kind: null, title: null, traceId: null, asOf: null, body: null, withheld: false })
  })
  return log.read()
}

// Without the session's route the dashboard shows what it can tell for itself, and says of the rest that it
// is not known. It never fills a gap with a guess.
await test('without a session route the rows say what is known from the token and the calls, and that the rest is not', () => {
  const rows = rowsOf(viewSession(Token, null, calls(['GET', Routes.network, 200], ['GET', Routes.audit, 403])))
  const row = (id: string) => rows.find((candidate) => candidate.id === id)

  assert.deepEqual(rows.map((entry) => entry.id), ['token', 'name', 'Observe', 'Control', 'Administer', 'issuedAt', 'expiresAt', 'kept'])
  assert.equal(row('token')?.value, Id)
  assert.equal(row('name')?.value, 'not known')
  assert.deepEqual([row('Observe')?.value, row('Observe')?.status], ['held', 'up'])
  assert.deepEqual([row('Control')?.value, row('Control')?.status], ['not known', 'unknown'])
  assert.deepEqual([row('Administer')?.value, row('Administer')?.status], ['lacking', 'notAsked'])
  assert.equal(row('Administer')?.from, 'GET /v1/platform/audit answered 403')
  assert.equal(row('expiresAt')?.value, 'not known')
  assert.match(row('issuedAt')?.from ?? '', /no route that says/)
})

// SECURITY INVARIANT: the secret part of a token is never shown.
await test('no row holds any part of the token’s secret', () => {
  const rows = JSON.stringify(rowsOf(viewSession(Token, null, calls())))

  assert.ok(!rows.includes(Secret))
  assert.ok(!rows.includes(Secret.slice(0, 12)))
  assert.ok(!rows.includes(Token))
})

await test('with a session route the rows are the daemon’s own, and a token with no expiry never expires', () => {
  const session: AccessSession = { tokenId: Id, name: 'laptop-dash', permissions: ['Observe'], issuedAt: '2026-10-01T00:00:00Z', expiresAt: null }
  const rows = rowsOf(viewSession(Token, session, calls()))
  const row = (id: string) => rows.find((candidate) => candidate.id === id)

  assert.equal(row('name')?.value, 'laptop-dash')
  assert.equal(row('issuedAt')?.value, '2026-10-01T00:00:00Z')
  assert.equal(row('expiresAt')?.value, 'never')
  assert.equal(row('Control')?.value, 'lacking')
  assert.equal(row('Observe')?.from, 'GET /v1/platform/access/session')
})

// A permission the session lacks is not a fault, so it is not drawn as one.
await test('a permission that is lacking is never shown as down', () => {
  assert.deepEqual((['granted', 'lacking', 'unknown'] as const).map(statusOfGrant), ['up', 'notAsked', 'unknown'])
  assert.deepEqual((['granted', 'lacking', 'unknown'] as const).map(wordOfGrant), ['held', 'lacking', 'not known'])
})
