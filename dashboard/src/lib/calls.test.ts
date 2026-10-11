import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { CallRecord } from '../api.ts'
import { CallLog, freshnessOf, nameOfCall, wasAnswered, writeBody } from './calls.ts'

function call(route: string, askedAt: number, status: number | null, more: Partial<CallRecord> = {}): CallRecord {
  return { method: 'GET', route, path: route, askedAt, durationMs: 3, status, kind: null, title: null, traceId: null, asOf: null, body: null, withheld: false, ...more }
}

function book(...records: CallRecord[]): ReadonlyMap<string, CallRecord> {
  const log = new CallLog()
  records.forEach(log.record)
  return log.read()
}

await test('the latest call of each route is kept, by the name a panel gives it', () => {
  const calls = book(call('/v1/network', 1, 200), call('/v1/network', 2, 503), call('/v1/network/engine', 3, 200))

  assert.equal(calls.size, 2)
  assert.equal(calls.get(nameOfCall('GET', '/v1/network'))?.status, 503)
  assert.equal(calls.get('GET /v1/network/engine')?.askedAt, 3)
  assert.equal(calls.get('PUT /v1/network'), undefined)
})

await test('whoever listens is told of every call, until it stops listening', () => {
  const log = new CallLog()
  let told = 0
  const stop = log.subscribe(() => {
    told += 1
  })

  log.record(call('/v1/network', 1, 200))
  log.record(call('/v1/network', 2, 200))
  stop()
  log.record(call('/v1/network', 3, 200))

  assert.equal(told, 2)
})

// A refusal is an answer: the daemon is there. Only silence is not, whoever it is that is silent.
await test('a refusal is an answer, and silence from the daemon or the gateway is not', () => {
  assert.equal(wasAnswered(call('/v1/x', 1, 200)), true)
  assert.equal(wasAnswered(call('/v1/x', 1, 403)), true)
  assert.equal(wasAnswered(call('/v1/x', 1, 503)), true)
  assert.equal(wasAnswered(call('/v1/x', 1, null)), false)
  assert.equal(wasAnswered(call('/v1/x', 1, 502)), false)
  assert.equal(wasAnswered(call('/v1/x', 1, 504)), false)
  assert.equal(wasAnswered(call('/v1/x', 1, 503, { kind: 'DaemonUnreachable' })), false)
  assert.equal(wasAnswered(call('/v1/x', 1, 502, { kind: 'EngineUnavailable' })), true)
})

await test('the page is as fresh as the latest answer, and silent since the first call that went unanswered', () => {
  assert.deepEqual(freshnessOf(book()), { lastAnswerAt: null, silentSince: null })
  assert.deepEqual(freshnessOf(book(call('/a', 10, 200), call('/b', 12, 403))), { lastAnswerAt: 12, silentSince: null })
  assert.deepEqual(freshnessOf(book(call('/a', 10, 200), call('/b', 20, null), call('/c', 22, 502))), { lastAnswerAt: 10, silentSince: 20 })
})

// One route that fails while a later call is answered is that route's trouble, not the daemon's silence.
await test('the daemon is not silent while the most recent call of all was answered', () => {
  assert.deepEqual(freshnessOf(book(call('/a', 10, null), call('/b', 20, 200))), { lastAnswerAt: 20, silentSince: null })
})

await test('an answer is written as it was given, and an answer that carries a secret is not written at all', () => {
  assert.equal(writeBody(call('/a', 1, 200, { body: { mode: 'Watch', changedAt: null } })), '{\n  "mode": "Watch",\n  "changedAt": null\n}')
  assert.equal(writeBody(call('/a', 1, null)), 'No answer was read.')
  assert.match(writeBody(call('/a', 1, 200, { withheld: true })), /carries a secret/)
})

// What the daemon said stays said while it is silent: a permission that was proven is not forgotten because
// the next call went unanswered.
await test('the latest call the daemon answered is kept beside the latest call of all', () => {
  const log = new CallLog()
  log.record(call('/v1/network', 1, 200))
  log.record(call('/v1/network', 2, null))
  log.record(call('/v1/network/engine', 3, 502))

  assert.equal(log.read().get('GET /v1/network')?.status, null)
  assert.equal(log.readAnswered().get('GET /v1/network')?.askedAt, 1)
  assert.equal(log.readAnswered().get('GET /v1/network/engine'), undefined)
})
