import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ControlActionKind, ControlAuditEntry, ControlOutcome } from '../../api.ts'
import { ApiError, SwitchBoardApi, kindOfFailure } from '../../api.ts'
import { AuditLimits, Outcomes, countOutcomes, describeChange, matchesAudit, meaningOfOutcome, statusOfOutcome } from './audit.ts'

const RequestId = '0192f0c1-a2b3-7c4d-8e5f-60718293a4b6'
const OperationId = '0192f0c1-a2b3-7c4d-8e5f-60718293a4b7'

function entry(outcome: ControlOutcome, more: Partial<ControlAuditEntry> = {}): ControlAuditEntry {
  return { id: outcome, occurredAt: '2026-10-11T06:52:07Z', actor: { kind: 'AccessToken', tokenId: null, name: 'laptop-dash' }, action: 'SelectProxy', target: 'Streaming', previousValue: null, requestedValue: 'osaka-02', outcome, reason: null, requestId: null, operationId: null, encodingVersion: 1, ...more }
}

function apiFor(entries: readonly unknown[]) {
  return new SwitchBoardApi('synthetic-token', () => Promise.resolve(new Response(JSON.stringify({ entries, dropped: 0, oldestKeptAt: null, integrity: null }), { status: 200 })))
}

await test('what was asked for is shown with what it replaced, when the daemon knew', () => {
  assert.equal(describeChange({ previousValue: 'tokyo-01', requestedValue: 'osaka-02' }), 'tokyo-01 → osaka-02')
  assert.equal(describeChange({ previousValue: null, requestedValue: 'osaka-02' }), 'osaka-02')
  assert.equal(describeChange({ previousValue: 'Open', requestedValue: null }), '')
})

await test('Accepted is pending and Uncertain is a warning; neither is shown as success', () => {
  const outcomes: ControlOutcome[] = ['Succeeded', 'Rejected', 'Failed', 'Accepted', 'Uncertain']
  assert.deepEqual(Outcomes.map(({ outcome }) => outcome), outcomes)
  assert.deepEqual(outcomes.map(statusOfOutcome), ['up', 'attention', 'down', 'idle', 'attention'])
  assert.equal(new Set(outcomes.map(meaningOfOutcome)).size, 5)
  assert.match(meaningOfOutcome('Accepted'), /Pending:.*completion has not been observed/)
  assert.match(meaningOfOutcome('Uncertain'), /Unconfirmed:.*not proof that it failed or had no effect/)
  assert.match(meaningOfOutcome('Succeeded'), /reservation was made; the engine was not restarted/)
  assert.match(meaningOfOutcome('Failed'), /does not prove rollback or unchanged physical state/)
  assert.equal(statusOfOutcome('Deferred'), 'unknown')
  assert.match(meaningOfOutcome('Deferred'), /does not know this name/)
})

await test('outcome counts include every kind and count repeated observations as rows', () => {
  const correlated = { action: 'RestartEngine', target: 'engine', requestedValue: 'restart', requestId: RequestId, operationId: OperationId, encodingVersion: 2 } satisfies Partial<ControlAuditEntry>
  const rows = [entry('Succeeded'), entry('Rejected'), entry('Succeeded'), entry('Failed'), entry('Accepted', correlated), entry('Uncertain', correlated), entry('Accepted', correlated)]
  assert.deepEqual(countOutcomes(rows), { Succeeded: 2, Rejected: 1, Failed: 1, Accepted: 2, Uncertain: 1 })
  assert.deepEqual(countOutcomes([]), { Succeeded: 0, Rejected: 0, Failed: 0, Accepted: 0, Uncertain: 0 })
})

await test('filters distinguish reservation, accepted, and uncertain observations and find correlation', () => {
  const reservation = entry('Succeeded', { action: 'ReserveEngineRestart', target: 'engine', requestedValue: 'reserve restart', requestId: RequestId, operationId: OperationId, encodingVersion: 2 })
  const accepted = { ...reservation, action: 'RestartEngine', outcome: 'Accepted', requestedValue: 'restart' } satisfies ControlAuditEntry
  const uncertain = { ...accepted, outcome: 'Uncertain' } satisfies ControlAuditEntry
  const rows = [reservation, accepted, uncertain]
  assert.deepEqual(rows.filter((row) => matchesAudit(row, '', 'Accepted')), [accepted])
  assert.deepEqual(rows.filter((row) => matchesAudit(row, '', 'Uncertain')), [uncertain])
  assert.deepEqual(rows.filter((row) => matchesAudit(row, 'action:ReserveEngineRestart', null)), [reservation])
  assert.deepEqual(rows.filter((row) => matchesAudit(row, 'outcome:Accepted', null)), [accepted])
  assert.equal(matchesAudit(accepted, `requestId:${RequestId} operationId:${OperationId}`, 'Accepted'), true)
  assert.equal(matchesAudit(accepted, RequestId.toUpperCase(), null), true)
  assert.equal(matchesAudit(accepted, 'operationId:other', null), false)
  assert.equal(matchesAudit(entry('Failed'), `requestId:${RequestId}`, null), false)
  assert.equal(matchesAudit(uncertain, 'actor:laptop action:RestartEngine target:engine', 'Uncertain'), true)
})

await test('the current wire preserves all action names, correlation, and versions without inferred defaults', async () => {
  const actions: ControlActionKind[] = ['SelectProxy', 'IssueAccessToken', 'RevokeAccessToken', 'OpenEngineUi', 'CloseEngineUi', 'SetRecoveryMode', 'ApproveMachineBaseline', 'RestartEngine', 'ReserveEngineRestart']
  const rows = actions.map((action) => entry('Succeeded', { action }))
  rows.push(entry('Accepted', { action: 'RestartEngine', requestId: RequestId, operationId: OperationId, encodingVersion: 2 }))
  rows.push(entry('Uncertain', { action: 'ReserveEngineRestart', encodingVersion: 2 }))
  assert.deepEqual((await apiFor(rows).readControlAudit(50)).entries, rows)
})

await test('malformed correlation or encoding is unreadable rather than a guessed legacy row', async () => {
  const { requestId, operationId, encodingVersion, ...withoutFields } = entry('Succeeded')
  assert.equal(requestId, null)
  assert.equal(operationId, null)
  assert.equal(encodingVersion, 1)
  for (const row of [withoutFields, { ...entry('Accepted'), requestId: 7 }, { ...entry('Uncertain'), operationId: {} }, { ...entry('Succeeded'), encodingVersion: '2' }, { ...entry('Succeeded'), encodingVersion: 1.5 }]) {
    await assert.rejects(apiFor([row]).readControlAudit(50), (error: unknown) => error instanceof ApiError && kindOfFailure(error) === 'UnreadableAnswer')
  }
})

await test('the trail is asked for within what the daemon takes', () => {
  assert.ok(AuditLimits.every((limit) => limit >= 1 && limit <= 500))
})
