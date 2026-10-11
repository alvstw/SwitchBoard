import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ControlAuditEntry, ControlOutcome } from '../../api.ts'
import { AuditLimits, countOutcomes, describeChange, meaningOfOutcome, statusOfOutcome } from './audit.ts'

function entry(outcome: ControlOutcome): ControlAuditEntry {
  return { id: outcome, occurredAt: '2026-10-11T06:52:07Z', actor: { kind: 'AccessToken', tokenId: null, name: 'laptop-dash' }, action: 'SelectProxy', target: 'Streaming', previousValue: null, requestedValue: 'osaka-02', outcome, reason: null }
}

await test('what was asked for is shown with what it replaced, when the daemon knew', () => {
  assert.equal(describeChange({ previousValue: 'tokyo-01', requestedValue: 'osaka-02' }), 'tokyo-01 → osaka-02')
  assert.equal(describeChange({ previousValue: null, requestedValue: 'osaka-02' }), 'osaka-02')
  assert.equal(describeChange({ previousValue: 'Open', requestedValue: null }), '')
})

// An action is recorded whether it succeeded or not. Only one that was applied is shown as up.
await test('each outcome has a status and a meaning of its own, and only a change that was applied is up', () => {
  const outcomes: ControlOutcome[] = ['Succeeded', 'Rejected', 'Failed']

  assert.deepEqual(outcomes.map(statusOfOutcome), ['up', 'attention', 'down'])
  assert.equal(new Set(outcomes.map(meaningOfOutcome)).size, 3)
  assert.equal(statusOfOutcome('Deferred' as ControlOutcome), 'unknown')
  assert.match(meaningOfOutcome('Deferred' as ControlOutcome), /does not know this name/)
})

await test('the entries are counted by how they ended, and an outcome that is not known is counted as none', () => {
  assert.deepEqual(countOutcomes([entry('Succeeded'), entry('Rejected'), entry('Succeeded'), entry('Failed'), entry('Deferred' as ControlOutcome)]), { Succeeded: 2, Rejected: 1, Failed: 1 })
  assert.deepEqual(countOutcomes([]), { Succeeded: 0, Rejected: 0, Failed: 0 })
})

await test('the trail is asked for within what the daemon takes', () => {
  assert.ok(AuditLimits.every((limit) => limit >= 1 && limit <= 500))
})
