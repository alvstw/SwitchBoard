import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AuditEntrySummary, ControlAuditEntryDto, FsmTransitionRecord } from '../api.ts'
import {
  auditEntrySummary, filterAuditEntries, filterTransitions, knownTransitionMachines,
  latestAuditAfter, mergeTransitionMachines, nextPageSize, olderAuditAfter, pageSizeOptions,
  transitionDetailSummary, transitionMetaLabel,
} from './auditAccessModel.ts'

const fullEntry = (overrides: Partial<ControlAuditEntryDto> = {}): ControlAuditEntryDto => ({
  id: '01900000-0000-7000-8000-000000000001',
  sequence: 10,
  occurredAtUtc: '2026-12-30T05:00:00Z',
  actor: 'uid:504',
  actionKind: 'EngineStarted',
  target: 'network-engine',
  succeeded: true,
  previousDigestHex: '0'.repeat(64),
  entryDigestHex: 'a'.repeat(64),
  detail: null,
  ...overrides,
})

const summaryEntry = (overrides: Partial<AuditEntrySummary> = {}): AuditEntrySummary => ({
  sequence: 11,
  occurredAtUtc: '2026-12-30T05:01:00Z',
  actionKind: 'EngineStopped',
  targetCategory: 'network-engine',
  succeeded: false,
  ...overrides,
})

const transition = (overrides: Partial<FsmTransitionRecord> = {}): FsmTransitionRecord => ({
  machineName: 'RecoveryFsm',
  fromState: 'Watching',
  eventName: 'RecoveryDiagnosisSettled',
  toState: 'Watching',
  atUtc: '2026-12-30T05:05:27Z',
  accepted: true,
  operationId: 0,
  engineGeneration: 0,
  detail: null,
  ...overrides,
})

void test('auditEntrySummary prefers stored detail and falls back to readable target descriptions', () => {
  assert.equal(auditEntrySummary(fullEntry({ detail: 'start managed engine' })), 'start managed engine')
  assert.equal(auditEntrySummary(fullEntry()), 'Started managed engine')
  assert.equal(auditEntrySummary(fullEntry({ succeeded: false })), 'Failed to start managed engine')
  assert.equal(
    auditEntrySummary(fullEntry({ actionKind: 'RecoveryActionRecorded', target: 'recovery:RecoveryModeWatch' })),
    'Recorded recovery mode Watch',
  )
  assert.equal(
    auditEntrySummary(fullEntry({ actionKind: 'ConfigurationRolledBack', target: 'network-config:rev-3' })),
    'Rolled back to configuration revision 3',
  )
  assert.equal(
    auditEntrySummary(fullEntry({ actionKind: 'BaselineApproved', target: 'machine-baseline' })),
    'Approved machine baseline',
  )
  assert.equal(
    auditEntrySummary(fullEntry({ actionKind: 'ProxySelected', target: 'global-routing' })),
    'Updated global routing',
  )
  assert.equal(
    auditEntrySummary(fullEntry({ actionKind: 'PreferencesUpdated', target: 'platform-preferences' })),
    'Updated SwitchBoard preferences',
  )
})

void test('filterAuditEntries filters by outcome and matches sequence, labels, actor, target, and detail', () => {
  const entries = [
    fullEntry({ sequence: 1, actionKind: 'EngineStarted', succeeded: true, detail: 'start managed engine' }),
    fullEntry({ sequence: 2, actionKind: 'EngineRestarted', succeeded: false, actor: 'uid:502', detail: 'Unavailable: restart failed.' }),
  ]
  assert.deepEqual(filterAuditEntries(entries, { outcome: 'succeeded', query: '' }).map(e => e.sequence), [1])
  assert.deepEqual(filterAuditEntries(entries, { outcome: 'failed', query: '' }).map(e => e.sequence), [2])
  assert.deepEqual(filterAuditEntries(entries, { outcome: 'all', query: '#2' }).map(e => e.sequence), [2])
  assert.deepEqual(filterAuditEntries(entries, { outcome: 'all', query: 'uid:502' }).map(e => e.sequence), [2])
  assert.deepEqual(filterAuditEntries(entries, { outcome: 'all', query: 'unavailable' }).map(e => e.sequence), [2])
  assert.deepEqual(filterAuditEntries([summaryEntry()], { outcome: 'failed', query: 'network-engine' }).map(e => e.sequence), [11])
})

void test('mergeTransitionMachines keeps known machines and merges discovered ones sorted uniquely', () => {
  const merged = mergeTransitionMachines(['CustomFsm', 'RecoveryFsm'], [
    transition({ machineName: 'ExtraFsm' }),
    transition({ machineName: 'NetworkHealthFsm' }),
  ])
  assert.deepEqual(merged, [...new Set([...knownTransitionMachines, 'CustomFsm', 'ExtraFsm'])].sort())
})

void test('transitionMetaLabel and transitionDetailSummary format metadata and enforce Administer redaction', () => {
  assert.equal(transitionMetaLabel(transition()), '')
  assert.equal(transitionMetaLabel(transition({ operationId: 4 })), 'op #4')
  assert.equal(transitionMetaLabel(transition({ engineGeneration: 2 })), 'gen 2')
  assert.equal(transitionMetaLabel(transition({ operationId: 4, engineGeneration: 2 })), 'op #4 · gen 2')

  const populated = transition({ detail: 'Proposed level 3 for EngineUnreachable.' })
  assert.equal(transitionDetailSummary(populated, true), 'Proposed level 3 for EngineUnreachable.')
  assert.equal(transitionDetailSummary(populated, false), 'Requires Administer access')
  assert.equal(transitionDetailSummary(transition({ accepted: false }), true), 'Transition refused')
  assert.equal(transitionDetailSummary(transition(), true), 'No state change recorded')
  assert.equal(transitionDetailSummary(transition({ fromState: 'Probing', toState: 'Healthy' }), true), 'State changed')
})

void test('filterTransitions avoids matching hidden detail when caller lacks Administer access', () => {
  const rows = [
    transition({ machineName: 'RecoveryFsm', eventName: 'RecoveryConfirmed', operationId: 7, detail: 'secret detail' }),
    transition({ machineName: 'NetworkHealthFsm', fromState: 'Probing', toState: 'Healthy', eventName: 'ProbeSampled', detail: 'recovered' }),
  ]
  assert.deepEqual(filterTransitions(rows, 'op #7', false).map(r => r.machineName), ['RecoveryFsm'])
  assert.deepEqual(filterTransitions(rows, 'secret detail', false), [])
  assert.deepEqual(filterTransitions(rows, 'secret detail', true).map(r => r.machineName), ['RecoveryFsm'])
  assert.deepEqual(filterTransitions(rows, 'probing', true).map(r => r.machineName), ['NetworkHealthFsm'])
})

void test('pageSizeOptions and nextPageSize advance through shared limits and stop at max', () => {
  assert.deepEqual(pageSizeOptions, [25, 50, 100, 250, 500])
  assert.equal(nextPageSize(10), 25)
  assert.equal(nextPageSize(25), 50)
  assert.equal(nextPageSize(50), 100)
  assert.equal(nextPageSize(100), 250)
  assert.equal(nextPageSize(250), 500)
  assert.equal(nextPageSize(500), null)
  assert.equal(nextPageSize(1000), null)
})

void test('latestAuditAfter and olderAuditAfter step cleanly and respect retention floor', () => {
  assert.equal(latestAuditAfter(120, 50), 70)
  assert.equal(latestAuditAfter(20, 50), 0)
  assert.equal(latestAuditAfter(120, 50, 100), 100)

  assert.equal(olderAuditAfter(undefined, 50), null)
  assert.equal(olderAuditAfter(1, 50), null)
  assert.equal(olderAuditAfter(101, 50, 100), null)
  assert.equal(olderAuditAfter(71, 50), 20)
  assert.equal(olderAuditAfter(30, 50), 0)
  assert.equal(olderAuditAfter(130, 50, 100), 100)
})
