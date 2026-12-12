import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RoutingMapSnapshotDto } from '../api.ts'
import { appendPage, routingIndex } from './routingMapModel.ts'

function page(ruleIndex: number): RoutingMapSnapshotDto {
  return {
    snapshotId: 'snapshot', activeRevision: 1, effectiveRevision: 1, selectionVersion: 3, engineGeneration: 4,
    selectionObservedAtUtc: null, configUpdatedAtUtc: '2026-01-01T00:00:00Z', routingMode: 'Rule', freshness: 'Live',
    returnedRuleCount: 1, totalRuleCount: 2, truncated: !ruleIndex, nextCursor: ruleIndex ? null : 'next',
    streamWatermark: { epoch: 'a', sequence: 1 }, destinationCounts: { DIRECT: 2 },
    rules: [{ ruleIndex, matcherSummary: 'restricted', targetRef: 'a', targetKind: 'Group', kind: null, matchValue: null, noResolve: false }],
    groups: ['a', 'b'].map(id => ({ id, label: id, kind: 'Select', memberRefs: ['b', 'DIRECT'],
      selectedRef: id === 'a' ? 'b' : 'DIRECT', selectedObservedAtUtc: null, resolutionStatus: 'Direct',
      selectionSource: 'Observed', nestedChain: [] })),
    destinations: [{ id: 'DIRECT', label: 'Direct', kind: 'Direct', protocol: null, port: null, serverHost: null,
      hasSecret: false, referringRuleCount: 2 }],
  }
}

void test('only contiguous pages of the same snapshot and engine can join', () => {
  const first = page(0)
  assert.deepEqual(appendPage(first, page(1))?.rules.map(r => r.ruleIndex), [0, 1])
  assert.equal(first.rules.length, 1)
  assert.equal(appendPage(first, page(0)), null)
  assert.equal(appendPage(first, { ...page(1), snapshotId: 'other' }), null)
  assert.equal(appendPage(first, { ...page(1), engineGeneration: 5 }), null)
})

void test('path labels walk nested selections, terminate cycles and never infer from member order', () => {
  const data = page(0)
  const index = routingIndex(data)
  assert.equal(index.path('a').text, 'a → b → Direct')
  const nested = data.groups[1]
  assert.ok(nested)
  nested.selectedRef = 'a'
  assert.equal(index.path('a').destination, undefined)
  nested.selectedRef = null
  assert.equal(index.path('a').destination, undefined)
})
