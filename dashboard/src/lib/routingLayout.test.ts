import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { RoutingGroupMapEntryDto, RoutingMapSnapshotDto } from '../api.ts'
import { connectedPath, ribbonPath, routingLayout, ruleId } from './routingLayout.ts'

const group = (id: string, selectedRef: string | null): RoutingGroupMapEntryDto => ({
  id, label: id, kind: 'Select', memberRefs: ['exit-01', 'group-02'], selectedRef,
  selectionSource: selectedRef ? 'Observed' : 'Unavailable', selectedObservedAtUtc: null,
  resolutionStatus: selectedRef ? 'Resolved' : 'Unresolved', nestedChain: [],
})
function fixture(): RoutingMapSnapshotDto {
  return {
    snapshotId: '4-2-1', routingMode: 'Rule', activeRevision: 4, effectiveRevision: 4, engineGeneration: 2,
    selectionVersion: 1, configUpdatedAtUtc: '2026-01-01T00:00:00Z', selectionObservedAtUtc: null, freshness: 'Live',
    totalRuleCount: 45, returnedRuleCount: 5, nextCursor: null, truncated: false,
    destinationCounts: { 'exit-01': 39, DIRECT: 4, REJECT: 1 },
    streamWatermark: { epoch: 'a', sequence: 9 },
    rules: ['group-01', 'group-03', 'DIRECT', 'REJECT', 'group-04'].map((targetRef, i) => ({
      ruleIndex: 40 + i, targetRef, targetKind: i === 2 ? 'Direct' : i === 3 ? 'Reject' : 'Group',
      matcherSummary: 'restricted', kind: null, matchValue: null, noResolve: false,
    })),
    groups: [group('group-01', 'group-02'), group('group-02', 'exit-01'), group('group-03', 'exit-01'), group('group-04', null)],
    destinations: ['exit-01', 'DIRECT', 'REJECT'].map((id, i) => ({
      id, label: id, kind: i === 0 ? 'Exit' : i === 1 ? 'Direct' : 'Reject',
      protocol: null, port: null, serverHost: null, hasSecret: false, referringRuleCount: 1,
    })),
  }
}

void test('Flow is deterministic and keeps absolute priority and whole-snapshot counts', () => {
  const data = fixture()
  const layout = routingLayout(data)
  assert.deepEqual(layout, routingLayout(fixture()))
  assert.deepEqual(layout.columnHeights, { rules: 320, groups: 256, destinations: 192 })
  assert.equal(layout.height, 320)
  assert.equal(layout.counts.rules, 45)
  assert.equal(layout.counts.shown, 5)
  assert.equal(layout.counts.direct, 4)
  assert.equal(layout.counts.exits, 1)
  assert.equal(layout.nodes[0]?.id, 'rule-40')
  assert.equal(ribbonPath(10, 4, 20, 8), 'M 10 4 C 15 4 15 8 20 8')
  assert.equal(layout.ribbons.length, 8)
  for (const { d } of layout.ribbons) assert.match(d, /^M [\d.]+ [\d.]+ C /)
  const ports = layout.ribbons.filter(band => band.to === 'exit-01').map(band => band.d.split(' ').at(-1))
  assert.equal(new Set(ports).size, 2)
})

void test('rule highlight excludes sibling paths, while the shared exit includes both', () => {
  const layout = routingLayout(fixture())
  assert.deepEqual(connectedPath(layout, ruleId(40)), new Set(['rule-40', 'group-01', 'group-02', 'exit-01']))
  assert.deepEqual(connectedPath(layout, 'exit-01'), new Set(['rule-40', 'rule-41', 'group-01', 'group-02', 'group-03', 'exit-01']))
  assert.deepEqual(connectedPath(layout, 'DIRECT'), new Set(['rule-42', 'DIRECT']))
  assert.deepEqual(connectedPath(layout, 'REJECT'), new Set(['rule-43', 'REJECT']))
  assert.deepEqual(connectedPath(layout, 'rule-44'), new Set(['rule-44', 'group-04']))
})

void test('cycles terminate, missing references are never inferred, empty maps have a usable viewBox', () => {
  const data = fixture()
  data.groups = [group('group-01', 'group-02'), group('group-02', 'group-01')]
  const layout = routingLayout(data)
  assert.deepEqual(connectedPath(layout, 'rule-40'), new Set(['rule-40', 'group-01', 'group-02']))
  assert.deepEqual(connectedPath(layout, 'group-03'), new Set())
  const empty = routingLayout({ ...data, rules: [], groups: [], destinations: [] })
  assert.ok(empty.height > 0)
  assert.equal(empty.ribbons.length, 0)
})
