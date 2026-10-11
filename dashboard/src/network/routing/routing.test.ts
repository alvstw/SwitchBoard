import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ProxyGroup, ProxyGroupKind, RoutingMode } from '../../api.ts'
import { chainOf, describeSelection, meaningOfKind, meaningOfMember, meaningOfRoutingMode, mostTellingGroup, noteOfMember, selectionBody, whyNotSelectable } from './routing.ts'

function group(name: string, selected: string | null, members: string[], kind: ProxyGroupKind = 'Selector'): ProxyGroup {
  return { name, kind, acceptsManualSelection: kind === 'Selector', selected, members }
}

const Groups = [
  group('Default', 'Auto', ['Auto', 'tokyo-01', 'DIRECT']),
  group('Auto', 'tokyo-01', ['tokyo-01', 'osaka-02'], 'UrlTest'),
  group('Local', 'DIRECT', ['DIRECT', 'tokyo-01']),
  group('Ads', 'REJECT', ['REJECT', 'DIRECT']),
]

// DIRECT and REJECT are selections and never exits, and a group is not an exit either.
await test('a member is said to be a group, direct, or refusing only where its name settles it, and never an exit', () => {
  assert.equal(noteOfMember('Auto', Groups), 'proxy group')
  assert.equal(noteOfMember('DIRECT', Groups), 'direct')
  assert.equal(noteOfMember('REJECT', Groups), 'refuses')
  assert.equal(noteOfMember('tokyo-01', Groups), null)
  assert.equal(noteOfMember('direct', Groups), null)

  for (const note of ['proxy group', 'direct', 'refuses'] as const) {
    assert.doesNotMatch(note, /exit/i)
  }

  assert.match(meaningOfMember('direct'), /not an exit/)
  assert.match(meaningOfMember('refuses'), /not an exit/)
})

await test('where a group ends is followed through the groups it selects', () => {
  const [byDefault, auto, local] = Groups as [ProxyGroup, ProxyGroup, ProxyGroup, ProxyGroup]

  assert.deepEqual(chainOf(byDefault, Groups), ['Auto', 'tokyo-01'])
  assert.deepEqual(chainOf(auto, Groups), ['tokyo-01'])
  assert.equal(describeSelection(byDefault, Groups), 'Auto → tokyo-01')
  assert.equal(describeSelection(local, Groups), 'DIRECT')
  assert.equal(describeSelection(group('Empty', null, []), Groups), 'none')
})

await test('groups that select each other end the chain where it comes back to itself', () => {
  const a = group('A', 'B', ['B'])
  const b = group('B', 'A', ['A'])
  const self = group('S', 'S', ['S'])

  assert.deepEqual(chainOf(a, [a, b]), ['B'])
  assert.deepEqual(chainOf(self, [self]), [])
})

await test('a group the engine chooses in says that it takes no selection', () => {
  assert.equal(whyNotSelectable(group('Default', 'tokyo-01', ['tokyo-01'])), null)
  assert.match(whyNotSelectable(group('Auto', 'tokyo-01', ['tokyo-01'], 'UrlTest')) ?? '', /engine chooses.*UrlTest/)
})

await test('every kind of group and every routing mode has a meaning, and an unknown one says so', () => {
  const kinds: ProxyGroupKind[] = ['Unknown', 'Selector', 'Fallback', 'UrlTest', 'LoadBalance', 'Relay']
  const modes: RoutingMode[] = ['Unknown', 'Rule', 'Global', 'Direct']

  assert.equal(new Set(kinds.map(meaningOfKind)).size, kinds.length)
  assert.equal(new Set(modes.map(meaningOfRoutingMode)).size, modes.length)
  assert.match(meaningOfKind('Smart' as ProxyGroupKind), /does not know this name/)
  assert.match(meaningOfRoutingMode('Script' as RoutingMode), /does not know this name/)
})

await test('the page opens on the first group that selects nothing, and otherwise on the first', () => {
  assert.equal(mostTellingGroup(Groups), 'Default')
  assert.equal(mostTellingGroup([...Groups, group('Lost', null, ['x'])]), 'Lost')
  assert.equal(mostTellingGroup([]), null)
})

// What is shown beside a confirmation is what is sent: the body, written as the client writes it.
await test('the call shown beside a change is its body exactly, whatever the name holds', () => {
  assert.equal(selectionBody('tokyo-01'), '{"proxy":"tokyo-01"}')
  assert.equal(selectionBody('a"b\\c'), '{"proxy":"a\\"b\\\\c"}')
  assert.equal(selectionBody("x'; rm -rf ~ #"), '{"proxy":"x\'; rm -rf ~ #"}')
})
