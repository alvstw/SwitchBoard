import assert from 'node:assert/strict'
import { test } from 'node:test'
import { countOf, passes } from './filter.ts'

const Row = { group: 'Streaming', kind: 'Selector', selection: 'osaka-02', member: 'osaka-02 tokyo-01 DIRECT', reason: null }

await test('an empty filter passes everything', () => {
  assert.equal(passes('', Row), true)
  assert.equal(passes('   ', Row), true)
})

await test('every word typed must be found, in any field, whatever its case', () => {
  assert.equal(passes('stream', Row), true)
  assert.equal(passes('SELECTOR tokyo', Row), true)
  assert.equal(passes('selector frankfurt', Row), false)
  assert.equal(passes('null', Row), false)
})

await test('a word written as field:value is looked for in that field alone', () => {
  assert.equal(passes('selection:osaka', Row), true)
  assert.equal(passes('selection:tokyo', Row), false)
  assert.equal(passes('member:tokyo kind:selector', Row), true)
  assert.equal(passes('KIND:Selector', Row), true)
})

// A name may have a colon in it. A word whose first part names no field is looked for whole.
await test('a colon that names no field is part of the word', () => {
  assert.equal(passes('hk:01', { group: 'hk:01', kind: 'Selector' }), true)
  assert.equal(passes('hk:02', { group: 'hk:01', kind: 'Selector' }), false)
})

await test('a count is said against the whole when something is filtered out', () => {
  assert.equal(countOf(12, 12), '12')
  assert.equal(countOf(3, 12), '3 of 12')
  assert.equal(countOf(0, 0), '0')
})
