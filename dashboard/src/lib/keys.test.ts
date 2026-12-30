import assert from 'node:assert/strict'
import { test } from 'node:test'
import { matchShortcut } from './keys.ts'

void test('shortcuts preserve typing, composition and browser commands', () => {
  const keys = ['1', '2', '3', '4', '5', '6', '7', '?', 'Escape', '/', 'j', 'k']
  assert.deepEqual(keys.map(key => matchShortcut({ key })),
    ['overview', 'engine', 'routing', 'recovery', 'security', 'audit', 'settings', 'help', 'close', 'filter', 'next', 'previous'])
  for (const key of keys) {
    assert.equal(matchShortcut({ key }, true), null)
    assert.equal(matchShortcut({ key, metaKey: true }), null)
    assert.equal(matchShortcut({ key, isComposing: true }), null)
    assert.equal(matchShortcut({ key, ctrlKey: true }), null)
  }
  assert.equal(matchShortcut({ key: '?', shiftKey: true }), 'help')
  assert.equal(matchShortcut({ key: 'Enter' }), null)
})
