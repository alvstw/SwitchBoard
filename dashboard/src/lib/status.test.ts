import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Statuses, needsAPerson, shapeOf, wordOf, worstOf } from './status.ts'

// A status is a shape, a word, and a colour together. The shape and the word must each tell the six apart
// without the colour.
await test('each of the six statuses has a shape and a word of its own', () => {
  assert.deepEqual(Statuses.map(shapeOf), ['●', '▲', '✕', '○', '–', '?'])
  assert.deepEqual(Statuses.map(wordOf), ['up', 'attention', 'down', 'idle', 'not asked', 'unknown'])
  assert.equal(new Set(Statuses.map(shapeOf)).size, 6)
  assert.equal(new Set(Statuses.map(wordOf)).size, 6)
})

await test('the status that speaks for a set is the one that most needs a person', () => {
  assert.equal(worstOf(['up', 'down', 'attention']), 'down')
  assert.equal(worstOf(['up', 'attention', 'unknown']), 'attention')
  assert.equal(worstOf(['up', 'notAsked', 'idle']), 'up')
  assert.equal(worstOf(['notAsked', 'idle']), 'idle')
  assert.equal(worstOf([]), 'notAsked')
})

// Unknown never counts as up: a thing that cannot be read is not known to work.
await test('unknown outranks up, and is not a call for a person', () => {
  assert.equal(worstOf(['up', 'unknown', 'up']), 'unknown')
  assert.deepEqual(Statuses.filter(needsAPerson), ['attention', 'down'])
})
