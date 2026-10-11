import assert from 'node:assert/strict'
import { test } from 'node:test'
import { chosenAmong, edgeOf, idsOf, stepFrom } from './chosen.ts'

const Ids = ['a', 'b', 'c']

await test('the row an address names is chosen when it is listed, then the most telling one, then the first', () => {
  assert.equal(chosenAmong(Ids, 'c', 'b'), 'c')
  assert.equal(chosenAmong(Ids, 'gone', 'b'), 'b')
  assert.equal(chosenAmong(Ids, null, 'b'), 'b')
  assert.equal(chosenAmong(Ids, 'gone', 'gone too'), 'a')
  assert.equal(chosenAmong(Ids, null, null), 'a')
  assert.equal(chosenAmong([], 'a', 'b'), null)
})

// Two rows with one id would be drawn as one, or not at all. A row is never lost that way.
await test('every row has an id of its own, even when the API gives two rows one name', () => {
  assert.deepEqual(idsOf(['Udp', 'Tunnel', 'Dns']), ['Udp', 'Tunnel', 'Dns'])
  assert.deepEqual(idsOf(['Udp', 'Tunnel', 'Udp', 'Udp']), ['Udp', 'Tunnel', 'Udp (2)', 'Udp (3)'])
  assert.equal(new Set(idsOf(['a', 'a', 'a', 'b', 'b'])).size, 5)
  assert.deepEqual(idsOf([]), [])
})

await test('the arrows step through a list and stop at its ends', () => {
  assert.equal(stepFrom(Ids, 'a', 1), 'b')
  assert.equal(stepFrom(Ids, 'b', -1), 'a')
  assert.equal(stepFrom(Ids, 'a', -1), 'a')
  assert.equal(stepFrom(Ids, 'c', 1), 'c')
  assert.equal(stepFrom(Ids, null, 1), 'a')
  assert.equal(stepFrom(Ids, 'gone', -1), 'a')
  assert.equal(stepFrom([], 'a', 1), null)
})

await test('the first and the last row are the ends of the list', () => {
  assert.equal(edgeOf(Ids, 'first'), 'a')
  assert.equal(edgeOf(Ids, 'last'), 'c')
  assert.equal(edgeOf([], 'last'), null)
})
