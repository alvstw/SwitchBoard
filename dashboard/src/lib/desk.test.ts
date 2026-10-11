import assert from 'node:assert/strict'
import { test } from 'node:test'
import { KeyDesk } from './desk.ts'
import type { KeyAction } from './keys.ts'

await test('an action goes to the page that is showing, and to nobody when no page has claimed the keys', () => {
  const desk = new KeyDesk()
  const seen: KeyAction[] = []

  assert.equal(desk.send({ do: 'move', by: 1 }), false)

  const release = desk.claim((action) => {
    seen.push(action)
    return action.do === 'move'
  })
  assert.equal(desk.send({ do: 'move', by: 1 }), true)
  assert.equal(desk.send({ do: 'filter' }), false)
  assert.equal(seen.length, 2)

  release()
  assert.equal(desk.send({ do: 'move', by: 1 }), false)
})

await test('the page that claimed last holds the keys, and an earlier page letting go does not take them away', () => {
  const desk = new KeyDesk()
  let answered = ''
  const leave = desk.claim(() => {
    answered = 'first'
    return true
  })
  desk.claim(() => {
    answered = 'second'
    return true
  })

  leave()
  desk.send({ do: 'into' })

  assert.equal(answered, 'second')
})

// Nothing is sent until a change is confirmed, and confirming with nothing asked does nothing at all.
await test('confirm and cancel go to the change that waits, and nowhere when none does', () => {
  const desk = new KeyDesk()
  const said: string[] = []
  desk.claim(() => {
    said.push('page')
    return true
  })

  assert.equal(desk.asking, false)
  assert.equal(desk.send({ do: 'confirm' }), false)
  assert.equal(desk.send({ do: 'cancel' }), false)
  assert.equal(said.join(' '), '')

  const done = desk.ask({ confirm: () => said.push('confirmed'), cancel: () => said.push('cancelled') })
  assert.equal(desk.asking, true)
  assert.equal(desk.send({ do: 'confirm' }), true)
  assert.equal(desk.send({ do: 'cancel' }), true)
  assert.equal(said.join(' '), 'confirmed cancelled')

  done()
  assert.equal(desk.asking, false)
  assert.equal(desk.send({ do: 'confirm' }), false)
})
