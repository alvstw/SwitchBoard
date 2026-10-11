import assert from 'node:assert/strict'
import { test } from 'node:test'
import { OnDemand } from './ondemand.ts'

interface Ask {
  signal: AbortSignal
  answer: (value: string) => void
  fail: (error: unknown) => void
}

/** Something to ask that answers when the test says, and counts how often it was asked. */
function asked(): { asks: Ask[]; load: (signal: AbortSignal) => Promise<string> } {
  const asks: Ask[] = []
  return {
    asks,
    load: (signal) =>
      new Promise<string>((answer, fail) => {
        asks.push({ signal, answer, fail })
      }),
  }
}

/** Lets everything that is already due happen: the end of the turn, and the promises that hang on it. */
function settle(): Promise<void> {
  return new Promise((resolve) => {
    setImmediate(resolve)
  })
}

function askAt(asks: Ask[], index: number): Ask {
  const ask = asks[index]
  assert.ok(ask !== undefined, `there is no ask ${String(index)}`)
  return ask
}

await test('it is asked once when the page is opened, and not before', async () => {
  const { asks, load } = asked()
  const audit = new OnDemand(load, () => 1000)

  await settle()
  assert.equal(asks.length, 0)
  assert.deepEqual(audit.read(), { data: null, error: null, at: null, asking: false })

  audit.open()
  await settle()
  assert.equal(asks.length, 1)
  assert.equal(audit.read().asking, true)

  askAt(asks, 0).answer('first')
  await settle()
  assert.deepEqual(audit.read(), { data: 'first', error: null, at: 1000, asking: false })
  assert.equal(asks.length, 1)
})

// The leak audit makes the daemon read the engine four times, and the product promises that nothing asks for
// it on a timer. Nothing here plants one, so there is nothing that could fire later, however long the page
// stays open; and nothing here listens for the tab being shown again, since there is no document to listen to.
await test('nothing asks again by itself: no timer is ever set, whatever happens and however long the page is open', async (t) => {
  let planted = 0
  const plant = (): number => {
    planted += 1
    return 0
  }
  t.mock.method(globalThis, 'setTimeout', plant)
  t.mock.method(globalThis, 'setInterval', plant)
  assert.equal(typeof globalThis.document, 'undefined')

  const { asks, load } = asked()
  const audit = new OnDemand(load)
  const seen: boolean[] = []
  audit.subscribe(() => seen.push(audit.read().asking))

  audit.open()
  await settle()
  askAt(asks, 0).answer('first')
  await settle()
  audit.ask()
  await settle()
  askAt(asks, 1).fail(new Error('made up'))
  await settle()

  // Drawn again and again, as a page is once a second for its clock: reading what was asked asks nothing.
  for (let drawn = 0; drawn < 1000; drawn += 1) {
    audit.read()
  }

  await settle()
  audit.close()
  await settle()

  assert.equal(planted, 0)
  assert.equal(asks.length, 2)
  assert.deepEqual(seen, [true, false, true, false])
})

await test('asking again asks once more, and nothing is asked while an ask is still on its way', async () => {
  const { asks, load } = asked()
  const audit = new OnDemand(load)
  audit.open()
  await settle()

  // A press, a second press, a key held down: one ask is on its way, and it stays one.
  assert.equal(audit.ask(), false)
  assert.equal(audit.ask(), false)
  await settle()
  assert.equal(asks.length, 1)

  askAt(asks, 0).answer('first')
  await settle()
  assert.equal(audit.ask(), true)
  assert.equal(audit.ask(), false)
  await settle()
  assert.equal(asks.length, 2)

  askAt(asks, 1).answer('second')
  await settle()
  assert.equal(audit.read().data, 'second')
})

// React, while developing, opens a page, closes it, and opens it again within one turn.
await test('a page that is opened, closed, and opened again within one turn asks once', async () => {
  const { asks, load } = asked()
  const audit = new OnDemand(load)

  audit.open()
  audit.close()
  audit.open()
  await settle()

  assert.equal(asks.length, 1)
  assert.equal(askAt(asks, 0).signal.aborted, false)
})

await test('a page that was closed asks nothing: not at the end of the turn, and not when asked again', async () => {
  const { asks, load } = asked()
  const audit = new OnDemand(load)

  audit.open()
  audit.close()
  await settle()
  assert.equal(asks.length, 0)

  assert.equal(audit.ask(), false)
  await settle()
  assert.equal(asks.length, 0)
})

await test('closing the page gives up the ask that is on its way, and what comes of it is not taken', async () => {
  const { asks, load } = asked()
  const audit = new OnDemand(load)
  audit.open()
  await settle()

  audit.close()
  assert.equal(askAt(asks, 0).signal.aborted, true)
  assert.equal(audit.read().asking, false)

  askAt(asks, 0).answer('too late')
  await settle()
  assert.deepEqual(audit.read(), { data: null, error: null, at: null, asking: false })

  // Opened again, it is asked again: opening the page is one of the two times it is asked.
  audit.open()
  await settle()
  assert.equal(asks.length, 2)
})

// When asking again fails, what was read before stays, with the instant it was read, and the failure beside it.
await test('a failed ask keeps the last answer and the instant it was read, with why the ask failed', async () => {
  const { asks, load } = asked()
  let now = 1000
  const audit = new OnDemand(load, () => now)
  const away = new Error('the engine is away')

  audit.open()
  await settle()
  askAt(asks, 0).answer('first')
  await settle()

  now = 9000
  audit.ask()
  await settle()
  askAt(asks, 1).fail(away)
  await settle()
  assert.deepEqual(audit.read(), { data: 'first', error: away, at: 1000, asking: false })

  // And a first ask that fails leaves nothing to show but the failure.
  const never = new OnDemand<string>(() => Promise.reject(away))
  never.open()
  await settle()
  assert.deepEqual(never.read(), { data: null, error: away, at: null, asking: false })
})

await test('what was asked is the same thing until it changes, so that drawing it again changes nothing', async () => {
  const { asks, load } = asked()
  const audit = new OnDemand(load)
  const before = audit.read()
  assert.equal(audit.read(), before)

  audit.open()
  await settle()
  const asking = audit.read()
  assert.notEqual(asking, before)
  assert.equal(audit.read(), asking)

  let told = 0
  const stop = audit.subscribe(() => {
    told += 1
  })
  askAt(asks, 0).answer('first')
  await settle()
  assert.equal(told, 1)

  stop()
  audit.ask()
  await settle()
  assert.equal(told, 1)
})
