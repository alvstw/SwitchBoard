import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { PageId } from './address.ts'
import { Pages } from './address.ts'
import type { KeyContext, KeyPress, PageAction } from './keys.ts'
import { keyOf, keysTakenOn, listKeys, resolveKey } from './keys.ts'

function press(key: string, more: Partial<KeyPress> = {}): KeyPress {
  return { key, meta: false, ctrl: false, alt: false, repeat: false, ...more }
}

function on(page: PageId | null, more: Partial<KeyContext> = {}): KeyContext {
  return { page, typing: false, onControl: false, asking: false, dialog: false, ...more }
}

await test('a digit opens a page from anywhere', () => {
  for (const page of Pages) {
    assert.deepEqual(resolveKey(press(page.key), on('home')), { do: 'go', page: page.id })
    assert.deepEqual(resolveKey(press(page.key), on(null)), { do: 'go', page: page.id })
  }

  assert.deepEqual(resolveKey(press('5'), on('home')), { do: 'go', page: 'network/leaks' })
  assert.deepEqual(resolveKey(press('6'), on('home')), { do: 'go', page: 'network/routes' })
  assert.deepEqual(resolveKey(press('7'), on('home')), { do: 'go', page: 'machine/posture' })
  assert.deepEqual(resolveKey(press('9'), on('home')), { do: 'go', page: 'platform/audit' })
  assert.equal(resolveKey(press('0'), on('home')), null)
})

await test('the arrows move the chosen row, go into it, and come back out; so do the letters beside them', () => {
  assert.deepEqual(resolveKey(press('ArrowDown'), on('network')), { do: 'move', by: 1 })
  assert.deepEqual(resolveKey(press('j'), on('network')), { do: 'move', by: 1 })
  assert.deepEqual(resolveKey(press('ArrowUp'), on('network')), { do: 'move', by: -1 })
  assert.deepEqual(resolveKey(press('k'), on('network')), { do: 'move', by: -1 })
  assert.deepEqual(resolveKey(press('ArrowRight'), on('network/routing')), { do: 'into' })
  assert.deepEqual(resolveKey(press('Enter'), on('home')), { do: 'into' })
  assert.deepEqual(resolveKey(press('ArrowLeft'), on('network/routing')), { do: 'out' })
  assert.deepEqual(resolveKey(press('Escape'), on('network/routing')), { do: 'out' })
  assert.deepEqual(resolveKey(press('Home'), on('home')), { do: 'edge', to: 'first' })
  assert.deepEqual(resolveKey(press('G'), on('home')), { do: 'edge', to: 'last' })
})

await test('the slash filters, the question mark lists the keys, and the brace shows the calls', () => {
  assert.deepEqual(resolveKey(press('/'), on('platform/audit')), { do: 'filter' })
  assert.deepEqual(resolveKey(press('?'), on('platform/audit')), { do: 'keys' })
  assert.deepEqual(resolveKey(press('{'), on('platform/audit')), { do: 'sources' })
  assert.deepEqual(resolveKey(press('r'), on('platform/audit')), { do: 'ask-again' })
  assert.deepEqual(resolveKey(press('t'), on('platform/audit')), { do: 'theme' })
})

// The browser's and the system's own shortcuts stay theirs: reload, find, back, the address bar.
await test('a press with a modifier is never taken', () => {
  for (const modifier of [{ meta: true }, { ctrl: true }, { alt: true }]) {
    for (const key of ['r', '1', 'ArrowLeft', 'k', 'Enter', '/']) {
      assert.equal(resolveKey(press(key, modifier), on('home')), null)
    }
  }
})

await test('in a field every key is text, except the one that leaves it', () => {
  for (const key of ['1', 'j', 'r', 't', '/', '?', 'm', 'ArrowDown', 'Enter']) {
    assert.equal(resolveKey(press(key), on('network', { typing: true })), null, key)
  }

  assert.deepEqual(resolveKey(press('Escape'), on('network', { typing: true })), { do: 'out' })
})

// A button that has the focus answers Enter by itself. Were the key taken as well, one press would act twice.
await test('enter and space on a button or a link are left to it', () => {
  assert.equal(resolveKey(press('Enter'), on('home', { onControl: true })), null)
  assert.equal(resolveKey(press(' '), on('home', { onControl: true })), null)
  assert.equal(resolveKey(press('Enter'), on('network', { onControl: true, asking: true })), null)
  assert.deepEqual(resolveKey(press('ArrowDown'), on('home', { onControl: true })), { do: 'move', by: 1 })
})

await test('a page’s own key works on that page and on no other', () => {
  const own: [PageAction, PageId][] = [
    ['recovery-mode', 'network'],
    ['select', 'network/routing'],
    ['engine-ui-open', 'network/engine'],
    ['engine-ui-close', 'network/engine'],
    ['forget-token', 'platform/access'],
  ]
  for (const [action, page] of own) {
    assert.deepEqual(resolveKey(press(keyOf(action)), on(page)), { do: 'act', action })
    for (const other of Pages.filter((candidate) => candidate.id !== page)) {
      assert.notDeepEqual(resolveKey(press(keyOf(action)), on(other.id)), { do: 'act', action })
    }
  }
})

// A change is asked for and then confirmed. While it waits, two keys answer it and nothing else happens: no
// page is opened under it, and no second change is asked for.
await test('while a change waits, enter confirms it, escape cancels it, and every other key does nothing', () => {
  const waiting = on('network', { asking: true })

  assert.deepEqual(resolveKey(press('Enter'), waiting), { do: 'confirm' })
  assert.deepEqual(resolveKey(press('Escape'), waiting), { do: 'cancel' })
  for (const key of ['1', '3', 'm', 'j', 'ArrowDown', 'r', '/', '{', 't']) {
    assert.equal(resolveKey(press(key), waiting), null, key)
  }
})

// The press that asks must not also answer: a key held down repeats, and a repeat confirms nothing.
await test('a key that is held down neither asks for a change nor confirms one', () => {
  assert.equal(resolveKey(press('Enter', { repeat: true }), on('network', { asking: true })), null)
  assert.equal(resolveKey(press('m', { repeat: true }), on('network')), null)
  assert.equal(resolveKey(press('s', { repeat: true }), on('network/routing')), null)
  assert.deepEqual(resolveKey(press('ArrowDown', { repeat: true }), on('network')), { do: 'move', by: 1 })
})

// On the leaks page asking again asks for the leak audit, and each ask makes the daemon read the engine four
// times. One press is one ask: a key that is held down asks once.
await test('a key that is held down asks again once, and not for as long as it is held', () => {
  for (const page of Pages) {
    assert.deepEqual(resolveKey(press('r'), on(page.id)), { do: 'ask-again' }, page.id)
    assert.equal(resolveKey(press('r', { repeat: true }), on(page.id)), null, page.id)
  }
})

await test('while a dialog is open the keys are the dialog’s', () => {
  for (const key of ['1', 'j', 'Escape', 'Enter', '?', 'm']) {
    assert.equal(resolveKey(press(key), on('network', { dialog: true })), null, key)
  }
})

await test('no two actions share a key on any page', () => {
  for (const page of Pages) {
    const taken = keysTakenOn(page.id)
    assert.equal(new Set(taken).size, taken.length, `${page.id}: ${taken.join(' ')}`)
  }
})

// Every action shows its key: the list behind '?' is made from the same table the keys are read from.
await test('the list of keys names every page and every action a page has', () => {
  const sections = listKeys()
  const said = sections.flatMap((section) => section.lines.map((line) => line.says))
  const shown = sections.flatMap((section) => section.lines.flatMap((line) => line.keys))

  for (const page of Pages) {
    assert.ok(said.includes(page.title), page.title)
    assert.ok(shown.includes(page.key), page.key)
  }

  for (const action of ['recovery-mode', 'select', 'engine-ui-open', 'engine-ui-close', 'forget-token'] as const) {
    assert.ok(shown.includes(keyOf(action)), action)
  }

  assert.ok(said.every((line) => line.length > 0))
})
