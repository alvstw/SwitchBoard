import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Modules, Pages, formatAddress, pageOf, parseAddress, rowIn, titleOfOwner } from './address.ts'

await test('every page is found at its own address, and home is where nothing is written', () => {
  for (const page of Pages) {
    assert.deepEqual(parseAddress(formatAddress(page.id)), { page: page.id, rest: [] }, page.id)
  }

  for (const empty of ['', '#', '#/', '/', '#//']) {
    assert.deepEqual(parseAddress(empty), { page: 'home', rest: [] }, empty)
  }
})

// A page's address, its route in the API, and its command word are the same words in the same order.
await test('a page is addressed by its owner first, in the words of its route', () => {
  assert.equal(formatAddress('network'), '#/network')
  assert.equal(formatAddress('network/routing'), '#/network/routing')
  assert.equal(formatAddress('network/engine'), '#/network/engine')
  assert.equal(formatAddress('network/leaks'), '#/network/leaks')
  assert.equal(formatAddress('network/routes'), '#/network/routes')
  assert.equal(formatAddress('machine/posture'), '#/machine/posture')
  assert.equal(formatAddress('platform/access'), '#/platform/access')
  assert.equal(formatAddress('platform/audit'), '#/platform/audit')
  assert.equal(pageOf('network').title, 'Managed network')
  assert.ok(Pages.every((page) => !/tunnel/i.test(page.title) && !page.words.includes('tunnel')))
})

await test('the longest page that begins an address is the page, and what follows names a row on it', () => {
  assert.deepEqual(parseAddress('#/network/signals/EngineDns'), { page: 'network', rest: ['signals', 'EngineDns'] })
  assert.deepEqual(parseAddress('#/network/routing/proxy-groups/Streaming'), { page: 'network/routing', rest: ['proxy-groups', 'Streaming'] })
  assert.deepEqual(parseAddress('#/network/engine/ui'), { page: 'network/engine', rest: ['ui'] })
  assert.deepEqual(parseAddress('#/network/leaks/findings/Udp'), { page: 'network/leaks', rest: ['findings', 'Udp'] })
  assert.deepEqual(parseAddress('#/network/routes/checks/AroundTunnel'), { page: 'network/routes', rest: ['checks', 'AroundTunnel'] })
  assert.deepEqual(parseAddress(formatAddress('network/routes', ['changes', '2026-10-11T06:52:00Z'])), { page: 'network/routes', rest: ['changes', '2026-10-11T06:52:00Z'] })
  assert.deepEqual(parseAddress('#/machine/posture/RemoteLogin'), { page: 'machine/posture', rest: ['RemoteLogin'] })
  assert.deepEqual(parseAddress('#/platform/audit/8f1c'), { page: 'platform/audit', rest: ['8f1c'] })
})

await test('an address that begins with no page is no page, and is never taken for home', () => {
  assert.equal(parseAddress('#/observe/health').page, null)
  assert.equal(parseAddress('#/platform').page, null)
  assert.equal(parseAddress('#/machine').page, null)
  assert.equal(parseAddress('#/network-x').page, null)
  assert.equal(parseAddress('#/Network').page, null)
  assert.equal(parseAddress('#/network/%E0%A4%A').page, null)
})

// A name the engine gave goes into an address as one escaped segment, and comes back whole.
await test('a name with a slash, a space, or a hash in it stays one segment and cannot change the page', () => {
  for (const name of ['a/b', '../../platform/audit', 'Proxy #1 ?x=1', '节点 01', '%2F']) {
    const written = formatAddress('network/routing', ['proxy-groups', name])
    assert.equal(written.split('/').length, 5, written)
    assert.deepEqual(parseAddress(written), { page: 'network/routing', rest: ['proxy-groups', name] })
  }
})

await test('a row is named by its collection and its id, and by nothing else', () => {
  assert.equal(rowIn(['signals', 'EngineDns'], 'signals'), 'EngineDns')
  assert.equal(rowIn(['changes', 'x'], 'signals'), null)
  assert.equal(rowIn(['signals'], 'signals'), null)
  assert.equal(rowIn(['signals', 'a', 'b'], 'signals'), null)
  assert.equal(rowIn([], 'signals'), null)
})

await test('every page has a digit of its own, in the order of the rail', () => {
  assert.deepEqual(Pages.map((page) => page.key), ['1', '2', '3', '4', '5', '6', '7', '8', '9'])
  assert.deepEqual(Pages.map((page) => page.owner), [null, 'network', 'network', 'network', 'network', 'network', 'machine', 'platform', 'platform'])
})

// The rail is the system's own tree: the modules and their features, then the platform. A page's address
// begins with its owner's word, as its route does.
await test('every module is in the rail with its pages, and a page is addressed under its owner', () => {
  assert.deepEqual([...Modules], ['network', 'machine'])
  assert.deepEqual(Modules.map(titleOfOwner), ['Network', 'Machine'])
  assert.deepEqual(Pages.filter((page) => page.owner === 'machine').map((page) => page.title), ['Posture'])
  assert.deepEqual(Pages.filter((page) => page.owner === 'network').map((page) => page.title), ['Managed network', 'Routing', 'Engine', 'Leaks', 'Routes'])
  for (const page of Pages.filter((candidate) => candidate.owner !== null)) {
    assert.equal(page.words[0], page.owner, page.id)
    assert.equal(page.id, page.words.join('/'))
  }

  assert.ok(Pages.every((page) => page.owner === null || page.owner === 'platform' || Modules.includes(page.owner)))
})

// Routing is where traffic is sent once it is in the engine: its proxy groups. Routes are this Mac's own, in the
// kernel's table. The two stand in one list, so the page for the second says whose routes they are.
await test('Routes comes after Leaks, and says that the routes are this Mac’s own', () => {
  const titles = Pages.map((page) => page.title)

  assert.equal(titles.indexOf('Routes'), titles.indexOf('Leaks') + 1)
  assert.deepEqual([pageOf('network/routes').title, pageOf('network/routes').words, pageOf('network/routes').owner], ['Routes', ['network', 'routes'], 'network'])
  assert.match(pageOf('network/routes').answers, /^This Mac’s own routes/)
  assert.match(pageOf('network/routes').answers, /around the tunnel/)
})

// "Audit" by itself is the audit trail. The page that shows the leak audit is called Leaks, and says so.
await test('only the audit trail’s page is called Audit', () => {
  assert.deepEqual(Pages.filter((page) => /audit/i.test(page.title)).map((page) => page.id), ['platform/audit'])
  assert.match(pageOf('network/leaks').answers, /leak audit/)
})
