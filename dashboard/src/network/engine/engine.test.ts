import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ControllerExposure, ControllerTransport, EngineStatus, EngineUi } from '../../api.ts'
import { factsOf, isLocalUrl, lifetimeOf, meaningOfExposure, meaningOfTransport, mostTellingFact, statusOfController, warnOfController } from './engine.ts'

function engine(controller: EngineStatus['controller'], more: Partial<EngineStatus> = {}): EngineStatus {
  return { version: '1.19.31', mode: 'Rule', tunnel: { enabled: true, device: 'utun4', stack: 'system' }, inbound: { proxyPort: 17890, allowLan: false }, controller, outboundInterface: null, ipv6Enabled: false, ...more }
}

const Exclusive: EngineStatus['controller'] = { transport: 'UnixSocket', exposure: 'Closed', isExclusive: true }
const Open: EngineStatus['controller'] = { transport: 'LoopbackTcp', exposure: 'Open', isExclusive: false }
const Closed: EngineUi = { state: 'Closed', address: null, url: null, expiresAt: null }

// SwitchBoard's tokens guard the engine only while nothing else can reach the engine's controller.
await test('the controller is as it should be only while it is exclusive, and the warning lasts as long as it is not', () => {
  assert.equal(statusOfController(Exclusive), 'up')
  assert.equal(warnOfController(Exclusive), '')
  assert.equal(statusOfController(Open), 'down')
  assert.match(warnOfController(Open), /can be reached without SwitchBoard \(exposure: Open\)/)
  assert.match(warnOfController(Open), /Anything on this Mac can steer the engine directly/)
  assert.equal(statusOfController({ transport: 'LoopbackTcp', exposure: 'SecretProtected', isExclusive: false }), 'attention')
  assert.equal(statusOfController({ transport: 'Unknown', exposure: 'Unknown', isExclusive: false }), 'unknown')
})

await test('every exposure and transport has a meaning of its own, and an unknown name says so', () => {
  const exposures: ControllerExposure[] = ['Unknown', 'Closed', 'SecretProtected', 'Open']
  const transports: ControllerTransport[] = ['Unknown', 'UnixSocket', 'LoopbackTcp']

  assert.equal(new Set(exposures.map(meaningOfExposure)).size, exposures.length)
  assert.equal(new Set(transports.map(meaningOfTransport)).size, transports.length)
  assert.match(meaningOfExposure('Tunnelled' as ControllerExposure), /does not know this name/)
})

await test('the engine’s facts are rows, each with the API’s own value', () => {
  const facts = factsOf(engine(Exclusive), Closed)

  assert.deepEqual(facts.map((fact) => fact.id), ['controller', 'ui', 'version', 'mode', 'tunnel', 'inbound', 'outboundInterface', 'ipv6Enabled'])
  assert.deepEqual(facts.map((fact) => fact.value), ['exclusive', 'Closed', '1.19.31', 'Rule', 'enabled', '17890', 'not reported', 'not enabled'])
  assert.equal(facts.find((fact) => fact.id === 'tunnel')?.facts, 'utun4 · stack system')
  assert.equal(facts.find((fact) => fact.id === 'inbound')?.facts, 'this Mac only')
})

// The words are the model's: the proxy port, never the engine's own name for it; the engine, never "core".
await test('the facts are named in SwitchBoard’s words', () => {
  const names = factsOf(engine(Exclusive), Closed).map((fact) => fact.name)

  assert.ok(names.includes('Proxy port'))
  assert.ok(names.includes('Engine UI'))
  assert.ok(names.every((name) => !/mixed|core|dashboard/i.test(name)))
})

await test('a fact that is a state carries a status, and a plain value carries none', () => {
  const facts = factsOf(engine(Open, { inbound: { proxyPort: 7, allowLan: true }, tunnel: { enabled: false, device: null, stack: null } }), { state: 'Open', address: '127.0.0.1:9091', url: null, expiresAt: null })
  const status = (id: string) => facts.find((fact) => fact.id === id)?.status

  assert.equal(status('controller'), 'down')
  assert.equal(status('ui'), 'attention')
  assert.equal(status('inbound'), 'attention')
  assert.equal(status('tunnel'), 'idle')
  assert.equal(status('version'), null)
  assert.equal(factsOf(engine(Exclusive), null).find((fact) => fact.id === 'ui')?.value, 'not read')
})

await test('the page opens on the first fact that is not as it should be, and otherwise on the controller', () => {
  assert.equal(mostTellingFact(factsOf(engine(Exclusive), Closed)), 'controller')
  assert.equal(mostTellingFact(factsOf(engine(Exclusive), { state: 'Open', address: null, url: null, expiresAt: null })), 'ui')
  assert.equal(mostTellingFact(factsOf(engine(Open), { state: 'Open', address: null, url: null, expiresAt: null })), 'controller')
})

// The daemon takes 1 to 480 whole minutes. What is typed is checked here only so that the call is not made in vain.
await test('a lifetime is whole minutes from 1 to 480, and anything else is not one', () => {
  assert.deepEqual(['1', '30', '480', ' 45 '].map(lifetimeOf), [1, 30, 480, 45])
  assert.deepEqual(['0', '481', '', '-5', '1.5', '3e2', 'thirty', '0030x'].map(lifetimeOf), [null, null, null, null, null, null, null, null])
})

// A link is offered only to this Mac. Anything else the daemon might report is shown as plain text.
await test('only an address on this Mac, over http, is offered as a link', () => {
  for (const local of ['http://127.0.0.1:9091/ui', 'http://localhost:9091/', 'http://[::1]:9091/ui']) {
    assert.equal(isLocalUrl(local), true, local)
  }

  for (const other of ['https://127.0.0.1:9091/', 'http://example.com/', 'http://127.0.0.1.example.com/', 'javascript:alert(1)', 'http://127.0.0.1@example.com/', 'file:///etc/passwd', 'not a url', '']) {
    assert.equal(isLocalUrl(other), false, other)
  }
})
