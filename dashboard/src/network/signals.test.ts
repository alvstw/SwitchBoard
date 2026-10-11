import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { DiagnosisChange, NetworkSignal, ProbeKind, SignalReading } from '../api.ts'
import { Hops, Stretches, coverageOf, groupSignals, mostTelling, questionOf, sightingsOf, statusOfSignal, stretchOf, summarise } from './signals.ts'

const Probes: ProbeKind[] = [
  'GuardEffect',
  'LinkPrimary',
  'DirectEngine',
  'DirectOwn',
  'EngineProcess',
  'EngineController',
  'EngineTunnel',
  'EngineDns',
  'ExitSelected',
  'ExitAny',
  'ClientProxy',
  'ClientTunnel',
]

function signal(probe: string, reading: SignalReading, failing = false): NetworkSignal {
  return { probe: probe as ProbeKind, reading, since: null, failingForSeconds: 0, failing }
}

await test('every probe the API names is placed on exactly one stretch, and has a question', () => {
  for (const probe of Probes) {
    assert.equal(Stretches.filter((stretch) => stretch.probes.includes(probe)).length, 1, probe)
    assert.ok(questionOf(probe).endsWith('?') || questionOf(probe).endsWith('.'), probe)
  }

  assert.equal(Stretches.flatMap((stretch) => stretch.probes).length, Probes.length)
})

await test('the signals are grouped by stretch, the path first and the guard and the direct path after it', () => {
  // Given in the order the API lists its probes, which is not the order of the path.
  const groups = groupSignals(Probes.map((probe) => signal(probe, 'Up')))

  assert.deepEqual(groups.map((group) => group.stretch.name), ['End to end', 'Exits', 'Engine', 'Link', 'Guard', 'Direct path'])
  assert.deepEqual(groups[0]?.signals.map((entry) => entry.probe), ['ClientTunnel', 'ClientProxy'])
  assert.deepEqual(groups[2]?.signals.map((entry) => entry.probe), ['EngineProcess', 'EngineController', 'EngineTunnel', 'EngineDns'])
})

await test('a stretch with no signal is left out, and no signal is ever dropped', () => {
  const groups = groupSignals([signal('EngineDns', 'Up'), signal('LinkPrimary', 'Down')])

  assert.deepEqual(groups.map((group) => group.stretch.name), ['Engine', 'Link'])
  assert.deepEqual(groupSignals([]), [])
})

// The daemon may gain a probe before the dashboard knows it. It is listed, in a group that says what it is.
await test('a probe the dashboard does not know is kept, in a group of its own at the end', () => {
  const groups = groupSignals([signal('PassiveTraffic', 'Down'), signal('LinkPrimary', 'Up')])

  assert.deepEqual(groups.map((group) => group.stretch.name), ['Link', 'Not placed'])
  assert.equal(groups[1]?.signals[0]?.probe, 'PassiveTraffic')
  assert.equal(stretchOf('PassiveTraffic').name, 'Not placed')
  assert.deepEqual(coverageOf('PassiveTraffic'), { covers: [], passes: [] })
  assert.match(questionOf('PassiveTraffic'), /does not know this probe/)
  assert.equal(stretchOf('toString').name, 'Not placed')
})

await test('a group is summed up by how many of those asked are up, and by its worst signal', () => {
  const exits = groupSignals([signal('ExitSelected', 'Down'), signal('ExitAny', 'NotAsked')]).map((group) => [group.summary, group.status])
  const engine = groupSignals([signal('EngineProcess', 'Up'), signal('EngineController', 'Unknown'), signal('EngineDns', 'Up')]).map((group) => [group.summary, group.status])

  assert.deepEqual(exits, [['0 of 1 asked Up \u00b7 1 NotAsked', 'down']])
  assert.deepEqual(engine, [['2 of 3 asked Up', 'unknown']])
  assert.equal(summarise([signal('DirectEngine', 'NotAsked'), signal('DirectOwn', 'NotAsked')]), 'none asked')
})

// Proof has to be current: a signal that is up while its latest answer failed is not shown as up.
await test('a signal that is up while its latest answer failed calls for attention', () => {
  assert.equal(statusOfSignal(signal('ClientProxy', 'Up')), 'up')
  assert.equal(statusOfSignal(signal('ClientProxy', 'Up', true)), 'attention')
  assert.equal(statusOfSignal(signal('ClientProxy', 'Down', true)), 'down')
  assert.equal(statusOfSignal(signal('ClientProxy', 'Unknown')), 'unknown')
})

await test('a page opens on the first signal that is down, then on one that calls for attention, then on the first', () => {
  assert.equal(mostTelling([signal('LinkPrimary', 'Up'), signal('EngineController', 'Down'), signal('ClientProxy', 'Intercepted')]), 'EngineController')
  assert.equal(mostTelling([signal('LinkPrimary', 'Up'), signal('DirectOwn', 'Intercepted'), signal('ExitSelected', 'Up')]), 'DirectOwn')
  assert.equal(mostTelling([signal('LinkPrimary', 'Up'), signal('ClientProxy', 'Up')]), 'ClientProxy')
  assert.equal(mostTelling([signal('ExitAny', 'Unknown'), signal('ExitSelected', 'NotAsked')]), 'ExitSelected')
  assert.equal(mostTelling([]), null)
})

await test('a probe covers hops of the path in order, and the direct path passes by the exit', () => {
  for (const probe of Probes) {
    const { covers, passes } = coverageOf(probe)
    const positions = covers.map((hop) => Hops.indexOf(hop))
    assert.deepEqual(positions, [...positions].sort((a, b) => a - b), probe)
    assert.ok(passes.every((hop) => !covers.includes(hop)), probe)
  }

  assert.deepEqual(coverageOf('ClientTunnel').covers, [...Hops])
  assert.deepEqual(coverageOf('DirectOwn'), { covers: ['Link', 'Internet'], passes: ['Exit'] })
  assert.deepEqual(coverageOf('GuardEffect').covers, [])
})

await test('what a signal read at each change of diagnosis is its only history, newest first', () => {
  const change = (at: string, diagnosis: string, signals: NetworkSignal[]): DiagnosisChange => ({
    at,
    previous: null,
    diagnosis: diagnosis as DiagnosisChange['diagnosis'],
    wouldFollow: 'Nothing',
    settling: false,
    network: 'NotAsked',
    signals,
  })
  const changes = [
    change('2026-10-11T06:31:44Z', 'Online', [signal('ExitSelected', 'Up')]),
    change('2026-10-11T06:29:34Z', 'ExitDown', [signal('ExitSelected', 'Down', true), signal('ExitAny', 'Up')]),
    change('2026-10-11T06:00:00Z', 'Settling', [signal('LinkPrimary', 'Up')]),
  ]

  assert.deepEqual(sightingsOf('ExitSelected', changes), [
    { at: '2026-10-11T06:31:44Z', diagnosis: 'Online', reading: 'Up', failing: false },
    { at: '2026-10-11T06:29:34Z', diagnosis: 'ExitDown', reading: 'Down', failing: true },
  ])
  assert.deepEqual(sightingsOf('GuardEffect', changes), [])
})
