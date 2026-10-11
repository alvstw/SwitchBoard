import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Diagnosis, FollowUp, ManagedNetworkState, NetworkSignal, ProbeKind, RecoveryMode, SignalReading } from '../api.ts'
import { Statuses, shapeOf } from '../lib/status.ts'
import {
  describeEvidence,
  describeFailing,
  describeSignal,
  describeTakingUp,
  formatSeconds,
  meaningOfDiagnosis,
  meaningOfFollowUp,
  meaningOfMode,
  meaningOfNetworkState,
  meaningOfReading,
  meaningOfSwitchingTo,
  otherMode,
  paceOf,
  statusOfDiagnosis,
  statusOfReading,
} from './watch.ts'

const Diagnoses: Diagnosis[] = [
  'Stopped',
  'Unguarded',
  'EngineDown',
  'TunnelDown',
  'Settling',
  'OfflineNoLink',
  'OfflineSignInPage',
  'OfflineNoInternet',
  'ExitDown',
  'ExitsStalled',
  'PathBroken',
  'Online',
  'Unclear',
]
const Readings: SignalReading[] = ['NotAsked', 'Unknown', 'Up', 'Down', 'Intercepted']
const FollowUps: FollowUp[] = ['Nothing', 'Burst', 'RestoreGuard', 'SoftResetThenRecovery', 'Recovery']
const NetworkStates: ManagedNetworkState[] = ['NotAsked', 'Unknown', 'Stopped', 'Sealed', 'Running']

function signal(probe: ProbeKind, reading: SignalReading, failingForSeconds = 0, failing = failingForSeconds > 0): NetworkSignal {
  return { probe, reading, since: null, failingForSeconds, failing }
}

await test('every diagnosis, follow-up, reading, and state has a meaning, and no two of a kind share one', () => {
  for (const meanings of [Diagnoses.map(meaningOfDiagnosis), FollowUps.map(meaningOfFollowUp), Readings.map(meaningOfReading), NetworkStates.map(meaningOfNetworkState)]) {
    assert.ok(meanings.every((meaning) => meaning.length > 0))
    assert.equal(new Set(meanings).size, meanings.length)
  }
})

await test('only everything being up is up, and only a fault on this Mac is down', () => {
  assert.deepEqual(Diagnoses.filter((diagnosis) => statusOfDiagnosis(diagnosis) === 'up'), ['Online'])
  assert.deepEqual(Diagnoses.filter((diagnosis) => statusOfDiagnosis(diagnosis) === 'down'), ['Unguarded', 'EngineDown', 'TunnelDown', 'ExitsStalled', 'PathBroken'])
  assert.deepEqual(Diagnoses.filter((diagnosis) => statusOfDiagnosis(diagnosis) === 'attention'), ['OfflineNoLink', 'OfflineSignInPage', 'OfflineNoInternet', 'ExitDown'])
  assert.equal(statusOfDiagnosis('Stopped'), 'idle')
  assert.equal(statusOfDiagnosis(null), 'unknown')
})

// An unknown signal never counts as down, and it never looks like one either.
await test('a reading that is unknown or not asked never looks like a failure', () => {
  assert.deepEqual(Readings.map(statusOfReading), ['notAsked', 'unknown', 'up', 'down', 'attention'])
})

// The daemon may come to name a state this dashboard was not built with. It is shown as given, never as a
// failure and never as something it is not.
await test('a name the dashboard does not know is unknown, and says so', () => {
  const later = 'ExitQuarantined' as Diagnosis
  const reading = 'Degraded' as SignalReading

  assert.equal(statusOfDiagnosis(later), 'unknown')
  assert.equal(statusOfReading(reading), 'unknown')
  assert.match(meaningOfDiagnosis(later), /does not know this name/)
  assert.match(meaningOfReading(reading), /does not know this name/)
  assert.match(meaningOfFollowUp('Reinstall' as FollowUp), /does not know this name/)
  assert.equal(statusOfDiagnosis('constructor' as Diagnosis), 'unknown')
})

await test('every status has a shape of its own, so that colour is never all that tells them apart', () => {
  const shapes = Statuses.map(shapeOf)

  assert.equal(new Set(shapes).size, Statuses.length)
  assert.ok(shapes.every((shape) => shape.length === 1))
})

await test('seconds are shown to a tenth and not rounded further', () => {
  assert.deepEqual([0, 0.04, 9.96, 12, 12.34, 3600.5].map(formatSeconds), ['0 s', '0 s', '10 s', '12 s', '12.3 s', '3600.5 s'])
})

await test('a signal is described by its probe, its reading, and for how long it has failed', () => {
  assert.equal(describeSignal(signal('EngineController', 'Up')), 'EngineController Up')
  assert.equal(describeSignal(signal('EngineController', 'Down', 12.5)), 'EngineController Down, failing for 12.5 s')
})

// A signal that is up while its latest answer failed proves nothing, and that is said.
await test('a signal that is up and failing is told apart from one that is up', () => {
  assert.equal(describeFailing(signal('DirectEngine', 'Up')), '')
  assert.equal(describeFailing(signal('DirectEngine', 'Up', 0, true)), 'last answer failed')
  assert.equal(describeFailing(signal('DirectEngine', 'Down', 0, true)), '')
  assert.equal(describeSignal(signal('DirectEngine', 'Up', 0, true)), 'DirectEngine Up, last answer failed')
  assert.equal(describeEvidence([signal('DirectEngine', 'Up', 0, true), signal('ClientProxy', 'Up')]), 'DirectEngine Up, last answer failed')
})

await test('the evidence names the signals that were asked and were not up', () => {
  const signals = [signal('EngineController', 'Down', 11), signal('ExitSelected', 'Unknown'), signal('ClientProxy', 'Up'), signal('GuardEffect', 'NotAsked')]

  assert.equal(describeEvidence(signals), 'EngineController Down, failing for 11 s, ExitSelected Unknown')
  assert.equal(describeEvidence([signal('ClientProxy', 'Up'), signal('ExitSelected', 'Up'), signal('GuardEffect', 'NotAsked')]), 'All 2 signals that are asked are Up.')
  assert.equal(describeEvidence([signal('GuardEffect', 'NotAsked')]), 'No probe is asked.')
  assert.equal(describeEvidence([]), 'No probe is asked.')
})

const Modes: RecoveryMode[] = ['Off', 'Watch']

// Switching a mode on makes the daemon send requests of its own, and switching it off drops what it knew.
// What each brings is there to be said, and names the mode it is about. That it is said before a change is
// sent, and that the change waits for a confirmation, is the component's, and is checked in a browser.
await test('every recovery mode has a meaning, and what switching to it brings is put in words', () => {
  for (const mode of Modes) {
    assert.ok(meaningOfMode(mode).length > 20)
    assert.ok(meaningOfSwitchingTo(mode).startsWith(`${mode}: `))
  }

  assert.match(meaningOfSwitchingTo('Watch'), /around the tunnel/)
  assert.match(meaningOfSwitchingTo('Watch'), /recorded and not done/)
  assert.match(meaningOfSwitchingTo('Off'), /dropped/)
})

await test('the switch goes to the other mode', () => {
  assert.equal(otherMode('Off'), 'Watch')
  assert.equal(otherMode('Watch'), 'Off')
})

// The command changes the stored mode in another program, and the monitor finds it by reading. Until it has,
// the two differ, and that is said and not hidden.
await test('a stored mode the monitor does not go by yet is said, and agreement says nothing', () => {
  assert.equal(describeTakingUp('Watch', 'Watch'), '')
  assert.equal(describeTakingUp('Off', 'Off'), '')
  assert.equal(describeTakingUp(null, 'Off'), '')
  assert.equal(describeTakingUp('Watch', null), '')
  assert.match(describeTakingUp('Watch', 'Off'), /stored mode is Watch and the monitor goes by Off/)
  assert.match(describeTakingUp('Off', 'Watch'), /stored mode is Off and the monitor goes by Watch/)
})

await test('the pace is settling before it is a burst, and steady otherwise', () => {
  assert.equal(paceOf({ settling: true, bursting: true }).name, 'Settling')
  assert.equal(paceOf({ settling: false, bursting: true }).name, 'Burst')
  assert.equal(paceOf({ settling: false, bursting: false }).name, 'Steady')
})
