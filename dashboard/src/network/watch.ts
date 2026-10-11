// Meanings for what the network monitor reports. The names shown are the API's own: a diagnosis, a probe, a
// reading, and a mode are each called here what the daemon calls them, and nothing renames a state.

import type { Diagnosis, FollowUp, ManagedNetworkState, NetworkSignal, NetworkWatch, RecoveryMode, SignalReading } from '../api.ts'
import type { Status } from '../lib/status.ts'

function named<Value>(table: Readonly<Record<string, Value>>, name: string | null | undefined, otherwise: Value): Value {
  return typeof name === 'string' && Object.hasOwn(table, name) ? (table[name] ?? otherwise) : otherwise
}

const ReadingStatuses: Record<SignalReading, Status> = {
  NotAsked: 'notAsked',
  Unknown: 'unknown',
  Up: 'up',
  Down: 'down',
  Intercepted: 'attention',
}

const ReadingMeanings: Record<SignalReading, string> = {
  NotAsked: 'The probe is not being asked, on purpose: its question does not apply now. It is left out of the diagnosis.',
  Unknown: 'There are not enough fresh answers to say. Unknown never counts as down.',
  Up: 'Its answers come to yes: two successes in a row raise a signal.',
  Down: 'Its answers come to no: three failures in a row bring a signal down.',
  Intercepted: 'Down, and something else answered in place of what was asked. It is how a sign-in page is told from an outage.',
}

// Faults on this Mac, which a restart could cure, are down. Faults outside it, and one dead exit among working
// ones, call for attention: nothing here is broken.
const DiagnosisStatuses: Record<Diagnosis, Status> = {
  Stopped: 'idle',
  Unguarded: 'down',
  EngineDown: 'down',
  TunnelDown: 'down',
  Settling: 'unknown',
  OfflineNoLink: 'attention',
  OfflineSignInPage: 'attention',
  OfflineNoInternet: 'attention',
  ExitDown: 'attention',
  ExitsStalled: 'down',
  PathBroken: 'down',
  Online: 'up',
  Unclear: 'unknown',
}

const DiagnosisMeanings: Record<Diagnosis, string> = {
  Stopped: 'A person stopped the managed network. It is not a fault.',
  Unguarded: 'The managed network is started and the guard is seen not to be in force.',
  EngineDown: 'The engine is gone, or its controller has stayed silent.',
  TunnelDown: 'The engine has stayed without its tunnel while its own settings say the tunnel is on.',
  Settling: 'After a wake, a change of network, or a fresh engine. Failures are not counted yet.',
  OfflineNoLink: 'No physical interface is up with an address and a gateway.',
  OfflineSignInPage: 'Something else answers in place of the Internet, such as a sign-in page.',
  OfflineNoInternet: 'The network outside the tunnel does not answer.',
  ExitDown: 'The exits in use do not answer, and another exit does.',
  ExitsStalled: 'The network outside the tunnel answers, and no exit does.',
  PathBroken: 'The exits answer, and a request through the engine does not come back.',
  Online: 'Everything that is asked is up.',
  Unclear: 'The signals do not add up to any other diagnosis yet.',
}

const FollowUpMeanings: Record<FollowUp, string> = {
  Nothing: 'Nothing.',
  Burst: 'Every probe is asked often until this is settled.',
  RestoreGuard: 'The guard would be put back.',
  SoftResetThenRecovery: 'The engine’s connections and caches would be reset, and the engine restarted if that did not help.',
  Recovery: 'The engine would be restarted.',
}

const NetworkStateMeanings: Record<ManagedNetworkState, string> = {
  NotAsked: 'There is no broker to ask yet, so the state is left out of the diagnosis.',
  Unknown: 'The broker did not answer.',
  Stopped: 'A person stopped the managed network. Traffic leaves directly.',
  Sealed: 'The guard is on and the engine is away. Traffic is refused.',
  Running: 'The guard is on and the engine holds the traffic.',
}

const ModeMeanings: Record<RecoveryMode, string> = {
  Off: 'no probe is asked and nothing is diagnosed.',
  Watch: 'the probes are asked, and what each diagnosis would call for is recorded and not done.',
}

// Said before a mode is switched to, so that nobody switches the daemon's own requests on, or its memory away,
// without having read what that means.
const SwitchMeanings: Record<RecoveryMode, string> = {
  Off: 'Off: nothing more is asked, and what the monitor knows now is dropped.',
  Watch:
    'Watch: the daemon asks its probes every few seconds. They ask the engine, this Mac, and the pages the monitor is set up with, and some of them go around the tunnel while something is failing. What a diagnosis would call for is recorded and not done.',
}

const NotKnown = 'The dashboard does not know this name. It is shown as the daemon gave it.'

export function meaningOfMode(mode: RecoveryMode): string {
  return ModeMeanings[mode]
}

export function meaningOfSwitchingTo(mode: RecoveryMode): string {
  return SwitchMeanings[mode]
}

/** The mode a switch would go to. There are two, so it is the other one. */
export function otherMode(mode: RecoveryMode): RecoveryMode {
  return mode === 'Off' ? 'Watch' : 'Off'
}

/**
 * The stored mode and the mode the monitor goes by differ for a few seconds after the command changed it, and
 * for as long as the monitor cannot read the store. Says so, or nothing when they agree or either is not known.
 */
export function describeTakingUp(stored: RecoveryMode | null, goesBy: RecoveryMode | null): string {
  return stored === null || goesBy === null || stored === goesBy
    ? ''
    : `The stored mode is ${stored} and the monitor goes by ${goesBy}. It reads the stored mode every few seconds.`
}

/** A reading's status. A name the dashboard does not know is unknown, and never looks like a failure. */
export function statusOfReading(reading: SignalReading): Status {
  return named<Status>(ReadingStatuses, reading, 'unknown')
}

export function meaningOfReading(reading: SignalReading): string {
  return named<string>(ReadingMeanings, reading, NotKnown)
}

export function statusOfDiagnosis(diagnosis: Diagnosis | null): Status {
  return named<Status>(DiagnosisStatuses, diagnosis, 'unknown')
}

export function meaningOfDiagnosis(diagnosis: Diagnosis): string {
  return named<string>(DiagnosisMeanings, diagnosis, NotKnown)
}

export function meaningOfFollowUp(followUp: FollowUp): string {
  return named<string>(FollowUpMeanings, followUp, NotKnown)
}

export function meaningOfNetworkState(state: ManagedNetworkState): string {
  return named<string>(NetworkStateMeanings, state, NotKnown)
}

/** How the probes are being asked now, in the monitor's own words for it. */
export function paceOf(watch: Pick<NetworkWatch, 'settling' | 'bursting'>): { name: string; meaning: string } {
  if (watch.settling) {
    return { name: 'Settling', meaning: 'Failures are not counted yet: after a wake, a change of network, or a fresh engine.' }
  }

  return watch.bursting
    ? { name: 'Burst', meaning: 'Every probe is asked often, to settle something.' }
    : { name: 'Steady', meaning: 'Each probe is asked at its own interval.' }
}

/** Seconds as the daemon measured them, to a tenth. Not rounded further: the reader may act on it. */
export function formatSeconds(seconds: number): string {
  return `${String(Math.round(seconds * 10) / 10)} s`
}

/**
 * What there is to say about a reading beyond its name: for how long it has been failing, or that it is still
 * called up while its latest answer failed. Empty when there is nothing to add.
 */
export function describeFailing(signal: NetworkSignal): string {
  if (signal.failingForSeconds > 0) {
    return `failing for ${formatSeconds(signal.failingForSeconds)}`
  }

  return signal.failing && signal.reading === 'Up' ? 'last answer failed' : ''
}

export function describeSignal(signal: NetworkSignal): string {
  const failing = describeFailing(signal)
  return failing === '' ? `${signal.probe} ${signal.reading}` : `${signal.probe} ${signal.reading}, ${failing}`
}

/**
 * The evidence in one line: of the signals that were asked, the ones that were not up. A signal that is not
 * asked is left out, as it is left out of the diagnosis.
 */
export function describeEvidence(signals: readonly NetworkSignal[]): string {
  const asked = signals.filter((signal) => signal.reading !== 'NotAsked')
  if (asked.length === 0) {
    return 'No probe is asked.'
  }

  // A signal that is up while its latest answer failed is not proof of anything, so it is named too.
  const notSeenUp = asked.filter((signal) => signal.reading !== 'Up' || signal.failing)
  return notSeenUp.length === 0 ? `All ${String(asked.length)} signals that are asked are Up.` : notSeenUp.map(describeSignal).join(', ')
}
