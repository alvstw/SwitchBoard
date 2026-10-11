// The signals, by the stretch of the path each is about. A probe exercises a stretch of the way a program's
// traffic takes, and the stretches nest: when a long stretch fails and a shorter one inside it passes, the
// fault is in the part only the long one covers. The daemon does not say which stretch a probe covers; this is
// read from each probe's definition in the Network module's contracts, and is said to be so where it is shown.

import type { DiagnosisChange, NetworkSignal, ProbeKind, SignalReading } from '../api.ts'
import type { Status } from '../lib/status.ts'
import { needsAPerson, worstOf } from '../lib/status.ts'
import { statusOfReading } from './watch.ts'

/** The way a program's traffic takes, hop by hop, in order. */
export const Hops = ['Programs', 'Tunnel', 'Engine', 'Link', 'Exit', 'Internet'] as const
export type Hop = (typeof Hops)[number]

export interface Coverage {
  /** The hops the probe exercises. */
  covers: readonly Hop[]
  /** Hops its request passes by without using: the direct path goes around the exits. */
  passes: readonly Hop[]
}

interface Probe extends Coverage {
  /** The one question the probe asks. */
  asks: string
}

const Probes: Record<ProbeKind, Probe> = {
  ClientTunnel: { asks: 'Does a request come back the way a program’s would: resolver, tunnel, rules, exit?', covers: ['Programs', 'Tunnel', 'Engine', 'Link', 'Exit', 'Internet'], passes: [] },
  ClientProxy: { asks: 'Does a request come back through the engine’s proxy port?', covers: ['Engine', 'Link', 'Exit', 'Internet'], passes: [] },
  ExitSelected: { asks: 'Do the exits in use work?', covers: ['Engine', 'Link', 'Exit', 'Internet'], passes: [] },
  ExitAny: { asks: 'Does any exit work? Asked only while the exits in use do not.', covers: ['Engine', 'Link', 'Exit', 'Internet'], passes: [] },
  EngineProcess: { asks: 'Is the engine’s process there?', covers: ['Engine'], passes: [] },
  EngineController: { asks: 'Does the engine’s controller answer?', covers: ['Engine'], passes: [] },
  EngineTunnel: { asks: 'Does the engine hold the traffic: its tunnel is up and a route to a public address lands on it?', covers: ['Tunnel', 'Engine'], passes: [] },
  EngineDns: { asks: 'Does the engine’s resolver answer?', covers: ['Tunnel', 'Engine'], passes: [] },
  LinkPrimary: { asks: 'Is there a physical interface that is up, with an address and a gateway?', covers: ['Link'], passes: [] },
  GuardEffect: { asks: 'Is the guard really in force? A connection outside the tunnel must be refused at once.', covers: [], passes: [] },
  DirectEngine: {
    asks: 'Does the Internet answer outside the tunnel? Asked of the engine’s own direct connection, which takes a page only with a certificate it trusts.',
    covers: ['Engine', 'Link', 'Internet'],
    passes: ['Exit'],
  },
  DirectOwn: {
    asks: 'The same, asked by the daemon itself from the physical interface. It is the one that can tell that something else answered.',
    covers: ['Link', 'Internet'],
    passes: ['Exit'],
  },
}

export interface Stretch {
  id: string
  name: string
  /** What the probes of this stretch are about, in a line. */
  about: string
  probes: readonly ProbeKind[]
}

/** The stretches, the path first and longest first, then the guard and the direct path. */
export const Stretches: readonly Stretch[] = [
  { id: 'end-to-end', name: 'End to end', about: 'a request, sent as a program sends it', probes: ['ClientTunnel', 'ClientProxy'] },
  { id: 'exits', name: 'Exits', about: 'the engine tests its own exits', probes: ['ExitSelected', 'ExitAny'] },
  { id: 'engine', name: 'Engine', about: 'the engine is there, answers, and holds the traffic', probes: ['EngineProcess', 'EngineController', 'EngineTunnel', 'EngineDns'] },
  { id: 'link', name: 'Link', about: 'a physical interface is up', probes: ['LinkPrimary'] },
  { id: 'guard', name: 'Guard', about: 'nothing leaves around the tunnel', probes: ['GuardEffect'] },
  { id: 'direct', name: 'Direct path', about: 'around the exits, asked only while something else fails', probes: ['DirectEngine', 'DirectOwn'] },
]

const Unplaced: Stretch = { id: 'unplaced', name: 'Not placed', about: 'probes this dashboard does not know', probes: [] }

function known(probe: string): probe is ProbeKind {
  return Object.hasOwn(Probes, probe)
}

/** The question a probe asks. A probe this dashboard does not know asks one it cannot say. */
export function questionOf(probe: string): string {
  return known(probe) ? Probes[probe].asks : 'The dashboard does not know this probe. It is shown as the daemon gave it.'
}

/** The hops a probe exercises, and those it passes by. A probe that is not known covers none that can be drawn. */
export function coverageOf(probe: string): Coverage {
  return known(probe) ? { covers: Probes[probe].covers, passes: Probes[probe].passes } : { covers: [], passes: [] }
}

export function stretchOf(probe: string): Stretch {
  return Stretches.find((stretch) => (stretch.probes as readonly string[]).includes(probe)) ?? Unplaced
}

export interface SignalGroup {
  stretch: Stretch
  signals: NetworkSignal[]
  /** The status that speaks for the group. */
  status: Status
  /** How many of those that are asked are up, in the API's own words. */
  summary: string
}

function count(signals: readonly NetworkSignal[], reading: SignalReading): number {
  return signals.filter((signal) => signal.reading === reading).length
}

/** A group in a line: "3 of 4 asked Up", then whatever is not asked. */
export function summarise(signals: readonly NetworkSignal[]): string {
  const notAsked = count(signals, 'NotAsked')
  const asked = signals.length - notAsked
  const parts = [asked === 0 ? 'none asked' : `${String(count(signals, 'Up'))} of ${String(asked)} asked Up`]
  if (notAsked > 0 && asked > 0) {
    parts.push(`${String(notAsked)} NotAsked`)
  }

  return parts.join(' · ')
}

/**
 * The signals in groups, one for each stretch that has any, in the order of the path. Within a stretch they
 * keep the stretch's own order. A probe this dashboard does not know is kept, in a group of its own at the end.
 */
export function groupSignals(signals: readonly NetworkSignal[]): SignalGroup[] {
  const groups: SignalGroup[] = []
  for (const stretch of [...Stretches, Unplaced]) {
    const own = signals
      .filter((signal) => stretchOf(signal.probe).id === stretch.id)
      .sort((a, b) => (stretch.probes as readonly string[]).indexOf(a.probe) - (stretch.probes as readonly string[]).indexOf(b.probe))
    if (own.length > 0) {
      groups.push({ stretch, signals: own, status: worstOf(own.map((signal) => statusOfSignal(signal))), summary: summarise(own) })
    }
  }

  return groups
}

/**
 * A signal's status. One that is called up while its latest answer failed is on its way down and proves
 * nothing, so it calls for attention and is not shown as up.
 */
export function statusOfSignal(signal: NetworkSignal): Status {
  return signal.reading === 'Up' && signal.failing ? 'attention' : statusOfReading(signal.reading)
}

/**
 * The signal a page opens on: the first that is not as it should be, in the order of the path, and otherwise
 * the first there is.
 */
export function mostTelling(signals: readonly NetworkSignal[]): string | null {
  const ordered = groupSignals(signals).flatMap((group) => group.signals)
  const telling = ordered.find((signal) => statusOfSignal(signal) === 'down') ?? ordered.find((signal) => needsAPerson(statusOfSignal(signal)))
  return (telling ?? ordered[0])?.probe ?? null
}

export interface Sighting {
  at: string
  diagnosis: string
  reading: SignalReading
  failing: boolean
}

/**
 * What one signal read at each change of diagnosis the monitor remembers, newest first. It is the only history
 * of a signal there is: no answer's history is kept.
 */
export function sightingsOf(probe: string, changes: readonly DiagnosisChange[]): Sighting[] {
  return changes.flatMap((change) => {
    const seen = change.signals.find((signal) => signal.probe === probe)
    return seen === undefined ? [] : [{ at: change.at, diagnosis: change.diagnosis, reading: seen.reading, failing: seen.failing }]
  })
}

/** How a change of diagnosis is named in an address: by its instant, which is what tells two of them apart. */
export function idOfChange(change: DiagnosisChange): string {
  return change.at
}
