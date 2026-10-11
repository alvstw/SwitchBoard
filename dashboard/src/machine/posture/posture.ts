// This Mac's posture: every protection with its latest reading, as the daemon last read them. The names shown
// are the API's own: a protection, a state, a standing, and a reason are each called here what the daemon
// calls them.
//
// Good or bad goes by how a reading stands, and never by what it says. "On" is not good news for every
// protection: a sharing service that is on is an exposure, and off is the protected way there. The daemon
// works that out, once, and says it as the standing. Nothing here looks at the state to decide a colour.

import type { Permission, Posture, ProtectionReading } from '../../api.ts'
import { idsOf } from '../../lib/chosen.ts'
import type { Status } from '../../lib/status.ts'

const NotKnown = 'The dashboard does not know this name. It is shown as the daemon gave it.'

function named(table: Readonly<Record<string, string>>, name: string): string {
  return Object.hasOwn(table, name) ? (table[name] ?? NotKnown) : NotKnown
}

// The words are the Machine module's contracts' own.
const Standings: Readonly<Record<string, string>> = {
  Protected: 'The switch stands the way that protects.',
  Exposed: 'The switch stands the way that exposes.',
  NotJudged: 'Not a switch: a version, or who belongs to a group. It is told, and whether it is good is not decided here.',
  NotRead: 'Nothing can be said: it was not read. Not read is neither protected nor exposed.',
  Unverified: 'The switch was read as standing the way that protects, on a version of macOS its source was not verified on. It is shown for what it is, and is never counted as protected.',
}

const Senses: Readonly<Record<string, string>> = {
  OnProtects: 'On is the protected way.',
  OnExposes: 'On is the exposed way, and off the protected one.',
  NotASwitch: 'Not a switch. What is read of it is a version or who belongs to it, and that is told and not judged.',
}

const States: Readonly<Record<string, string>> = {
  On: 'The switch is on. Whether that is good is said by how it stands.',
  Off: 'The switch is off. Whether that is good is said by how it stands.',
  Version: 'A version was read.',
  Members: 'Who belongs to it was read.',
  NotRead: 'Its source could not be read, or was not asked. It is never taken for on and never for off.',
}

const Reasons: Readonly<Record<string, string>> = {
  OutsideVerifiedBuilds: 'No longer given. A source is asked on every version of macOS, and what it reads on one it was not verified on stands Unverified.',
  Refused: 'macOS refused the account SwitchBoard runs as.',
  NotThere: 'What it is read from is not there: a file, a key in it, a group.',
  NotUnderstood: 'What was read is not what the source held when it was verified. It is refused, not guessed at.',
  NoAnswerInTime: 'The source did not answer within its deadline, or its last reading has still not come back.',
  Failed: 'The call failed, or reading it failed in a way that is a defect in SwitchBoard.',
  NoSource: 'Nothing in this program reads it.',
}

export function meaningOfStanding(standing: string): string {
  return named(Standings, standing)
}

export function meaningOfSense(sense: string): string {
  return named(Senses, sense)
}

export function meaningOfState(state: string): string {
  return named(States, state)
}

/** Whether a reading was taken on a version of macOS its source was verified on, in words. */
export function meaningOfVerified(verified: boolean): string {
  return verified
    ? 'It was read on a version of macOS its source was verified on.'
    : 'It was not read on a version of macOS its source was verified on: this Mac runs another, its version could not be told, or nothing reads it. What is not verified never stands Protected.'
}

/** Why a protection was not read, in words. A reason this dashboard does not know says so, beside its name. */
export function meaningOfReason(reason: string): string {
  return named(Reasons, reason)
}

/**
 * How a standing is drawn. Exposed is a fault and Protected is good, whatever the switch says. Not read is
 * neither: it is unknown, and so is a standing this dashboard has no name for. Unverified is unknown as well:
 * it reads as protected on a version of macOS nobody has checked its source on, and is never drawn as good.
 * Not judged, a version or the members of a group, is plain and has no status at all.
 */
export function statusOfStanding(standing: string): Status | null {
  switch (standing) {
    case 'Exposed':
      return 'down'
    case 'Protected':
      return 'up'
    case 'NotJudged':
      return null
    default:
      return 'unknown'
  }
}

/**
 * What a reading says, in a word: on or off as the API names them, the version itself, or how many members.
 * It is the reading's own word and carries no judgement.
 */
export function stateOf(reading: Pick<ProtectionReading, 'state' | 'version' | 'members'>): string {
  if (reading.state === 'Version') {
    return reading.version ?? 'version not given'
  }

  if (reading.state === 'Members') {
    return reading.members === null ? 'members not given' : reading.members === 1 ? '1 member' : `${String(reading.members)} members`
  }

  return reading.state
}

/** Why a reading was not read, in words: null for a reading that was read. */
export function whyNotRead(reading: Pick<ProtectionReading, 'state' | 'standing' | 'notReadBecause'>): string | null {
  if (reading.notReadBecause !== null) {
    return meaningOfReason(reading.notReadBecause)
  }

  return reading.state === 'NotRead' || reading.standing === 'NotRead' ? 'The daemon did not say why.' : null
}

// Exposed first, then what is not known, what was not read before what is unverified, then protected, then
// what is not judged.
function rankOfStanding(standing: string): number {
  switch (standing) {
    case 'Exposed':
      return 0
    case 'NotRead':
      return 1
    case 'Unverified':
      return 2
    case 'Protected':
      return 4
    case 'NotJudged':
      return 5
    default:
      return 3
  }
}

/**
 * The readings in the order they are listed: what stands exposed first, then what was not read, then what is
 * unverified, then what is protected, then what is not judged. Within each they keep the daemon's own order.
 */
export function orderReadings(readings: readonly ProtectionReading[]): ProtectionReading[] {
  return readings
    .map((reading, index) => ({ reading, index }))
    .sort((a, b) => rankOfStanding(a.reading.standing) - rankOfStanding(b.reading.standing) || a.index - b.index)
    .map(({ reading }) => reading)
}

export interface PostureRow {
  /** The protection by the API's name, which is how an address names the row. */
  id: string
  reading: ProtectionReading
  /** From the standing alone. Null for a reading that is not judged. */
  status: Status | null
  /** What the reading says, in a word. */
  state: string
  /** Why it was not read, in words, when it was not. */
  why: string | null
}

/** Posture in rows, in the order they are listed. */
export function rowsOf(posture: Posture): PostureRow[] {
  const ordered = orderReadings(posture.protections)
  const ids = idsOf(ordered.map((reading) => reading.protection))
  return ordered.map((reading, index) => ({ id: ids[index] ?? reading.protection, reading, status: statusOfStanding(reading.standing), state: stateOf(reading), why: whyNotRead(reading) }))
}

export interface StandingCounts {
  exposed: number
  protected: number
  notRead: number
  /** Read as protected on a version of macOS its source was not verified on. Never counted as protected. */
  unverified: number
  notJudged: number
  /** Readings whose standing this dashboard has no name for. They are never counted as protected. */
  notKnown: number
}

/** How many readings stand each way. A reading counts as protected only when the daemon says it stands so. */
export function countStandings(readings: readonly ProtectionReading[]): StandingCounts {
  const counts: StandingCounts = { exposed: 0, protected: 0, notRead: 0, unverified: 0, notJudged: 0, notKnown: 0 }
  for (const reading of readings) {
    switch (reading.standing) {
      case 'Exposed':
        counts.exposed += 1
        break
      case 'Protected':
        counts.protected += 1
        break
      case 'NotRead':
        counts.notRead += 1
        break
      case 'Unverified':
        counts.unverified += 1
        break
      case 'NotJudged':
        counts.notJudged += 1
        break
      default:
        counts.notKnown += 1
    }
  }

  return counts
}

export interface PostureSummary {
  status: Status
  /** Posture in a word or two: how many stand exposed, that all are protected, or that nothing was read. */
  state: string
  counts: StandingCounts
  /** The counts in words, one for each way a reading can stand. */
  facts: string[]
}

/**
 * Posture in a line. It is down while anything stands exposed. It is unknown while nothing is known to be
 * protected: everything was not read, or was read on a version of macOS nobody has checked, or the little that
 * was read is not a switch. Otherwise it is up, and it says "all protected" only when nothing was left unread
 * or unverified.
 */
export function summaryOf(posture: Posture): PostureSummary {
  const counts = countStandings(posture.protections)
  const facts = [`${String(counts.exposed)} exposed`, `${String(counts.protected)} protected`, `${String(counts.notRead)} not read`, `${String(counts.notJudged)} not judged`]
  if (counts.unverified > 0) {
    facts.push(`${String(counts.unverified)} unverified`)
  }

  if (counts.notKnown > 0) {
    facts.push(`${String(counts.notKnown)} of a standing not known`)
  }

  if (counts.exposed > 0) {
    return { status: 'down', state: `${String(counts.exposed)} exposed`, counts, facts }
  }

  const unsure = counts.notRead + counts.unverified + counts.notKnown
  if (counts.protected === 0) {
    const state = counts.unverified > 0 ? 'unverified' : counts.notJudged > 0 && unsure === 0 ? 'not judged' : 'not read'
    return { status: 'unknown', state, counts, facts }
  }

  return { status: 'up', state: unsure === 0 ? 'all protected' : 'none exposed', counts, facts }
}

/** The names of what stands exposed, as the daemon names each, in its order. */
export function exposedNames(posture: Posture): string[] {
  return posture.protections.filter((reading) => reading.standing === 'Exposed').map((reading) => reading.name)
}

interface Counted {
  /** How many belong to the group, as the answer says. Null when it does not say. */
  count: number | null
}

/** Who belongs to a group: named, exactly as the answer names them, or not named, with the permission the names take. */
export type Members = (Counted & { names: readonly string[]; namesNeed: null }) | (Counted & { names: null; namesNeed: Permission })

/**
 * Who belongs to a group, for a reading that says so. The names are the answer's own or there are none: the
 * daemon gives them only to a session that also holds Administer, and to any other it says how many there
 * are and not who. Nothing here makes a name, and nothing counts the names to make a number.
 */
export function membersOf(reading: Pick<ProtectionReading, 'state' | 'members' | 'memberNames'>): Members | null {
  if (reading.state !== 'Members') {
    return null
  }

  return reading.memberNames === null ? { count: reading.members, names: null, namesNeed: 'Administer' } : { count: reading.members, names: reading.memberNames, namesNeed: null }
}

/** The row the page opens on: the first that stands exposed, then the first that was not read or is unverified, then the first there is. */
export function mostTellingRow(rows: readonly PostureRow[]): string | null {
  return (rows.find((row) => row.status === 'down') ?? rows.find((row) => row.status === 'unknown') ?? rows[0])?.id ?? null
}
