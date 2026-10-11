// The leak audit, as the daemon made it: where the engine, as it is running now, lets traffic leave another
// way than the rules say, or lets something reach this Mac. Every check is in exactly one of three parts, a
// finding, in order, or cannot be told, and the three are never folded into one: what could not be looked at
// is not in order, and a leak audit with no finding is not a statement that nothing leaks.
//
// The names shown are the API's own. What the engine says is the engine's text: it is carried as it came,
// apart from SwitchBoard's words, and is only ever drawn as text.

import type { LeakAudit } from '../../api.ts'
import { idsOf } from '../../lib/chosen.ts'
import type { Status } from '../../lib/status.ts'

/** The three parts of the leak audit, by the names the API gives them, in the order they are shown. */
export const LeakParts = ['findings', 'inOrder', 'cannotBeTold'] as const
export type LeakPart = (typeof LeakParts)[number]

const NotKnown = 'The dashboard does not know this name. It is shown as the daemon gave it.'

function named(table: Readonly<Record<string, string>>, name: string): string {
  return Object.hasOwn(table, name) ? (table[name] ?? NotKnown) : NotKnown
}

// What each check looks at, as the Network module's contracts say it. The set grows: a check this dashboard
// does not know is shown by its name, and says so.
const Checks: Readonly<Record<string, string>> = {
  RoutingMode: 'Whether the rules are applied at all.',
  Tunnel: 'Whether this Mac’s traffic enters the engine.',
  InboundPorts: 'Whether other machines can use the engine’s inbound ports.',
  InboundServers: 'Whether the engine runs a server of its own for another protocol.',
  Ipv6: 'Whether IPv6 goes through the tunnel.',
  Udp: 'Whether UDP can leave another way than the rules say.',
  IcmpEcho: 'Whether ICMP echo leaves outside the rules.',
  EmptyProxyGroups: 'Whether a proxy group has no member to send through.',
  FinalMatch: 'Whether a rule takes what no other rule matched.',
  RulesInForce: 'Whether every rule is in force.',
  LogLevel: 'Whether the engine runs at its debug log level.',
  Listeners: 'Listeners and tunnels to fixed targets beside the inbound ports.',
  Dns: 'Which resolvers the engine asks, and whom it answers.',
}

const Severities: Readonly<Record<string, string>> = {
  Now: 'It is a leak or an exposure now.',
  WorthKnowing: 'Nothing leaks by it now. It is worth knowing.',
}

const Reasons: Readonly<Record<string, string>> = {
  NotAnswered: 'The engine’s answer does not hold it.',
  NotUnderstood: 'The engine answered something SwitchBoard does not understand: a kind, a name, or a shape it does not know.',
  TooMuch: 'The engine answered with more than SwitchBoard reads.',
  EngineNotVerified: 'The engine left it out of its answer. What that means has been verified for some versions of the engine, and this engine is not one of them.',
  OnlyInConfiguration: 'Only the engine’s configuration shows it, and SwitchBoard never reads that file.',
  DoesNotApply: 'It does not apply while another finding stands.',
}

export function whatItLooksAt(check: string): string {
  return named(Checks, check)
}

export function meaningOfSeverity(severity: string): string {
  return named(Severities, severity)
}

export function meaningOfReason(reason: string): string {
  return named(Reasons, reason)
}

/**
 * How a finding is drawn: one that is a leak or an exposure now as a fault, and one worth knowing as caution.
 * A severity this dashboard does not know is still a finding, so it calls for a person too.
 */
export function statusOfSeverity(severity: string): Status {
  return severity === 'Now' ? 'down' : 'attention'
}

// Now first. A severity that is not known may be either, so it stands between the two.
function rankOfSeverity(severity: string): number {
  if (severity === 'Now') {
    return 0
  }

  return severity === 'WorthKnowing' ? 2 : 1
}

/** One check of the leak audit, as a row: which part it is in, and what was said of it, by whom. */
export interface LeakRow {
  /** The part and the check, which is how an address names the row: findings/Udp. */
  id: string
  part: LeakPart
  check: string
  /** A finding by its severity; in order as up; cannot be told as unknown, and never as up. */
  status: Status
  /** The word beside the status: the severity or the reason by the API's name, or that it is in order. */
  word: string
  /** SwitchBoard's words: what was seen, or why it could not be told. */
  said: string
  /** The engine's own words, as they came, apart from everything else. Empty when it said nothing. */
  engineSays: string
  /** What a finding means for the person. Null in the other two parts. */
  means: string | null
  /** A finding's kind, by SwitchBoard's name for it. */
  kind: string | null
  /** A finding's severity, by the API's name. */
  severity: string | null
  /** Why a check could not tell, by the API's name. */
  reason: string | null
}

type Unplaced = Omit<LeakRow, 'id'>

function placed(part: LeakPart, rows: readonly Unplaced[]): LeakRow[] {
  const ids = idsOf(rows.map((row) => row.check))
  return rows.map((row, index) => ({ ...row, id: `${part}/${ids[index] ?? row.check}` }))
}

/**
 * The leak audit in rows: the findings, what is a leak or an exposure now first and otherwise in the daemon's
 * order; then what is in order; then what cannot be told.
 */
export function rowsOf(audit: LeakAudit): LeakRow[] {
  const findings = audit.findings
    .map((finding, index) => ({ finding, index }))
    .sort((a, b) => rankOfSeverity(a.finding.severity) - rankOfSeverity(b.finding.severity) || a.index - b.index)
    .map(
      ({ finding }): Unplaced => ({
        part: 'findings',
        check: finding.check,
        status: statusOfSeverity(finding.severity),
        word: finding.severity,
        said: finding.seen,
        engineSays: finding.engineSays,
        means: finding.means,
        kind: finding.kind,
        severity: finding.severity,
        reason: null,
      }),
    )
  const inOrder = audit.inOrder.map(
    (check): Unplaced => ({ part: 'inOrder', check: check.check, status: 'up', word: 'in order', said: check.seen, engineSays: check.engineSays, means: null, kind: null, severity: null, reason: null }),
  )
  const cannotBeTold = audit.cannotBeTold.map(
    (check): Unplaced => ({ part: 'cannotBeTold', check: check.check, status: 'unknown', word: check.reason, said: check.because, engineSays: check.engineSays, means: null, kind: null, severity: null, reason: check.reason }),
  )

  return [...placed('findings', findings), ...placed('inOrder', inOrder), ...placed('cannotBeTold', cannotBeTold)]
}

export interface LeakCounts {
  findings: number
  /** Findings that are a leak or an exposure now. */
  now: number
  /** Findings that are worth knowing. A finding of a severity this dashboard does not know is in neither count. */
  worthKnowing: number
  inOrder: number
  cannotBeTold: number
}

export function countsOf(audit: LeakAudit): LeakCounts {
  const of = (severity: string): number => audit.findings.filter((finding) => finding.severity === severity).length
  return { findings: audit.findings.length, now: of('Now'), worthKnowing: of('WorthKnowing'), inOrder: audit.inOrder.length, cannotBeTold: audit.cannotBeTold.length }
}

/**
 * The status that speaks for the whole leak audit. A finding decides it. With no finding it is up only when
 * every check looked and found what it looks at in order: while anything could not be told, or nothing was
 * looked at, it is unknown, because what could not be looked at is not known to be in order.
 */
export function statusOfLeakAudit(audit: LeakAudit): Status {
  const counts = countsOf(audit)
  if (counts.now > 0) {
    return 'down'
  }

  if (counts.findings > 0) {
    return 'attention'
  }

  return counts.cannotBeTold === 0 && counts.inOrder > 0 ? 'up' : 'unknown'
}

export interface LeakSummary {
  status: Status
  /** How many findings there are, in a word or two. */
  state: string
  /** The counts that always stand beside it: by severity when there are findings, in order, cannot be told. */
  facts: string[]
}

/**
 * The leak audit in a line. It always says how many checks were found in order and how many could not be
 * told, whatever was found: "no finding" alone would read as a statement that nothing leaks, and it is not one.
 */
export function summaryOf(audit: LeakAudit): LeakSummary {
  const counts = countsOf(audit)
  const facts = [`${String(counts.inOrder)} in order`, `${String(counts.cannotBeTold)} cannot be told`]
  if (counts.findings > 0) {
    const other = counts.findings - counts.now - counts.worthKnowing
    facts.unshift(`${String(counts.now)} Now · ${String(counts.worthKnowing)} WorthKnowing${other > 0 ? ` · ${String(other)} of a severity not known` : ''}`)
  }

  return {
    status: statusOfLeakAudit(audit),
    state: counts.findings === 0 ? 'no finding' : counts.findings === 1 ? '1 finding' : `${String(counts.findings)} findings`,
    facts,
  }
}

export interface LeakPartView {
  part: LeakPart
  /** What the part is called on screen. */
  title: string
  /** What being in this part means, in a line. */
  about: string
  /** What its three columns are called: the check, the word beside its status, and what was said of it. */
  columns: readonly [string, string, string]
  count: number
  /** How many checks the leak audit holds in all three parts together. */
  of: number
  rows: LeakRow[]
  /** What the part says while it has no row. Null while it has one. */
  empty: string | null
}

function emptyOf(part: LeakPart, counts: LeakCounts): string {
  switch (part) {
    case 'findings':
      return counts.inOrder + counts.cannotBeTold === 0
        ? 'No finding, and no check answered either way: nothing was looked at.'
        : `No finding among the checks that could look: ${String(counts.inOrder)} in order, ${String(counts.cannotBeTold)} cannot be told. What cannot be told says nothing either way.`
    case 'inOrder':
      return 'No check was found in order.'
    case 'cannotBeTold':
      return 'Every check that was made could look: none is left that cannot be told.'
  }
}

const PartWords: Record<LeakPart, Pick<LeakPartView, 'title' | 'about' | 'columns'>> = {
  findings: { title: 'Findings', about: 'Where traffic can leave another way than the rules say, or something can reach this Mac', columns: ['Check', 'Severity', 'Seen, the engine’s own words, and what it means'] },
  inOrder: { title: 'In order', about: 'Looked at, and found in order', columns: ['Check', 'Outcome', 'Seen'] },
  cannotBeTold: { title: 'Cannot be told', about: 'Could not be looked at. Never the same as in order', columns: ['Check', 'Reason', 'Because'] },
}

/**
 * The three parts of the leak audit. All three are always there, each with its count, and a part with no row
 * says that it has none: a part that was left out would look like a part that was never looked for.
 */
export function partsOf(audit: LeakAudit): LeakPartView[] {
  const rows = rowsOf(audit)
  const counts = countsOf(audit)
  return LeakParts.map((part) => {
    const own = rows.filter((row) => row.part === part)
    return { part, ...PartWords[part], count: own.length, of: rows.length, rows: own, empty: own.length === 0 ? emptyOf(part, counts) : null }
  })
}

/** The row the page opens on: the first finding, then the first check that could not tell, then the first there is. */
export function mostTellingRow(rows: readonly LeakRow[]): string | null {
  return (rows.find((row) => row.part === 'findings') ?? rows.find((row) => row.part === 'cannotBeTold') ?? rows[0])?.id ?? null
}

/**
 * What the page draws, from what was last asked. Until a leak audit has been read there is none to draw: the page
 * says that it is asking, or shows the refusal, an engine that does not answer among them. It never draws
 * three empty parts in place of an answer it did not get.
 */
export type LeakView =
  | { shows: 'asking' }
  | { shows: 'refusal'; error: unknown }
  | {
      shows: 'audit'
      audit: LeakAudit
      /** Why the latest ask failed, when it did. The leak audit shown is then an earlier one, and is said to be. */
      failed: unknown
    }

export function viewOf(asked: { data: LeakAudit | null; error: unknown }): LeakView {
  const failed = asked.error ?? null
  if (asked.data !== null) {
    return { shows: 'audit', audit: asked.data, failed }
  }

  return failed === null ? { shows: 'asking' } : { shows: 'refusal', error: failed }
}
