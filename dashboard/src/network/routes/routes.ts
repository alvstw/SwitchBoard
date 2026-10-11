// This Mac's own routes, as the daemon last read them: whether anything sends traffic around the tunnel, and
// whether the gateway of the network it is on is still the machine it was. Five checks, and every one of them
// is in exactly one of three parts, a finding, in order, or cannot be told. The three are never folded into
// one: what could not be looked at is not in order.
//
// Good is the one thing that has to be earned here. A check is drawn as in order only when the daemon says it
// is, on a reading it took on a version of macOS its source was verified on, and took lately. Nothing read yet,
// an unverified version, and a reading that is overdue are each said, and none of them is ever drawn as good.
//
// The names shown are the API's own. The daemon reads; this file decides only how what it said is drawn.

import type { Gateway, GatewayChange, MachineRoute, MachineRoutes, RouteChange, RouteFinding } from '../../api.ts'
import { idsOf } from '../../lib/chosen.ts'
import type { Status } from '../../lib/status.ts'
import { parseInstant, span } from '../../lib/time.ts'

/**
 * How often the daemon reads this Mac's routes, in seconds: the Network module's contracts say so, and the
 * answer does not carry it. The page says it in words, and goes by it to tell a reading that is overdue.
 */
export const ReadEverySeconds = 30

/** How old a reading may be before it is said to be overdue, in seconds: three readings were due and none came. */
export const OverdueAfterSeconds = 3 * ReadEverySeconds

/** The three parts, by the names the API gives them, in the order they are shown: the leak audit's own order. */
export const RouteParts = ['findings', 'inOrder', 'cannotBeTold'] as const
export type RoutePart = (typeof RouteParts)[number]

const NotKnown = 'The dashboard does not know this name. It is shown as the daemon gave it.'

function named(table: Readonly<Record<string, string>>, name: string): string {
  return Object.hasOwn(table, name) ? (table[name] ?? NotKnown) : NotKnown
}

// What each check looks at, as the Network module's contracts say it. The set may grow: a check this dashboard
// does not know is shown by its name, and says so.
const Checks: Readonly<Record<string, string>> = {
  TunnelHoldsDefault: 'Whether the kernel’s route for everything leaves by the tunnel’s device while the tunnel is on.',
  AroundTunnel: 'Whether a route more specific than the tunnel’s leaves by another interface.',
  PushedByNetwork: 'Whether the lease of the primary link carries classless static routes.',
  OwnRange: 'Whether the range the primary link is directly on is one a network may call its own.',
  Gateway: 'Whether the gateway’s hardware address is the one this network was first seen with.',
}

// The same, in a few words, for a row of the list: what is looked at, and nothing about how it came out.
const Subjects: Readonly<Record<string, string>> = {
  TunnelHoldsDefault: 'the route for everything',
  AroundTunnel: 'narrower routes by another interface',
  PushedByNetwork: 'routes the network’s lease carries',
  OwnRange: 'the range the link is directly on',
  Gateway: 'the gateway’s hardware address',
}

// Where a person can look at the same thing with what macOS has: the route table, the lease of an interface,
// the neighbours by IPv4 and by IPv6. Each is written here whole: none is ever built from a name or an address
// the daemon gave, because a line someone may paste into a shell is no place for one.
const WaysToLook: Readonly<Record<string, readonly string[]>> = {
  TunnelHoldsDefault: ['netstat -rn'],
  AroundTunnel: ['netstat -rn'],
  PushedByNetwork: ['ipconfig getpacket <interface>'],
  OwnRange: ['netstat -rn'],
  Gateway: ['arp -an', 'ndp -an'],
}

const Severities: Readonly<Record<string, string>> = {
  Now: 'It takes addresses of the Internet past the tunnel now, keeps them on a link, or the gateway is another machine than it was.',
  WorthKnowing: 'Nothing of the Internet goes past the tunnel by it over the network this Mac is on. An honest network, a second tunnel, or a router among its own machines leaves it standing for good, and it is worth knowing.',
}

const Reasons: Readonly<Record<string, string>> = {
  NotReadYet: 'Nothing has been read yet: the daemon has only just started.',
  OutsideVerifiedBuilds: 'No longer given. The source is asked on every version of macOS, and what would be in order on one nobody checked is UnverifiedVersion.',
  Refused: 'macOS refused the account SwitchBoard runs as, or held back what was asked for.',
  Failed: 'The call failed, or reading failed in a way that is a defect in SwitchBoard.',
  NotUnderstood: 'What macOS answered is not what it answered when the source was verified. It is refused, not guessed at.',
  TooMuch: 'macOS answered with more than is read.',
  NoAnswerInTime: 'The source did not answer within its deadline, or its last reading has still not come back.',
  EngineDidNotSay: 'The engine could not be asked about its tunnel, or named no device for it.',
  DoesNotApply: 'It does not apply now: the tunnel is off, or has no route of its own to compare with.',
  NoPrimaryLink: 'No route for everything names a link, a gateway on it, and the range that gateway is in.',
  NoNeighbourEntry: 'The table holds no neighbour’s entry for the gateway, or one without a hardware address.',
  FirstSeenNow: 'This network is seen for the first time since the daemon started, so there is nothing to compare with.',
  UnverifiedVersion: 'It was read, and looked in order, on a version of macOS the source was not verified on, or on one that could not be told. What is read there is not counted as in order.',
}

const ChangeKinds: Readonly<Record<string, string>> = {
  FindingAppeared: 'A check found something it had not found in the reading before.',
  FindingWent: 'Something a check had found is no longer found.',
  GatewayChanged: 'The gateway of a network seen before has another hardware address than it last had.',
}

const Sources: Readonly<Record<string, string>> = {
  KernelNeighbourEntry: 'The kernel’s own neighbour entry for the gateway: the hardware address this Mac sends to now.',
  SystemConfiguration:
    'Weaker evidence than the kernel’s own entry: it is the hardware address the system resolved when it configured the link, and it may not move when only this Mac’s neighbour cache is deceived.',
}

/** What a check looks at, in a sentence. */
export function whatItLooksAt(check: string): string {
  return named(Checks, check)
}

/** What a check looks at, in a few words, for a row. Empty for a check this dashboard does not know. */
export function subjectOf(check: string): string {
  return Object.hasOwn(Subjects, check) ? (Subjects[check] ?? '') : ''
}

/** The commands of macOS's own that show what a check looks at. None for a check this dashboard does not know. */
export function waysToLook(check: string): readonly string[] {
  return Object.hasOwn(WaysToLook, check) ? (WaysToLook[check] ?? []) : []
}

export function meaningOfSeverity(severity: string): string {
  return named(Severities, severity)
}

export function meaningOfReason(reason: string): string {
  return named(Reasons, reason)
}

export function meaningOfChangeKind(kind: string): string {
  return named(ChangeKinds, kind)
}

/** What a hardware address is worth, by where it was read. Null is said too: then there is none. */
export function meaningOfSource(source: string | null): string {
  return source === null ? 'Neither the kernel’s table nor the system’s configuration told a hardware address.' : named(Sources, source)
}

/** Whether the reading was taken on a version of macOS its source was verified on, in words. Only true is ever taken for it. */
export function meaningOfVerified(verified: boolean | null): string {
  switch (verified) {
    case true:
      return 'It was read on a version of macOS its source was verified on.'
    case false:
      return 'It was read on a version of macOS its source was not verified on, or on one that could not be told. A finding still stands, and nothing is counted as in order.'
    case null:
      return 'The answer does not say, as before the first reading. It is not taken for verified.'
  }
}

/** What stands on a hardware address that was not read from the kernel's own neighbour entry: where it was read, and a few words on what that is worth. */
export interface WeakerEvidence {
  /** Where it was read, by the API's name. */
  source: string
  note: string
}

/**
 * What the row of the Gateway check says of its evidence, when the gateway's hardware address is known by
 * anything but the kernel's own neighbour entry. The daemon decides how the check ends; this only keeps a
 * verdict from reading as stronger than what it stands on. Null for every other check, and when there is
 * nothing to say.
 */
export function weakerEvidenceOf(check: string, gateway: Pick<Gateway, 'hardwareAddressSource'> | null): WeakerEvidence | null {
  const source = gateway?.hardwareAddressSource ?? null
  if (check !== 'Gateway' || source === null || source === 'KernelNeighbourEntry') {
    return null
  }

  return { source, note: source === 'SystemConfiguration' ? 'weaker evidence than the kernel’s own entry.' : NotKnown }
}

/**
 * How a finding is drawn: one that matters now as a fault, and one worth knowing as caution. A severity this
 * dashboard does not know is still a finding, so it calls for a person too.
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

/** What the answer is worth as a reading, before anything in it is read: whether it was taken, on what, and when. */
export interface ReadingWorth {
  /** Whether there has been a reading at all. */
  read: boolean
  /** Whether it was taken on a version of macOS its source was verified on. Only the daemon's own yes is one. */
  verified: boolean
  /** How old the reading is, in milliseconds. Null when there is none, or its instant is not one. */
  ageMs: number | null
  /** Whether a newer reading has been due for long enough that this one says what was, and not what is. */
  overdue: boolean
  /** Whether what it says is in order may be drawn as good: read, verified, and not overdue. */
  counted: boolean
}

/** What the answer is worth as a reading, at an instant by this browser's clock. */
export function worthOf(routes: Pick<MachineRoutes, 'asOf' | 'verified'>, now: number): ReadingWorth {
  const read = routes.asOf !== null
  const verified = routes.verified === true
  const at = parseInstant(routes.asOf)
  const ageMs = at === null ? null : Math.max(0, now - at)

  // An instant that cannot be read as one says nothing about when: the reading is then not known to be late,
  // and not known to be current either, so it is not counted.
  const overdue = ageMs !== null && ageMs > OverdueAfterSeconds * 1000
  return { read, verified, ageMs, overdue, counted: read && verified && at !== null && !overdue }
}

/** One check, as a row: which part it is in, and what was said of it. */
export interface RouteRow {
  /** How an address names the row: checks/AroundTunnel. It is the check, so a row keeps its name when it changes part. */
  id: string
  part: RoutePart
  check: string
  /** A finding by its severity; in order as up, and only on a reading that is counted; cannot be told as unknown. */
  status: Status
  /** The word beside the status: the severity or the reason by the API's name, or that it is in order. */
  word: string
  /** SwitchBoard's words: what was seen, or why it could not be told. */
  said: string
  /** What a finding means for the person. Null in the other two parts. */
  means: string | null
  /** A finding's severity, by the API's name. */
  severity: string | null
  /** Why a check could not tell, by the API's name. */
  reason: string | null
  /** The routes a finding is about. Empty in the other two parts, and for a finding that is about none. */
  routes: readonly MachineRoute[]
  /** How many more routes a finding is about than are listed. */
  routesNotListed: number
  /** The gateway a finding is about, when it is about one. */
  gateway: GatewayChange | null
}

type Unplaced = Omit<RouteRow, 'id'>

/** The findings, what matters now first and otherwise in the daemon's order. The daemon's own list is left as it was. */
function inOrderOfWeight(findings: readonly RouteFinding[]): RouteFinding[] {
  return findings
    .map((finding, index) => ({ finding, index }))
    .sort((a, b) => rankOfSeverity(a.finding.severity) - rankOfSeverity(b.finding.severity) || a.index - b.index)
    .map(({ finding }) => finding)
}

/**
 * The checks in rows: the findings, what matters now first and otherwise in the daemon's order; then what is in
 * order; then what cannot be told. What the daemon says is in order is drawn as good only on a reading that is
 * counted: on any other it is drawn as unknown, whatever the answer holds.
 */
export function rowsOf(routes: MachineRoutes, now: number): RouteRow[] {
  const { counted } = worthOf(routes, now)
  const findings = inOrderOfWeight(routes.findings).map(
    (finding): Unplaced => ({
      part: 'findings',
      check: finding.check,
      status: statusOfSeverity(finding.severity),
      word: finding.severity,
      said: finding.seen,
      means: finding.means,
      severity: finding.severity,
      reason: null,
      routes: finding.routes,
      routesNotListed: finding.routesNotListed,
      gateway: finding.gateway,
    }),
  )
  const inOrder = routes.inOrder.map(
    (check): Unplaced => ({ part: 'inOrder', check: check.check, status: counted ? 'up' : 'unknown', word: 'in order', said: check.seen, means: null, severity: null, reason: null, routes: [], routesNotListed: 0, gateway: null }),
  )
  const cannotBeTold = routes.cannotBeTold.map(
    (check): Unplaced => ({ part: 'cannotBeTold', check: check.check, status: 'unknown', word: check.reason, said: check.because, means: null, severity: null, reason: check.reason, routes: [], routesNotListed: 0, gateway: null }),
  )

  const rows = [...findings, ...inOrder, ...cannotBeTold]
  const ids = idsOf(rows.map((row) => row.check))
  return rows.map((row, index) => ({ ...row, id: `checks/${ids[index] ?? row.check}` }))
}

export interface RouteCounts {
  findings: number
  /** Findings that matter now. */
  now: number
  /** Findings that are worth knowing. A finding of a severity this dashboard does not know is in neither count. */
  worthKnowing: number
  inOrder: number
  cannotBeTold: number
}

export function countsOf(routes: MachineRoutes): RouteCounts {
  const of = (severity: string): number => routes.findings.filter((finding) => finding.severity === severity).length
  return { findings: routes.findings.length, now: of('Now'), worthKnowing: of('WorthKnowing'), inOrder: routes.inOrder.length, cannotBeTold: routes.cannotBeTold.length }
}

export interface RouteSummary {
  status: Status
  /** The whole in a word or two: how many findings, that all is in order, or why that cannot be said. */
  state: string
  /** The findings by severity, in the API's names: 1 Now · 0 WorthKnowing. Null while there is no finding. */
  severities: string | null
  /** What stands beside it: how many checks are in order and how many cannot be told, or why there is nothing to count. */
  facts: string[]
  /** What the reading is worth, where the state does not already say: unverified, reading overdue. */
  flags: string[]
}

/**
 * This Mac's routes in a line. A finding decides it, and a finding stands on any reading. With no finding it is
 * up only when every check looked and found what it looks at in order, on a reading that is counted. Otherwise
 * it is unknown, and the state says which way: not read yet, unverified, overdue, cannot be told, or no finding
 * with the counts that keep that from being good news.
 */
export function summaryOf(routes: MachineRoutes, now: number): RouteSummary {
  const counts = countsOf(routes)
  const worth = worthOf(routes, now)
  const tallies = [`${String(counts.inOrder)} in order`, `${String(counts.cannotBeTold)} cannot be told`]
  const overdue = worth.overdue ? ['reading overdue'] : []

  if (counts.findings > 0) {
    const other = counts.findings - counts.now - counts.worthKnowing
    return {
      status: counts.now > 0 ? 'down' : 'attention',
      state: counts.findings === 1 ? '1 finding' : `${String(counts.findings)} findings`,
      severities: `${String(counts.now)} Now · ${String(counts.worthKnowing)} WorthKnowing${other > 0 ? ` · ${String(other)} of a severity not known` : ''}`,
      facts: tallies,
      flags: worth.read && !worth.verified ? ['unverified', ...overdue] : overdue,
    }
  }

  const unknown = (state: string, facts: string[] = tallies, flags: string[] = []): RouteSummary => ({ status: 'unknown', state, severities: null, facts, flags })
  if (!worth.read) {
    return unknown('not read yet', [`the daemon reads as it starts, and then every ${String(ReadEverySeconds)} s`])
  }

  if (!worth.verified) {
    return unknown('unverified', tallies, overdue)
  }

  if (worth.overdue) {
    return unknown('overdue')
  }

  if (counts.inOrder === 0) {
    return unknown('cannot be told')
  }

  if (counts.cannotBeTold > 0) {
    return unknown('no finding')
  }

  // What is left that keeps a reading from being counted: an instant that is not one.
  if (!worth.counted) {
    return unknown('no finding', tallies, ['when it was read is not known'])
  }

  const checks = counts.inOrder
  return { status: 'up', state: 'all in order', severities: null, facts: [`${String(checks)} of ${String(checks)} checks`], flags: [] }
}

/** The findings by name, each with its severity, what matters now first: AroundTunnel Now. */
export function findingNames(routes: MachineRoutes): string[] {
  return inOrderOfWeight(routes.findings).map((finding) => `${finding.check} ${finding.severity}`)
}

/**
 * What has to be said above the list before anything in it is read, when a reading there is cannot be relied on
 * as it stands: it is unverified, or it is overdue. Before the first reading there is nothing to qualify, and
 * the state and every check already say so.
 */
export interface RouteNotice {
  kind: 'unverified' | 'overdue'
  /** The value it is about, as the API names and gives it: verified false. */
  value: string
  says: string
}

export function noticesOf(routes: MachineRoutes, now: number): RouteNotice[] {
  const worth = worthOf(routes, now)
  if (!worth.read) {
    return []
  }

  const notices: RouteNotice[] = []
  if (routes.verified === false) {
    notices.push({
      kind: 'unverified',
      value: 'verified false',
      says: `This reading was taken on a version of macOS the reader of this Mac’s routes was not verified on, or on one that could not be told. It was verified on ${routes.verifiedOn}. A finding still stands. Nothing is counted as in order: what looked in order is listed under Cannot be told, with the reason UnverifiedVersion.`,
    })
  } else if (routes.verified === null) {
    notices.push({
      kind: 'unverified',
      value: 'verified null',
      says: 'The answer does not say whether this reading was taken on a version of macOS its source was verified on, so it is not taken to be. A finding still stands, and nothing is drawn as in order.',
    })
  }

  if (worth.overdue && worth.ageMs !== null) {
    notices.push({
      kind: 'overdue',
      value: `asOf ${routes.asOf ?? ''}`,
      says: `The daemon reads this Mac’s routes every ${String(ReadEverySeconds)} s, and this reading is ${span(worth.ageMs)} old. It says what was, not what is: a finding still stands, and nothing is drawn as in order until a newer reading comes.`,
    })
  }

  return notices
}

export interface RoutePartView {
  part: RoutePart
  /** What the part is called on screen. */
  title: string
  /** What being in this part means, in a line. */
  about: string
  count: number
  /** How many checks the answer holds in all three parts together. */
  of: number
  rows: RouteRow[]
  /** What the part says while it has no row. Null while it has one. */
  empty: string | null
}

function emptyOf(part: RoutePart, counts: RouteCounts, routes: MachineRoutes): string {
  switch (part) {
    case 'findings':
      if (counts.inOrder + counts.cannotBeTold === 0) {
        return 'No finding, and no check answered either way: nothing was looked at.'
      }

      if (routes.asOf === null) {
        return 'No finding, and nothing has been read yet: nothing was looked at.'
      }

      if (routes.verified === false) {
        return 'No finding. A finding would stand on this version of macOS; that there is none is not counted as in order.'
      }

      return counts.cannotBeTold === 0
        ? `No finding: every check looked. ${String(counts.inOrder)} in order, 0 cannot be told.`
        : `No finding among the checks that could look: ${String(counts.inOrder)} in order, ${String(counts.cannotBeTold)} cannot be told. What cannot be told says nothing either way.`
    case 'inOrder':
      return routes.verified === false ? 'Nothing is counted as in order on a version of macOS the reader was not verified on.' : 'No check was found in order.'
    case 'cannotBeTold':
      return 'Every check could look: none is left that cannot be told.'
  }
}

const PartWords: Record<RoutePart, Pick<RoutePartView, 'title' | 'about'>> = {
  findings: { title: 'Findings', about: 'A way around the tunnel, or a gateway that is another machine' },
  inOrder: { title: 'In order', about: 'Looked at, and found in order' },
  cannotBeTold: { title: 'Cannot be told', about: 'Could not be looked at. Never the same as in order' },
}

/** What a part is called on screen. */
export function titleOfPart(part: RoutePart): string {
  return PartWords[part].title
}

/**
 * The three parts. All three are always there, each with its count, and a part with no row says that it has
 * none: a part that was left out would look like a part that was never looked for.
 */
export function partsOf(routes: MachineRoutes, now: number): RoutePartView[] {
  const rows = rowsOf(routes, now)
  const counts = countsOf(routes)
  return RouteParts.map((part) => {
    const own = rows.filter((row) => row.part === part)
    return { part, ...PartWords[part], count: own.length, of: rows.length, rows: own, empty: own.length === 0 ? emptyOf(part, counts, routes) : null }
  })
}

/** The row the page opens on: the first finding, then the first check that could not tell, then the first there is. */
export function mostTellingRow(rows: readonly RouteRow[]): string | null {
  return (rows.find((row) => row.part === 'findings') ?? rows.find((row) => row.part === 'cannotBeTold') ?? rows[0])?.id ?? null
}

/** A route's range as it is written everywhere: its destination, a slash, and its prefix length. Nothing of either is changed. */
export function rangeOf(route: MachineRoute): string {
  return `${route.destination}/${String(route.prefixLength)}`
}

/** Which way a route goes, in the daemon's own turn of phrase: by an interface, through a gateway or directly on the link. */
export function wayOf(route: MachineRoute): string {
  const by = route.interface === null ? '' : `by ${route.interface}`
  if (route.gateway === null) {
    return by === '' ? 'directly on the link' : `${by}, directly on the link`
  }

  return by === '' ? `through ${route.gateway}` : `${by} through ${route.gateway}`
}

/** One change between two readings, as a row. */
export interface RouteChangeRow {
  /** How an address names the row: changes/ and the instant of its reading, with a count when several share one. */
  id: string
  change: RouteChange
  /** What it is about, in a line: the route, or the gateway with its hardware address before and now. Empty when it names neither. */
  about: string
}

/** What a change is about, in a line. */
export function aboutChange(change: Pick<RouteChange, 'route' | 'gateway'>): string {
  if (change.gateway !== null) {
    return `${change.gateway.address} · ${change.gateway.hardwareAddressBefore} → ${change.gateway.hardwareAddress}`
  }

  return change.route === null ? '' : `${rangeOf(change.route)} ${wayOf(change.route)}`
}

/**
 * The changes in rows, in the daemon's order, which is newest first. A row is named by the instant of its
 * reading, so that no address of this Mac's network is written into the address of the page.
 */
export function changeRowsOf(routes: MachineRoutes): RouteChangeRow[] {
  const ids = idsOf(routes.changes.map((change) => change.at))
  return routes.changes.map((change, index) => ({ id: `changes/${ids[index] ?? change.at}`, change, about: aboutChange(change) }))
}

/**
 * What the page draws, from what was last read. Until an answer has been read there is none to draw: the page
 * says that it is asking, or shows the refusal. It never draws three empty parts in place of an answer it did
 * not get.
 */
export type RoutesView =
  | { shows: 'asking' }
  | { shows: 'refusal'; error: unknown }
  | {
      shows: 'routes'
      routes: MachineRoutes
      /** Why the latest ask failed, when it did. What is shown is then an earlier answer, and is said to be. */
      failed: unknown
    }

export function viewOf(read: { data: MachineRoutes | null; error: unknown }): RoutesView {
  const failed = read.error ?? null
  if (read.data !== null) {
    return { shows: 'routes', routes: read.data, failed }
  }

  return failed === null ? { shows: 'asking' } : { shows: 'refusal', error: failed }
}
