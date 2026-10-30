// The dashboard's only way to the system: SwitchBoard's own API. It never talks to the engine, and it knows
// nothing of the engine's protocol. Types mirror the daemon's contracts in the Contracts project of each module.

export type RoutingMode = 'Unknown' | 'Rule' | 'Global' | 'Direct'
export type ProxyGroupKind = 'Unknown' | 'Selector' | 'Fallback' | 'UrlTest' | 'LoadBalance' | 'Relay'
export type ControllerTransport = 'Unknown' | 'UnixSocket' | 'LoopbackTcp'
export type ControllerExposure = 'Unknown' | 'Closed' | 'SecretProtected' | 'Open'
export type EngineUiState = 'Closed' | 'Open'
export type ActorKind = 'AccessToken' | 'LocalOperator'
export type ControlActionKind = 'SelectProxy' | 'IssueAccessToken' | 'RevokeAccessToken' | 'OpenEngineUi' | 'CloseEngineUi' | 'SetRecoveryMode' | 'ApproveMachineBaseline' | 'RestartEngine' | 'ReserveEngineRestart'
export type ControlOutcome = 'Succeeded' | 'Rejected' | 'Failed' | 'Accepted' | 'Uncertain'
export type Permission = 'Observe' | 'Control' | 'Administer'
export type RecoveryMode = 'Off' | 'Watch'
export type ProbeKind =
  | 'GuardEffect'
  | 'LinkPrimary'
  | 'DirectEngine'
  | 'DirectOwn'
  | 'EngineProcess'
  | 'EngineController'
  | 'EngineTunnel'
  | 'EngineDns'
  | 'ExitSelected'
  | 'ExitAny'
  | 'ClientProxy'
  | 'ClientTunnel'
export type SignalReading = 'NotAsked' | 'Unknown' | 'Up' | 'Down' | 'Intercepted'
export type Diagnosis =
  | 'Stopped'
  | 'Unguarded'
  | 'EngineDown'
  | 'TunnelDown'
  | 'Settling'
  | 'OfflineNoLink'
  | 'OfflineSignInPage'
  | 'OfflineNoInternet'
  | 'ExitDown'
  | 'ExitsStalled'
  | 'PathBroken'
  | 'Online'
  | 'Unclear'
export type FollowUp = 'Nothing' | 'Burst' | 'RestoreGuard' | 'SoftResetThenRecovery' | 'Recovery'
export type ManagedNetworkState = 'NotAsked' | 'Unknown' | 'Stopped' | 'Sealed' | 'Running'

export interface EngineStatus {
  version: string
  mode: RoutingMode
  tunnel: { enabled: boolean; device: string | null; stack: string | null }
  inbound: { proxyPort: number; allowLan: boolean }
  controller: { transport: ControllerTransport; exposure: ControllerExposure; isExclusive: boolean }
  outboundInterface: string | null
  ipv6Enabled: boolean
}

export interface ProxyGroup {
  name: string
  kind: ProxyGroupKind
  acceptsManualSelection: boolean
  selected: string | null
  members: string[]
}

export interface ControlAuditEntry {
  id: string
  occurredAt: string
  actor: { kind: ActorKind; tokenId: string | null; name: string }
  action: ControlActionKind
  target: string
  previousValue: string | null
  requestedValue: string | null
  outcome: ControlOutcome
  reason: string | null
  requestId: string | null
  operationId: string | null
  encodingVersion: number
}

/** The audit trail as the daemon keeps it: its newest entries, and what it says of the ones it no longer has. */
/** How an entry of the trail fails to follow from the one before it, as the daemon names it. */
export type AuditBreakKind = 'Altered' | 'Removed' | 'ReorderedOrReplaced'

/**
 * Whether the trail's entries still follow from one another. Each is linked to the one before it, and the
 * daemon walks the links when it starts and once a day. It shows an entry that was changed, removed, or put in
 * another order by something that did not make the links again; whoever can write the store can.
 */
export interface AuditIntegrity {
  intact: boolean
  /** When the daemon last walked the trail. */
  asOf: string | null
  entriesChecked: number
  /** The first place the trail does not follow, when it is not intact. The kind is one of AuditBreakKind, or a word a newer daemon has that this dashboard does not. */
  firstBreak: { sequence: number; kind: string } | null
}

/** The audit trail as the daemon keeps it: its newest entries, and what it says of the ones it no longer has. */
export interface ControlAuditTrail {
  entries: ControlAuditEntry[]
  /** How many older entries the daemon has dropped to keep the trail within its window and its cap. */
  dropped: number
  /** When the oldest entry it still keeps was made, or null when it keeps none. */
  oldestKeptAt: string | null
  /** Null until the daemon has walked the trail once, and from a daemon that does not link its entries. */
  integrity: AuditIntegrity | null
}

/** What the daemon says of the trail's links, read as input: anything that is not that shape is no answer. */
function integrityOf(answer: unknown): AuditIntegrity | null {
  if (!isRecord(answer) || typeof answer['intact'] !== 'boolean') {
    return null
  }

  const broken = answer['firstBreak']
  return {
    intact: answer['intact'],
    asOf: typeof answer['asOf'] === 'string' ? answer['asOf'] : null,
    entriesChecked: typeof answer['entriesChecked'] === 'number' ? answer['entriesChecked'] : 0,
    firstBreak:
      isRecord(broken) && typeof broken['sequence'] === 'number' && typeof broken['kind'] === 'string' ? { sequence: broken['sequence'], kind: broken['kind'] } : null,
  }
}

export interface NetworkSignal {
  probe: ProbeKind
  reading: SignalReading
  since: string | null
  /** For a signal that is down: from the first of its failures to the latest one heard. */
  failingForSeconds: number
  /** Whether its last answer was a failure. A signal that is up and failing is on its way down. */
  failing: boolean
}

/** One change of diagnosis, with the signals it was made from. */
export interface DiagnosisChange {
  at: string
  previous: Diagnosis | null
  diagnosis: Diagnosis
  wouldFollow: FollowUp
  settling: boolean
  network: ManagedNetworkState
  signals: NetworkSignal[]
}

/** What the network monitor knows now. While its recovery mode is Off, nothing is asked and the rest says nothing. */
export interface NetworkWatch {
  recoveryMode: RecoveryMode
  diagnosis: Diagnosis | null
  wouldFollow: FollowUp | null
  since: string | null
  settling: boolean
  bursting: boolean
  network: ManagedNetworkState
  signals: NetworkSignal[]
  recent: DiagnosisChange[]
}

/** The recovery mode as it is stored, which is the one place it is kept. */
export interface StoredRecoveryMode {
  mode: RecoveryMode
  /** When it was last changed, or null when nobody has ever set it. */
  changedAt: string | null
}

/** Which way a protection's switch means, or that it is not a switch. */
export type ProtectionSense = 'OnProtects' | 'OnExposes' | 'NotASwitch'
/** What a reading of a protection says. */
export type ReadingState = 'On' | 'Off' | 'Version' | 'Members' | 'NotRead'
/** What a reading comes to for this Mac. A page colours by this, and never by the state. */
export type ReadingStanding = 'Protected' | 'Exposed' | 'NotJudged' | 'NotRead' | 'Unverified'

/** One protection of this Mac and its latest reading. */
export interface ProtectionReading {
  /** Which protection, by SwitchBoard's name for it. The set grows: a name is kept as it came. */
  protection: string
  /** That name in words, for a person. */
  name: string
  sense: ProtectionSense
  state: ReadingState
  standing: ReadingStanding
  /** Where it was read from: a call's name, or a file's path. */
  source: string
  /** When it was read, or when reading it was last tried. */
  readAt: string
  /** A few words on what was found. */
  detail: string
  /** Why it was not read, by the daemon's name for the reason. Null for every other state. */
  notReadBecause: string | null
  /** The version that was read, when the state is Version. */
  version: string | null
  /** How many belong to it, when the state is Members. */
  members: number | null
  /** Who they are. Given only to a session that also holds Administer; null otherwise. */
  memberNames: string[] | null
  /** Whether it was read on a version of macOS its source was verified on. What is false here never stands Protected. */
  verified: boolean
  /** The versions of macOS its source was verified on, in words. Null for a protection nothing reads. */
  verifiedOn: string | null
}

/** This Mac's posture: every protection with its latest reading, as the daemon last read them. */
export interface Posture {
  /** When the readings were last taken together. */
  asOf: string
  protections: ProtectionReading[]
}

/** Posture as it comes: a reading may leave out whether it was verified, and is then taken as not verified. */
interface PostureAnswer {
  asOf: string
  protections: (Omit<ProtectionReading, 'verified'> & { verified?: boolean | null })[]
}

export type LeakSeverity = 'Now' | 'WorthKnowing'

/** One thing about the running engine that lets traffic leave another way than the rules say, or lets something reach this Mac. */
export interface LeakFinding {
  /** What it is, by SwitchBoard's name for it. */
  kind: string
  /** The check that found it. */
  check: string
  severity: LeakSeverity
  /** What was seen, in SwitchBoard's words. */
  seen: string
  /** The engine's own values that it was seen in, in the engine's words. Shown, never acted on. */
  engineSays: string
  /** What it means for the person. */
  means: string
}

/** A check that looked, and found what it looks at in order. */
export interface LeakCheckInOrder {
  check: string
  seen: string
  engineSays: string
}

/** A check that could not tell. This is never the same as in order. */
export interface LeakCheckNotTold {
  check: string
  /** Why, by the daemon's name for the reason. */
  reason: string
  /** Why, in SwitchBoard's words. */
  because: string
  /** What the engine did say about it, when it said anything. */
  engineSays: string
}

/**
 * The leak audit: where the engine, as it is running now, lets traffic leave another way than the rules say,
 * or lets something reach this Mac. Every check is in exactly one of the three lists, so that what could not
 * be looked at is never read as in order.
 */
export interface LeakAudit {
  engineVersion: string
  findings: LeakFinding[]
  inOrder: LeakCheckInOrder[]
  cannotBeTold: LeakCheckNotTold[]
}

/** How much a finding about this Mac's routes matters. The same two names the leak audit gives its own. */
export type RouteSeverity = 'Now' | 'WorthKnowing'
/** Where the hardware address of the primary link's gateway was read, which says what it is worth. */
export type HardwareAddressSource = 'KernelNeighbourEntry' | 'SystemConfiguration'
/** What changed between two readings of this Mac's routes. */
export type RouteChangeKind = 'FindingAppeared' | 'FindingWent' | 'GatewayChanged'

/** One route of this Mac's, as a finding names it. */
export interface MachineRoute {
  /** The first address of the range it is for. */
  destination: string
  /** How many leading bits of the destination the range fixes. */
  prefixLength: number
  /** The interface it leaves by. Null for a route a lease carries when no link could be named. */
  interface: string | null
  /** The gateway it goes by. Null when the range is directly on the link. */
  gateway: string | null
}

/** A gateway whose hardware address is another than it was. */
export interface GatewayChange {
  address: string
  /** Its hardware address now. */
  hardwareAddress: string
  hardwareAddressBefore: string
}

/** One thing about this Mac's routes, its lease, or its gateway that is not as it should be. */
export interface RouteFinding {
  /** The check that found it. The set grows: a name is kept as it came. */
  check: string
  /** One of RouteSeverity, or a word a newer daemon has that this dashboard does not. */
  severity: string
  /** What was seen, in SwitchBoard's words. */
  seen: string
  /** What it means for the person. */
  means: string
  /** The routes it is about, those that make it matter now first. The daemon lists no more than twenty. */
  routes: MachineRoute[]
  /** How many more routes it is about than are listed. */
  routesNotListed: number
  /** The gateway it is about, when it is about one. */
  gateway: GatewayChange | null
}

/** A check of this Mac's routes that looked, and found what it looks at in order. */
export interface RouteCheckInOrder {
  check: string
  seen: string
}

/** A check of this Mac's routes that could not tell. This is never the same as in order. */
export interface RouteCheckNotTold {
  check: string
  /** Why, by the daemon's name for the reason. */
  reason: string
  /** Why, in SwitchBoard's words. */
  because: string
}

/** The gateway of the primary link, as it is seen now. */
export interface Gateway {
  address: string
  /** The interface it is reached by. */
  interface: string
  /** The range it is in, which the link is directly on. Null when no route says. */
  range: string | null
  /** Its hardware address now. Null when neither the kernel's table nor the system's configuration told one. */
  hardwareAddress: string | null
  /** The hardware address this network's gateway had when the network was first seen. */
  hardwareAddressFirstSeen: string | null
  /** When this network was first seen since the daemon started. */
  firstSeenAt: string | null
  /** Where hardwareAddress was read: one of HardwareAddressSource, or a word a newer daemon has. Null when there is none. */
  hardwareAddressSource: string | null
}

/** One change between two readings of this Mac's routes. */
export interface RouteChange {
  /** When the reading that showed it was taken. */
  at: string
  /** One of RouteChangeKind, or a word a newer daemon has that this dashboard does not. */
  kind: string
  /** The check it is about. */
  check: string
  /** The route it is about, when it is about one. */
  route: MachineRoute | null
  /** The gateway it is about, when it is about one. */
  gateway: GatewayChange | null
}

/**
 * What this Mac's own route table, its gateway's neighbour entry, and the lease of its primary link said when
 * the daemon last read them: whether anything sends traffic around the tunnel, and whether the gateway is still
 * the machine it was. Every check is in exactly one of the three lists, so that what could not be looked at is
 * never read as in order. It is evidence: the daemon changes nothing because of it.
 */
export interface MachineRoutes {
  /** When the reading was taken. Null before the first one, and then every check is in cannotBeTold. */
  asOf: string | null
  /**
   * Whether the reading was taken on a version of macOS its source was verified on. False on any other: a
   * finding then still stands, and nothing is in order. Null before the first reading, and when the answer
   * does not say; only true is ever taken for verified.
   */
  verified: boolean | null
  /** The versions of macOS the source was verified on, in words. */
  verifiedOn: string
  /** What was found: what matters now first, and then in the order of the checks. */
  findings: RouteFinding[]
  inOrder: RouteCheckInOrder[]
  cannotBeTold: RouteCheckNotTold[]
  /** The gateway of the primary link as it is seen now, when a route names one. */
  gateway: Gateway | null
  /** What changed between readings, newest first. The daemon keeps the newest two hundred. */
  changes: RouteChange[]
}

export interface EngineUi {
  state: EngineUiState
  address: string | null
  url: string | null
  expiresAt: string | null
}

export interface EngineUiGrant {
  engineUi: EngineUi
  secret: string
}

/** What is known of the token a session presents, once the daemon says. Designed, and answered with 404 until it is built. */
export interface AccessSession {
  /** The token's id: the 32 hexadecimal characters in the token's own shape. */
  tokenId: string | null
  name: string | null
  /** The permissions by name, as the daemon gives them. A name this dashboard does not know is kept as it came. */
  permissions: string[]
  issuedAt: string | null
  expiresAt: string | null
}

/** One call to the daemon and what came of it: what the `{ }` on a panel shows. It never holds the token. */
export interface CallRecord {
  method: string
  /** The route as the API names it, with its placeholders: /v1/network/routing/proxy-groups/{groupName}/selection. */
  route: string
  /** The path as it was sent. */
  path: string
  /** When it was asked, by this browser's clock, in milliseconds since the epoch. */
  askedAt: number
  durationMs: number
  /** The status of the answer, or null when nothing answered. */
  status: number | null
  /** A refusal's kind as the daemon names it, when it names one. */
  kind: string | null
  /** A refusal's title, when it has one. */
  title: string | null
  /** The id of the trace the daemon filed the request under, when it says. */
  traceId: string | null
  /** The instant the answer's facts were true, when the answer carries one. */
  asOf: string | null
  /** The answer as it was given, or null when there was none or it was withheld. */
  body: unknown
  /** True when the answer carries a secret: it is handed to whoever asked and kept nowhere else. */
  withheld: boolean
}

/** What a problem document says beyond its status. */
export interface Problem {
  /** The name of the error's type, stable, as the daemon names it. Null from a daemon that does not name kinds yet. */
  kind?: string | null
  /** The permission a refused call requires, when the daemon says. */
  requires?: string | null
  traceId?: string | null
  /** What is wrong with each field of a request that was refused as invalid. */
  fields?: readonly string[]
}

/** A refusal the daemon explained, as a problem document. */
export class ApiError extends Error {
  readonly status: number
  readonly detail: string | null
  readonly kind: string | null
  readonly requires: string | null
  readonly traceId: string | null
  readonly fields: readonly string[]

  constructor(status: number, title: string, detail: string | null, problem: Problem = {}) {
    super(title)
    this.name = 'ApiError'
    this.status = status
    this.detail = detail
    this.kind = problem.kind ?? null
    this.requires = problem.requires ?? null
    this.traceId = problem.traceId ?? null
    this.fields = problem.fields ?? []
  }
}

/** The daemon could not be reached at all. */
export class UnreachableError extends Error {
  constructor() {
    super('The daemon did not answer.')
    this.name = 'UnreachableError'
  }
}

type Fetcher = (input: string, init: RequestInit) => Promise<Response>
type Observer = (record: CallRecord) => void

interface Ask {
  method: string
  route: string
  path?: string
  body?: unknown
  signal?: AbortSignal | undefined
  /** True for the one call whose answer carries a secret. */
  secret?: boolean
  /**
   * Whether an answer has the parts a page will read. An answer that parses and is not what was asked for is
   * refused here, where it is met, and never handed on to be read as if it were.
   */
  shape?: (answer: unknown) => boolean
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

/** An answer that has a list under each of these names. */
function hasLists(...names: string[]): (answer: unknown) => boolean {
  return (answer) => isRecord(answer) && names.every((name) => Array.isArray(answer[name]))
}

/** Audit rows include explicit nullable correlation and their integer encoding version. */
function isControlAudit(answer: unknown): boolean {
  return isRecord(answer) && Array.isArray(answer['entries']) && answer['entries'].every((entry: unknown) =>
    hasTexts(entry, 'id', 'occurredAt', 'action', 'target', 'outcome') &&
    hasTexts(entry['actor'], 'kind', 'name') &&
    [entry['actor']['tokenId'], entry['previousValue'], entry['requestedValue'], entry['reason'], entry['requestId'], entry['operationId']]
      .every((value) => value === null || isText(value)) &&
    typeof entry['encodingVersion'] === 'number' && Number.isInteger(entry['encodingVersion']),
  )
}

/** An answer that has an object under each of these names. */
function hasParts(...names: string[]): (answer: unknown) => boolean {
  return (answer) => isRecord(answer) && names.every((name) => isRecord(answer[name]))
}

function isProxyGroups(answer: unknown): boolean {
  return (
    isRecord(answer) &&
    Array.isArray(answer['groups']) &&
    answer['groups'].every((group) => isRecord(group) && typeof group['name'] === 'string' && Array.isArray(group['members']))
  )
}

function isText(value: unknown): value is string {
  return typeof value === 'string'
}

/** A value the daemon gives only sometimes: text, or nothing. */
function isTextOrNothing(value: unknown): boolean {
  return value === null || value === undefined || typeof value === 'string'
}

/** A record that has text under each of these names. */
function hasTexts(value: unknown, ...names: string[]): value is Record<string, unknown> {
  return isRecord(value) && names.every((name) => isText(value[name]))
}

// A page draws every part of a reading, so every part is looked at here: one part of another kind, a list
// where a word should be, and the page would fail while drawing instead of saying what it met.
function isProtectionReading(reading: unknown): boolean {
  if (!hasTexts(reading, 'protection', 'name', 'sense', 'state', 'standing', 'source', 'readAt', 'detail')) {
    return false
  }

  const { members, memberNames, verified } = reading
  return (
    isTextOrNothing(reading['notReadBecause']) &&
    isTextOrNothing(reading['version']) &&
    isTextOrNothing(reading['verifiedOn']) &&
    (verified === null || verified === undefined || typeof verified === 'boolean') &&
    (members === null || members === undefined || typeof members === 'number') &&
    (memberNames === null || memberNames === undefined || (Array.isArray(memberNames) && memberNames.every(isText)))
  )
}

function isPosture(answer: unknown): boolean {
  return isRecord(answer) && isText(answer['asOf']) && Array.isArray(answer['protections']) && answer['protections'].every(isProtectionReading)
}

function isLeakAudit(answer: unknown): boolean {
  return (
    isRecord(answer) &&
    isText(answer['engineVersion']) &&
    Array.isArray(answer['findings']) &&
    answer['findings'].every((finding) => hasTexts(finding, 'kind', 'check', 'severity', 'seen', 'engineSays', 'means')) &&
    Array.isArray(answer['inOrder']) &&
    answer['inOrder'].every((inOrder) => hasTexts(inOrder, 'check', 'seen', 'engineSays')) &&
    Array.isArray(answer['cannotBeTold']) &&
    answer['cannotBeTold'].every((notTold) => hasTexts(notTold, 'check', 'reason', 'because', 'engineSays'))
  )
}

function isNothing(value: unknown): value is null | undefined {
  return value === null || value === undefined
}

function isMachineRoute(route: unknown): boolean {
  return hasTexts(route, 'destination') && typeof route['prefixLength'] === 'number' && isTextOrNothing(route['interface']) && isTextOrNothing(route['gateway'])
}

function isGatewayChange(change: unknown): boolean {
  return hasTexts(change, 'address', 'hardwareAddress', 'hardwareAddressBefore')
}

function isRouteFinding(finding: unknown): boolean {
  return (
    hasTexts(finding, 'check', 'severity', 'seen', 'means') &&
    Array.isArray(finding['routes']) &&
    finding['routes'].every(isMachineRoute) &&
    typeof finding['routesNotListed'] === 'number' &&
    (isNothing(finding['gateway']) || isGatewayChange(finding['gateway']))
  )
}

function isGateway(gateway: unknown): boolean {
  return hasTexts(gateway, 'address', 'interface') && ['range', 'hardwareAddress', 'hardwareAddressFirstSeen', 'firstSeenAt', 'hardwareAddressSource'].every((name) => isTextOrNothing(gateway[name]))
}

function isRouteChange(change: unknown): boolean {
  return hasTexts(change, 'at', 'kind', 'check') && (isNothing(change['route']) || isMachineRoute(change['route'])) && (isNothing(change['gateway']) || isGatewayChange(change['gateway']))
}

// As for posture: a page draws every part of this answer, so every part is looked at here.
function isMachineRoutes(answer: unknown): boolean {
  return (
    isRecord(answer) &&
    isTextOrNothing(answer['asOf']) &&
    (isNothing(answer['verified']) || typeof answer['verified'] === 'boolean') &&
    isText(answer['verifiedOn']) &&
    Array.isArray(answer['findings']) &&
    answer['findings'].every(isRouteFinding) &&
    Array.isArray(answer['inOrder']) &&
    answer['inOrder'].every((inOrder) => hasTexts(inOrder, 'check', 'seen')) &&
    Array.isArray(answer['cannotBeTold']) &&
    answer['cannotBeTold'].every((notTold) => hasTexts(notTold, 'check', 'reason', 'because')) &&
    (isNothing(answer['gateway']) || isGateway(answer['gateway'])) &&
    Array.isArray(answer['changes']) &&
    answer['changes'].every(isRouteChange)
  )
}

/** What the daemon gives only sometimes, as it comes: left out, or null, where a page reads null. */
type Sometimes<Whole, Names extends keyof Whole> = Omit<Whole, Names> & { [Name in Names]?: Whole[Name] | null }

type MachineRouteAnswer = Sometimes<MachineRoute, 'interface' | 'gateway'>
type RouteFindingAnswer = Omit<RouteFinding, 'routes' | 'gateway'> & { routes: MachineRouteAnswer[]; gateway?: GatewayChange | null }
type RouteChangeAnswer = Omit<RouteChange, 'route' | 'gateway'> & { route?: MachineRouteAnswer | null; gateway?: GatewayChange | null }

/** This Mac's routes as they come. */
interface MachineRoutesAnswer {
  asOf?: string | null
  verified?: boolean | null
  verifiedOn: string
  findings: RouteFindingAnswer[]
  inOrder: RouteCheckInOrder[]
  cannotBeTold: RouteCheckNotTold[]
  gateway?: Sometimes<Gateway, 'range' | 'hardwareAddress' | 'hardwareAddressFirstSeen' | 'firstSeenAt' | 'hardwareAddressSource'> | null
  changes: RouteChangeAnswer[]
}

function readMachineRoute(route: MachineRouteAnswer): MachineRoute {
  return { destination: route.destination, prefixLength: route.prefixLength, interface: route.interface ?? null, gateway: route.gateway ?? null }
}

export const Routes = {
  session: '/v1/platform/access/session',
  audit: '/v1/platform/audit',
  network: '/v1/network',
  recoveryMode: '/v1/network/recovery/mode',
  engine: '/v1/network/engine',
  engineUi: '/v1/network/engine/ui',
  engineUiOpen: '/v1/network/engine/ui/open',
  engineUiClose: '/v1/network/engine/ui/close',
  proxyGroups: '/v1/network/routing/proxy-groups',
  selection: '/v1/network/routing/proxy-groups/{groupName}/selection',
  leaks: '/v1/network/leaks',
  routes: '/v1/network/routes',
  posture: '/v1/machine/posture',
} as const

export class SwitchBoardApi {
  readonly #token: string
  readonly #fetcher: Fetcher
  readonly #observe: Observer | null

  constructor(token: string, fetcher: Fetcher = (input, init) => fetch(input, init), observe: Observer | null = null) {
    this.#token = token
    this.#fetcher = fetcher
    this.#observe = observe
  }

  /**
   * What this token is and may do. The route is designed and not built: a daemon that does not have it answers
   * 404, and that is null here, not a failure. The dashboard then goes by what it can tell for itself.
   */
  async getSession(signal?: AbortSignal): Promise<AccessSession | null> {
    try {
      return readSession(await this.#request<unknown>({ method: 'GET', route: Routes.session, signal }))
    } catch (error) {
      if (error instanceof ApiError && error.status === 404) {
        return null
      }

      throw error
    }
  }

  getEngine(signal?: AbortSignal): Promise<EngineStatus> {
    return this.#request({ method: 'GET', route: Routes.engine, signal, shape: hasParts('tunnel', 'inbound', 'controller') })
  }

  getNetworkWatch(signal?: AbortSignal): Promise<NetworkWatch> {
    return this.#request({ method: 'GET', route: Routes.network, signal, shape: hasLists('signals', 'recent') })
  }

  getRecoveryMode(signal?: AbortSignal): Promise<StoredRecoveryMode> {
    return this.#request({ method: 'GET', route: Routes.recoveryMode, signal, shape: isRecord })
  }

  /** Sets how far the network monitor goes. Under any mode but Off the daemon sends requests of its own. Needs the Administer permission. */
  setRecoveryMode(mode: RecoveryMode): Promise<StoredRecoveryMode> {
    return this.#request({ method: 'PUT', route: Routes.recoveryMode, body: { mode } })
  }

  async listProxyGroups(signal?: AbortSignal): Promise<ProxyGroup[]> {
    return (await this.#request<{ groups: ProxyGroup[] }>({ method: 'GET', route: Routes.proxyGroups, signal, shape: isProxyGroups })).groups
  }

  /** Changes where traffic leaves. Needs the Control permission. */
  selectProxy(group: string, proxy: string): Promise<ProxyGroup> {
    // A name is one escaped segment, so it can never change which route is called.
    const path = Routes.selection.replace('{groupName}', encodeURIComponent(group))
    return this.#request({ method: 'PUT', route: Routes.selection, path, body: { proxy } })
  }

  /** The newest entries of the audit trail, with what the daemon says of the ones it has dropped. */
  async readControlAudit(limit: number, signal?: AbortSignal): Promise<ControlAuditTrail> {
    const path = `${Routes.audit}?limit=${String(limit)}`
    const answer = await this.#request<{ entries: ControlAuditEntry[]; dropped?: unknown; oldestKeptAt?: unknown; integrity?: unknown }>({
      method: 'GET',
      route: Routes.audit,
      path,
      signal,
      shape: isControlAudit,
    })

    // A daemon from before the trail had a window says nothing of it: nothing was dropped then.
    return {
      entries: answer.entries,
      dropped: typeof answer.dropped === 'number' && answer.dropped > 0 ? answer.dropped : 0,
      oldestKeptAt: typeof answer.oldestKeptAt === 'string' ? answer.oldestKeptAt : null,
      integrity: integrityOf(answer.integrity),
    }
  }

  async listControlAudit(limit: number, signal?: AbortSignal): Promise<ControlAuditEntry[]> {
    return (await this.readControlAudit(limit, signal)).entries
  }

  /**
   * This Mac's posture, as the daemon last read it. The daemon reads on its own clock and answers from what it
   * keeps, so asking costs no reading of the Mac. What it gives only sometimes is null here when it is not given,
   * and a reading that does not say it was verified is taken as not verified.
   */
  async getPosture(signal?: AbortSignal): Promise<Posture> {
    const answer = await this.#request<PostureAnswer>({ method: 'GET', route: Routes.posture, signal, shape: isPosture })

    return {
      asOf: answer.asOf,
      protections: answer.protections.map((reading) => ({
        ...reading,
        notReadBecause: reading.notReadBecause ?? null,
        version: reading.version ?? null,
        members: reading.members ?? null,
        memberNames: reading.memberNames ?? null,
        verified: reading.verified ?? false,
        verifiedOn: reading.verifiedOn ?? null,
      })),
    }
  }

  /**
   * The leak audit. The daemon makes it when it is asked, from four reads of the engine: this is called when a
   * person asks for it, and never on a timer.
   */
  getLeakAudit(signal?: AbortSignal): Promise<LeakAudit> {
    return this.#request({ method: 'GET', route: Routes.leaks, signal, shape: isLeakAudit })
  }

  /**
   * This Mac's routes, as the daemon last read them. The daemon reads on its own clock and answers from what it
   * keeps, so asking costs no reading of the Mac. What it gives only sometimes is null here when it is not
   * given, and a reading that does not say it was verified is not taken for verified.
   */
  async getRoutes(signal?: AbortSignal): Promise<MachineRoutes> {
    const answer = await this.#request<MachineRoutesAnswer>({ method: 'GET', route: Routes.routes, signal, shape: isMachineRoutes })
    const gateway = answer.gateway ?? null

    return {
      asOf: answer.asOf ?? null,
      verified: answer.verified ?? null,
      verifiedOn: answer.verifiedOn,
      findings: answer.findings.map((finding) => ({
        check: finding.check,
        severity: finding.severity,
        seen: finding.seen,
        means: finding.means,
        routes: finding.routes.map(readMachineRoute),
        routesNotListed: finding.routesNotListed,
        gateway: finding.gateway ?? null,
      })),
      inOrder: answer.inOrder,
      cannotBeTold: answer.cannotBeTold,
      gateway:
        gateway === null
          ? null
          : {
              address: gateway.address,
              interface: gateway.interface,
              range: gateway.range ?? null,
              hardwareAddress: gateway.hardwareAddress ?? null,
              hardwareAddressFirstSeen: gateway.hardwareAddressFirstSeen ?? null,
              firstSeenAt: gateway.firstSeenAt ?? null,
              hardwareAddressSource: gateway.hardwareAddressSource ?? null,
            },
      changes: answer.changes.map((change) => ({ at: change.at, kind: change.kind, check: change.check, route: isNothing(change.route) ? null : readMachineRoute(change.route), gateway: change.gateway ?? null })),
    }
  }

  getEngineUi(signal?: AbortSignal): Promise<EngineUi> {
    return this.#request({ method: 'GET', route: Routes.engineUi, signal, shape: isRecord })
  }

  /** Opens the engine's own web UI for a limited time. Needs the Administer permission. */
  openEngineUi(lifetimeMinutes: number | null): Promise<EngineUiGrant> {
    return this.#request({ method: 'POST', route: Routes.engineUiOpen, body: lifetimeMinutes === null ? {} : { lifetimeMinutes }, secret: true })
  }

  closeEngineUi(): Promise<EngineUi> {
    return this.#request({ method: 'POST', route: Routes.engineUiClose, body: {} })
  }

  async #request<T>(ask: Ask): Promise<T> {
    const path = ask.path ?? ask.route

    // SECURITY INVARIANT: the token travels in the Authorization header and nowhere else: never in a URL, a
    // cookie, or a request body. Requests go to this origin only, are never cached, and follow no redirect.
    const headers: Record<string, string> = { Accept: 'application/json', Authorization: `Bearer ${this.#token}` }
    const init: RequestInit = { method: ask.method, headers, credentials: 'omit', cache: 'no-store', redirect: 'error', referrerPolicy: 'no-referrer' }
    if (ask.body !== undefined) {
      headers['Content-Type'] = 'application/json'
      init.body = JSON.stringify(ask.body)
    }

    if (ask.signal !== undefined) {
      init.signal = ask.signal
    }

    const askedAt = Date.now()
    const began = performance.now()

    // SECURITY INVARIANT: what is kept of a call is its route, its path, and its answer. The request's headers,
    // and with them the token, are never part of it; and an answer that carries a secret is not kept at all.
    const record = (status: number | null, body: unknown, refusal: ApiError | null, traceId: string | null): void => {
      this.#observe?.({
        method: ask.method,
        route: ask.route,
        path,
        askedAt,
        durationMs: performance.now() - began,
        status,
        kind: refusal?.kind ?? null,
        title: refusal?.message ?? null,
        traceId,
        asOf: ask.secret === true ? null : asOfOf(body),
        body: ask.secret === true ? null : body,
        withheld: ask.secret === true && refusal === null && status !== null,
      })
    }

    let response: Response
    try {
      response = await this.#fetcher(path, init)
    } catch (error) {
      if (error instanceof DOMException && error.name === 'AbortError') {
        throw error
      }

      record(null, null, null, null)
      throw new UnreachableError()
    }

    const traceId = response.headers.get('Trace-Id')
    if (!response.ok) {
      const { refusal, problem } = await toApiError(response, traceId)
      record(response.status, problem, refusal, refusal.traceId)
      throw refusal
    }

    let answer: T
    try {
      answer = (await response.json()) as T
    } catch {
      // Refuse rather than guess: an answer that is not what was asked for is a failure, and is said as one.
      // The kind is the dashboard's own word, since the daemon said nothing that could be read.
      const unread = new ApiError(response.status, 'The answer could not be read.', null, { kind: 'UnreadableAnswer', traceId })
      record(response.status, null, unread, traceId)
      throw unread
    }

    if (ask.shape !== undefined && !ask.shape(answer)) {
      // The same refusal, for the same reason: it was read, and it is not what was asked for. A page that
      // read it anyway would fail somewhere else, with nothing to say where the fault was.
      const other = new ApiError(response.status, 'The answer is not what was asked for.', null, { kind: 'UnreadableAnswer', traceId })
      record(response.status, null, other, traceId)
      throw other
    }

    record(response.status, answer, null, traceId)
    return answer
  }
}

/** The instant an answer's facts were true, when the answer says. It is part of the read model, not an envelope. */
export function asOfOf(answer: unknown): string | null {
  if (typeof answer !== 'object' || answer === null || !('asOf' in answer)) {
    return null
  }

  return typeof answer.asOf === 'string' ? answer.asOf : null
}

function text(value: unknown): string | null {
  return typeof value === 'string' && value !== '' ? value : null
}

/**
 * Reads the session as the daemon gives it. The route is designed and not built, so what is read is what the
 * design names, and anything else is left out: an id, a name, the permissions by name, issued, expires.
 */
function readSession(answer: unknown): AccessSession {
  const given = typeof answer === 'object' && answer !== null ? (answer as Record<string, unknown>) : {}
  const id = text(given['tokenId']) ?? text(given['id'])
  const permissions = given['permissions']

  // The permissions are designed as an array of names. A flags value written as text, "Observe, Control", is
  // what the daemon would give before that is built, and is read the same way.
  const names = Array.isArray(permissions) ? permissions.filter((name): name is string => typeof name === 'string') : (text(permissions)?.split(',') ?? [])

  return {
    tokenId: id === null ? null : id.replaceAll('-', '').toLowerCase(),
    name: text(given['name']),
    permissions: names.map((name) => name.trim()).filter((name) => name !== '' && name !== 'None'),
    issuedAt: text(given['issuedAt']),
    expiresAt: text(given['expiresAt']),
  }
}

/** What is wrong with each field, from either shape a validation failure comes in. */
function readFields(errors: unknown): string[] {
  if (Array.isArray(errors)) {
    return errors.flatMap((entry: unknown) => {
      if (typeof entry !== 'object' || entry === null) {
        return []
      }

      const { name, reason } = entry as { name?: unknown; reason?: unknown }
      return typeof reason === 'string' ? [typeof name === 'string' ? `${name}: ${reason}` : reason] : []
    })
  }

  if (typeof errors === 'object' && errors !== null) {
    return Object.entries(errors).flatMap(([name, reasons]) =>
      (Array.isArray(reasons) ? reasons : [reasons]).filter((reason): reason is string => typeof reason === 'string').map((reason) => `${name}: ${reason}`),
    )
  }

  return []
}

async function toApiError(response: Response, traceHeader: string | null): Promise<{ refusal: ApiError; problem: unknown }> {
  let title = response.statusText
  let detail: string | null = null
  let problem: unknown = null
  const said: { kind: string | null; requires: string | null; traceId: string | null; fields: string[] } = { kind: null, requires: null, traceId: traceHeader, fields: [] }
  try {
    problem = await response.json()
    const given = typeof problem === 'object' && problem !== null ? (problem as Record<string, unknown>) : {}
    title = text(given['title']) ?? title
    detail = text(given['detail'])
    said.kind = text(given['kind'])
    said.requires = text(given['requires'])
    said.traceId = traceHeader ?? text(given['traceId'])
    said.fields = readFields(given['errors'])
  } catch {
    // A refusal without a problem document, such as 401 and 403, is described by its status alone.
  }

  return { refusal: new ApiError(response.status, title, detail, said), problem }
}

/**
 * What a failure is, by the name the daemon gives it. A daemon that names kinds decides this; one that does not
 * yet is read by its status, which is all there is to go by. Never by its text.
 */
export function kindOfFailure(error: unknown): string {
  if (error instanceof UnreachableError) {
    return 'NoAnswer'
  }

  if (!(error instanceof ApiError)) {
    return 'Unexpected'
  }

  if (error.kind !== null) {
    return error.kind
  }

  switch (error.status) {
    case 400:
      return 'InvalidValue'
    case 401:
      return 'Unauthenticated'
    case 403:
      return 'Forbidden'
    case 404:
      return 'NotFound'
    case 502:
    case 504:
      return 'DaemonUnreachable'
    case 503:
      return 'EngineUnavailable'
    default:
      return `HTTP ${String(error.status)}`
  }
}

/** Says what went wrong in words for the person at the dashboard. */
export function describeFailure(error: unknown, needs: Permission): string {
  if (error instanceof UnreachableError) {
    return 'The daemon did not answer. Is it running?'
  }

  if (error instanceof ApiError) {
    switch (kindOfFailure(error)) {
      case 'Unauthenticated':
        return 'The access token was not accepted.'
      case 'Forbidden':
        return `This access token lacks the ${error.requires ?? needs} permission.`
      case 'CrossOrigin':
        return 'The web gateway refused the call: it did not come from the dashboard’s own page.'
      case 'DaemonUnreachable':
        return 'The web gateway answered, and the daemon did not.'
      default:
        return error.detail ?? (error.fields.length > 0 ? error.fields.join(' ') : error.message)
    }
  }

  return 'Something unexpected went wrong.'
}

/** A token that is not accepted, whichever way the daemon says so. It ends the session. */
export function isUnauthenticated(error: unknown): boolean {
  return error instanceof ApiError && kindOfFailure(error) === 'Unauthenticated'
}

/** The token lacks a permission. The gateway's own refusals are told apart by their kind and are not this. */
export function isForbidden(error: unknown): boolean {
  return error instanceof ApiError && kindOfFailure(error) === 'Forbidden'
}

/** Nothing answered: not the gateway, or the gateway without the daemon behind it. */
export function isSilence(error: unknown): boolean {
  return error instanceof UnreachableError || (error instanceof ApiError && kindOfFailure(error) === 'DaemonUnreachable')
}
