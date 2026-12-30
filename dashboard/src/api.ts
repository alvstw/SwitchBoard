// HTTP uses string enums. The embedded version-one configuration uses numeric values (see canonicalEnums).
export type AccessPermission = 'Observe' | 'Operate' | 'Administer'
export type ActorKind = 'LocalOperator' | 'AccessToken' | 'System'
export type SecretOwnerKind = 'Exit' | 'ProxyProvider' | 'RuleProvider'
export type ConfigApplyOutcome = 'Pending' | 'Committed' | 'Rejected' | 'RolledBack' | 'RollbackFailed'
export type MaterializedAssetKind = 'Geodata' | 'ProxyProvider' | 'RuleProvider'
export type SecretChangeAction = 'Keep' | 'Replace' | 'Remove'
export type TrafficMode = 'SystemProxy' | 'Tun'
export type GuardMode = 'Off' | 'GuardTunnel'
export type GuardFaultPolicy = 'HoldUntilUnseal' | 'ReleaseAfterTimeout'
export type RoutingMode = 'Rule' | 'Global' | 'Direct'
export type EngineLogLevel = 'Silent' | 'Error' | 'Warning' | 'Info' | 'Debug'
export type TunnelStack = 'System' | 'Userspace' | 'Hybrid'
export type DnsResolutionMode = 'SyntheticIp' | 'MappedHost'
export type SniffProtocol = 'Http' | 'Tls' | 'Quic'
export type ExitProtocol = 'Shadowsocks' | 'Trojan' | 'VMess' | 'VLess' | 'Hysteria2' | 'WireGuard' | 'Socks5' | 'Http' | 'Tuic'
export type ProxyGroupKind = 'Select' | 'UrlTest' | 'Fallback' | 'LoadBalance'
export type RuleKind =
  | 'Domain'
  | 'DomainSuffix'
  | 'DomainKeyword'
  | 'IpCidr'
  | 'IpCidr6'
  | 'GeoIp'
  | 'GeoSite'
  | 'RuleSet'
  | 'ProcessName'
  | 'Network'
  | 'DstPort'
  | 'Match'
  | 'And'
  | 'Or'
  | 'Not'
export type ProviderSourceKind = 'Remote' | 'LocalFile'
export type RuleSetBehavior = 'Domain' | 'IpCidr' | 'Classical'
export type RuleSetFormat = 'Structured' | 'PlainText' | 'Binary'
export type GeodataKind = 'GeoIp' | 'GeoSite' | 'CountryMmdb' | 'AsnMmdb'
export type RecoveryMode = 'Off' | 'Watch' | 'Auto'
export type RoutingSelectionSource = 'Observed' | 'Inferred' | 'Stale' | 'Unavailable' | 'Unresolved' | 'Dynamic'
export type RoutingResolutionStatus = 'Resolved' | 'Unresolved' | 'Direct' | 'Reject' | 'Cycle'
export type RoutingDestinationKind = 'Exit' | 'Direct' | 'Reject'
export type RouteTraceOutcome = 'Matched' | 'Inconclusive' | 'LocalBypass' | 'ModeInapplicable' | 'InvalidInput'
export type PredicateTruth = 'True' | 'False' | 'Unknown'
export type Protection =
  | 'SystemIntegrityProtection'
  | 'SealedSystemVolume'
  | 'Gatekeeper'
  | 'MalwareDefinitions'
  | 'MalwareRemover'
  | 'AutomaticUpdateCheck'
  | 'AutomaticUpdateDownload'
  | 'AutomaticSystemUpdates'
  | 'AutomaticConfigurationData'
  | 'AutomaticCriticalUpdates'
  | 'RemoteLogin'
  | 'ScreenSharing'
  | 'RemoteManagement'
  | 'FileSharing'
  | 'RemoteAppleEvents'
  | 'AutomaticLogin'
  | 'GuestAccount'
  | 'Administrators'
export type ProtectionSense = 'OnProtects' | 'OnExposes' | 'NotASwitch'
export type ReadingState = 'NotRead' | 'On' | 'Off' | 'Version' | 'Members'
export type ReadingStanding = 'NotRead' | 'Protected' | 'Exposed' | 'NotJudged' | 'Unverified'
export type NotReadReason = 'OutsideVerifiedBuilds' | 'Refused' | 'NotThere' | 'NotUnderstood' | 'NoAnswerInTime' | 'Failed' | 'NoSource'
export type WatchedSet =
  | 'LaunchItems'
  | 'SystemExtensions'
  | 'TrustedCertificates'
  | 'SystemProxy'
  | 'NameResolution'
  | 'Authorization'
  | 'Authentication'
  | 'ManagementProfiles'
export type SetState = 'NotRead' | 'NotApproved' | 'AsApproved' | 'Changed' | 'Unverified'
export type MemberChangeKind = 'Added' | 'Removed' | 'Changed'
export const errorCodes = [
  'None',
  'InvalidValue',
  'BusinessRule',
  'NotFound',
  'Unauthorized',
  'Forbidden',
  'Conflict',
  'Timeout',
  'Unavailable',
  'ValidationFailed',
  'ProtocolViolation',
  'SecurityViolation',
  'EngineError',
  'InventoryNotAsSeen',
  'NothingReadToApprove',
  'Internal',
  'GeodataRequired',
] as const
export type ErrorCode = typeof errorCodes[number]
export type ControlActionKind =
  | 'AccessTokenIssued'
  | 'AccessTokenRevoked'
  | 'EngineStarted'
  | 'EngineStopped'
  | 'EngineReloaded'
  | 'EngineRestarted'
  | 'ConfigurationApplied'
  | 'ConfigurationRolledBack'
  | 'ProxySelected'
  | 'RecoveryModeChanged'
  | 'RecoveryCircuitReset'
  | 'GuardUnsealed'
  | 'BaselineApproved'
  | 'PostureRegressed'
  | 'TamperingDriftDetected'
  | 'BaselineAnchorMismatch'
  | 'RecoveryActionRecorded'
  | 'PreferencesUpdated'
export type EngineState =
  | 'Stopped'
  | 'VerifyingBinary'
  | 'Starting'
  | 'Running'
  | 'Reloading'
  | 'Stopping'
  | 'Crashed'
  | 'Backoff'
  | 'Faulted'
  | 'Unavailable'
export type GuardState = 'Open' | 'Activating' | 'GuardTunnelActive' | 'HoldingOnFault' | 'Unsealing' | 'FaultedOpen' | 'Unavailable'
export type ProtectionStanding = ReadingStanding
export type TamperingState = SetState
export type ProxyGroupStrategy = string

export interface SessionIdentity {
  actor: ActorDto
  authKind: 'BrowserSession'
  permission: AccessPermission
  capabilities: readonly string[]
  csrfToken: string
  expiresAtUtc: string
}

export interface Snapshot {
  streamWatermark: StreamWatermarkDto
}

export interface ActorDto {
  kind: ActorKind
  identifier: string
  permission: AccessPermission
}

export interface AccessTokenDto {
  id: string
  label: string
  permission: AccessPermission
  createdAtUtc: string
  expiresAtUtc: string | null
  revokedAtUtc: string | null
}

export interface ControlAuditEntryDto {
  id: string
  sequence: number
  occurredAtUtc: string
  actor: string
  actionKind: ControlActionKind
  target: string
  succeeded: boolean
  previousDigestHex: string
  entryDigestHex: string
  detail: string | null
}

export interface UpdateStatusDto extends Snapshot {
  channel: string
  mode: string
  feedBaseUrl: string | null
  currentVersion: string | null
  availableVersion: string | null
  availableChannel: string | null
  signatureVerified: boolean
  updateEligible: boolean
  releaseNotesSummary: string | null
  manifestSequence: number | null
  expiresAtUtc: string | null
  lastCheckedAtUtc: string | null
  lastError: string | null
}

export interface UserPreferencesDto extends Snapshot {
  timeZone: string
  updatedAtUtc: string | null
}

export interface StreamWatermarkDto {
  epoch: string
  sequence: number
}

export interface AuditQueryResultDto extends Snapshot {
  entries: ControlAuditEntryDto[]
  tipSequence: number
  tipDigestHex: string
  droppedWithinFloorCount: number
  lastDroppedSequence: number | null
  lastDroppedDigestHex: string | null
  rootAnchorSequence: number | null
  rootAnchorDigestHex: string | null
  rootAnchorAvailable: boolean
}

export interface AuditVerificationResultDto {
  chainValid: boolean
  anchorMatched: boolean
  anchorAvailable: boolean
  verifiedEntryCount: number
  tipSequence: number
  tipDigestHex: string
  droppedWithinFloorCount: number
  failureDetail: string | null
}

export interface SecretChangeDto {
  ownerKind: SecretOwnerKind
  ownerId: string
  action: SecretChangeAction
  secretPayload?: string | null
}

export interface ConfigOperationStatusDto extends Snapshot {
  operationId: string
  operationVersion: number
  phase: string
  outcome: ConfigApplyOutcome
  candidateRevision: number
  committedRevision: number | null
  previousGoodRevision: number | null
  effectiveRevision: number | null
  engineGeneration: number
  rollbackTargetRevision: number | null
  failureCode: string | null
  startedAtUtc: string
  completedAtUtc: string | null
  verificationDurationSeconds: number
  liveEvidenceReady: boolean
  observedAtUtc: string
  detail: string | null
}

export interface ConfigRevisionDetailDto extends Snapshot {
  revisionNumber: number
  canonicalSnapshotSha256Hex: string
  requiresRestart: boolean
  createdBy: string
  summary: string
  createdAtUtc: string
  materializedOnRoot: boolean
  isActive: boolean
  isPreviousGood: boolean
  canonicalSnapshotJson: string
}

export interface ConfigImportPreviewDto {
  valid: boolean
  canonicalSnapshotJson: string | null
  extractedSecretCount: number
  strippedManagedKeys: string[]
  warnings: string[]
  errors: string[]
}

export interface NetworkConfigSummaryDto extends Snapshot {
  activeRevision: number | null
  previousGoodRevision: number | null
  trafficMode: TrafficMode | null
  guardMode: GuardMode | null
  guardFaultPolicy: GuardFaultPolicy | null
  faultReleaseTimeoutSeconds: number | null
  blockIpv6WhenEngineIpv6Disabled: boolean | null
  proxyPort: number | null
  routingMode: RoutingMode | null
  tunnelStack: TunnelStack | null
  dnsResolutionMode: DnsResolutionMode | null
  exitCount: number
  proxyProviderCount: number
  proxyGroupCount: number
  ruleProviderCount: number
  ruleCount: number
  warnings: string[]
  canonicalSnapshotJson: string | null
  globalTarget?: string | null
}

export interface ConfigApplyResultDto {
  operationId: string
  candidateRevision: number
  activeRevision: number
  outcome: ConfigApplyOutcome
  requiresRestart: boolean
  detail: string | null
  warnings: string[]
}

export interface MaterializedAssetDto {
  assetKind: MaterializedAssetKind
  name: string
  sha256Hex: string
  sizeBytes: number
  sourcePinnedVersion: string | null
  promotedAtUtc: string
}

export interface GeodataStatusDto extends Snapshot {
  installed: MaterializedAssetDto[]
  requiredByActiveConfig: GeodataKind[]
}

export interface ProvidersStatusDto extends Snapshot {
  proxyProviders: MaterializedAssetDto[]
  ruleProviders: MaterializedAssetDto[]
}

export interface ObservedRouteDto {
  destination: string
  gateway: string
  interfaceName: string
  flags: string
  isDefault: boolean
  isIpv6: boolean
}

export interface RouteSurveyDto extends Snapshot {
  observedAtUtc: string
  primaryInterface: string | null
  routeCount: number
  truncated: boolean
  routes: ObservedRouteDto[]
}

export interface ProbeEvidenceDto {
  probe: string
  lastOutcome: string | null
  consecutiveFailures: number
  consecutiveSuccesses: number
}

export interface RecoveryStatusDto extends Snapshot {
  mode: RecoveryMode
  phase: string
  circuitTripped: boolean
  escalationLevel: number
  recentActionCount: number
  lastFault: string | null
  updatedAtUtc: string
  healthPhase: string
  healthDetail: string | null
  probes: ProbeEvidenceDto[]
}

export interface LeakAuditFindingDto {
  code: string
  severity: string
  summary: string
  detail: string | null
}

export interface LeakAuditResultDto extends Snapshot {
  evaluatedAtUtc: string
  clean: boolean
  missingEvidence: string[]
  findings: LeakAuditFindingDto[]
}

export interface NetworkStatusDto extends Snapshot {
  enginePhase: EngineState
  revisionPhase: string
  guardPhase: GuardState
  activeRevision: number
  previousGoodRevision: number
  enginePid: number | null
  droppedPacketCount: number
  engineGeneration: number
  faultKind: string
  healthPhase: string
  recoveryMode: RecoveryMode
  recoveryPhase: string
  circuitTripped: boolean
  trafficMode: TrafficMode | null
  guardMode: GuardMode | null
  supervisorReachable: boolean
  engineVersion: string | null
}

export interface GuardStatusDto extends Snapshot {
  mode: GuardMode
  faultPolicy: GuardFaultPolicy
  faultReleaseTimeoutSeconds: number
  blockIpv6WhenEngineIpv6Disabled: boolean
  phase: GuardState
  droppedPacketCount: number
  supervisorReachable: boolean
}

export interface ProxyGroupSummaryDto {
  id: string
  name: string
  selectedProxy: string
  candidates: string[]
  selectionSource: RoutingSelectionSource
  resolvedExit: string | null
  resolutionStatus: RoutingResolutionStatus
  kind: ProxyGroupKind
}

export interface SelectProxyResultDto {
  groupName: string
  selectedProxy: string
  selectionSource: RoutingSelectionSource
  selectionVersion: number
  observedAtUtc: string
  manualOverridePauseUntilUtc: string | null
}

export interface RoutingRuleMapEntryDto {
  ruleIndex: number
  targetRef: string
  targetKind: 'Group' | RoutingDestinationKind
  matcherSummary: string
  kind: RuleKind | null
  matchValue: string | null
  noResolve: boolean
}

export interface RoutingGroupMapEntryDto {
  id: string
  label: string
  kind: ProxyGroupKind
  memberRefs: string[]
  selectedRef: string | null
  selectionSource: RoutingSelectionSource
  selectedObservedAtUtc: string | null
  resolutionStatus: RoutingResolutionStatus
  nestedChain: string[]
}

export interface RoutingDestinationMapEntryDto {
  id: string
  label: string
  kind: RoutingDestinationKind
  protocol: ExitProtocol | null
  port: number | null
  serverHost: string | null
  hasSecret: boolean
  referringRuleCount: number
}

export interface RoutingMapSnapshotDto extends Snapshot {
  snapshotId: string
  routingMode: RoutingMode
  activeRevision: number | null
  effectiveRevision: number | null
  engineGeneration: number
  selectionVersion: number
  configUpdatedAtUtc: string
  selectionObservedAtUtc: string | null
  freshness: string
  totalRuleCount: number
  returnedRuleCount: number
  nextCursor: string | null
  truncated: boolean
  destinationCounts: Record<string, number>
  rules: RoutingRuleMapEntryDto[]
  groups: RoutingGroupMapEntryDto[]
  destinations: RoutingDestinationMapEntryDto[]
  globalRouting?: GlobalRoutingStateDto | null
}

export interface GlobalRoutingStateDto {
  routingMode: RoutingMode
  configuredTarget: string | null
  selectedTarget: string | null
  selectionSource: RoutingSelectionSource
  resolvedExit: string | null
  resolutionStatus: RoutingResolutionStatus
  groupChain: string[]
  candidates: string[]
  observedAtUtc: string | null
}

export interface SelectGlobalTargetResultDto {
  selectedTarget: string
  selectionSource: RoutingSelectionSource
  resolvedExit: string | null
  resolutionStatus: RoutingResolutionStatus
  groupChain: string[]
  selectionVersion: number
  observedAtUtc: string
  manualOverridePauseUntilUtc: string | null
}

export interface RouteTraceRequestDto {
  input: string
  processName?: string | null
  network?: string | null
  dstPort?: number | null
  baseRevision?: number | null
  draftCanonicalSnapshotJson?: string | null
}

export interface RouteTraceStepDto {
  ruleIndex: number
  kind: RuleKind
  evaluation: PredicateTruth
  reasonCode: string
  target: string
}

export interface RouteTraceResultDto {
  sourceRevision: number | null
  engineGeneration: number
  routingMode: RoutingMode
  outcome: RouteTraceOutcome
  winningRuleIndex: number | null
  evaluatedSteps: RouteTraceStepDto[]
  skippedMatchingRuleIndices: number[]
  missingEvidence: string[]
  unsupportedPredicates: string[]
  localAddressBypass: boolean
  groupChain: string[]
  resolvedDestination: string | null
  destinationStatus: RoutingResolutionStatus
}

export interface ProtectionReadingDto {
  protection: Protection
  name: string
  sense: ProtectionSense
  state: ReadingState
  standing: ReadingStanding
  source: string
  atUtc: string
  detail: string
  verified: boolean
  verifiedOnRange: string | null
  notReadBecause: NotReadReason | null
  version: string | null
  members: string[] | null
  memberCount: number | null
}

export interface MachinePostureDto {
  phase: string
  lastScanAtUtc: string | null
  runningMacOsVersion: string | null
  protectedCount: number
  exposedCount: number
  unverifiedCount: number
  notReadCount: number
  notJudgedCount: number
  readings: ProtectionReadingDto[]
}

export interface WatchedMemberDto {
  identity: string
  fingerprint: string
  detail: string | null
}

export interface WatchedSetMembersDto extends Snapshot {
  set: WatchedSet
  state: SetState
  source: string
  observedAtUtc: string
  observedInventoryDigest: string | null
  notReadReason: string | null
  totalMemberCount: number
  returnedMemberCount: number
  nextCursor: string | null
  truncated: boolean
  members: WatchedMemberDto[]
}

export interface MemberChangeDto {
  kind: MemberChangeKind
  identity: string
  approvedFingerprint: string | null
  currentFingerprint: string | null
}

export interface WatchedSetComparisonDto {
  set: WatchedSet
  state: SetState
  source: string
  observedAtUtc: string
  verified: boolean
  verifiedOnRange: string | null
  notReadReason: string | null
  approvedAtUtc: string | null
  approvedBy: string | null
  approvedOnMacOsVersion: string | null
  observedMemberCount: number
  withNewMacOs: boolean
  changes: MemberChangeDto[]
}

export interface MachineTamperingDto {
  phase: string
  lastScanAtUtc: string | null
  observedInventoryDigest: string | null
  baselineAnchorDigest: string | null
  rootPinnedDigest: string | null
  anchorStatus: string | null
  notUnderstoodRowCount: number
  sets: WatchedSetComparisonDto[]
}

export interface FsmTransitionRecord {
  machineName: string
  fromState: string
  eventName: string
  toState: string
  atUtc: string
  accepted: boolean
  operationId: number
  engineGeneration: number
  detail: string | null
}

export interface AuditEntrySummary {
  sequence: number
  occurredAtUtc: string
  actionKind: ControlActionKind
  targetCategory: string
  succeeded: boolean
}

export interface AuditSummary {
  entries: AuditEntrySummary[]
  tipSequence: number
  droppedWithinFloorCount: number
  rootAnchorAvailable: boolean
  streamWatermark: StreamWatermarkDto
}

export interface RouteSummary {
  observedAtUtc: string
  primaryInterfacePresent: boolean | null
  hasDefaultIpv4: boolean
  hasDefaultIpv6: boolean
  hasTunnelRoute: boolean | null
  routeCount: number
  truncated: boolean
  routes: null
  streamWatermark: StreamWatermarkDto
}

export interface RevisionSummary {
  revisionNumber: number
  requiresRestart: boolean
  createdBy: string | null
  summary: string
  createdAtUtc: string
  materializedOnRoot: boolean
  isActive: boolean
  isPreviousGood: boolean
}

export interface ValidationResponse {
  valid: boolean
  requiresRestart: boolean
  warnings: string[]
  errors: string[]
}

export interface FetchRequest {
  kind: GeodataKind
  sourceUri: string
  expectedSha256Hex: string
  pinnedVersion: string | null
}

export interface ImportRequest {
  kind: GeodataKind
  localSourcePath: string
  expectedSha256Hex: string
}

export interface SyncRequest {
  kind: MaterializedAssetKind
  providerName: string
  sourceUri: string
  expectedSha256Hex: string
}

// NetworkConfigSnapshotCodec and HttpProjection.PublicSnapshot.
export const canonicalEnums = {
  TrafficMode: { SystemProxy: 1, Tun: 2 },
  GuardMode: { Off: 1, GuardTunnel: 2 },
  GuardFaultPolicy: { HoldUntilUnseal: 1, ReleaseAfterTimeout: 2 },
  RoutingMode: { Rule: 1, Global: 2, Direct: 3 },
  EngineLogLevel: { Silent: 1, Error: 2, Warning: 3, Info: 4, Debug: 5 },
  TunnelStack: { System: 1, Userspace: 2, Hybrid: 3 },
  DnsResolutionMode: { SyntheticIp: 1, MappedHost: 2 },
  SniffProtocol: { Http: 1, Tls: 2, Quic: 3 },
  ExitProtocol: { Shadowsocks: 1, Trojan: 2, VMess: 3, VLess: 4, Hysteria2: 5, WireGuard: 6, Socks5: 7, Http: 8, Tuic: 9 },
  ProxyGroupKind: { Select: 1, UrlTest: 2, Fallback: 3, LoadBalance: 4 },
  RuleKind: { Domain: 1, DomainSuffix: 2, DomainKeyword: 3, IpCidr: 4, IpCidr6: 5, GeoIp: 6, GeoSite: 7, RuleSet: 8, ProcessName: 9, Network: 10, DstPort: 11, Match: 12, And: 13, Or: 14, Not: 15 },
  ProviderSourceKind: { Remote: 1, LocalFile: 2 },
  RuleSetBehavior: { Domain: 1, IpCidr: 2, Classical: 3 },
  RuleSetFormat: { Structured: 1, PlainText: 2, Binary: 3 },
} as const

type CanonicalValue<K extends keyof typeof canonicalEnums> = (typeof canonicalEnums)[K][keyof (typeof canonicalEnums)[K]]
export type CanonicalConfig = ConfigSnapshot

export interface ConfigSnapshot {
  configId: string
  schemaVersion: number
  traffic: TrafficFields
  basic: BasicFields
  profile: ProfileFields
  tunnel: TunnelFields
  dns: DnsFields
  sniffer: SnifferFields
  exits: ExitFields[]
  proxyProviders: ProxyProviderFields[]
  ruleProviders: RuleProviderFields[]
  proxyGroups: GroupFields[]
  rules: RuleFields[]
}

export interface TrafficFields {
  mode: CanonicalValue<'TrafficMode'>
  guardMode: CanonicalValue<'GuardMode'>
  guardFaultPolicy: CanonicalValue<'GuardFaultPolicy'>
  guardFaultReleaseTimeout: string
  blockIpv6WhenEngineIpv6Disabled: boolean
  systemProxyBypassHosts: string[]
}

export interface BasicFields {
  proxyPort: number
  httpPort: number | null
  socksPort: number | null
  allowLan: boolean
  bindAddress: string
  interfaceName: string | null
  mode: CanonicalValue<'RoutingMode'>
  globalTarget?: string | null
  ipv6: boolean
  logLevel: CanonicalValue<'EngineLogLevel'>
  unifiedDelay: boolean
  tcpConcurrent: boolean
  keepAliveIntervalSeconds: number
  geodataMode: boolean
}

export interface ProfileFields {
  storeSelected: boolean
  storeSyntheticIpMap: boolean
}

export interface TunnelFields {
  enable: boolean
  stack: CanonicalValue<'TunnelStack'>
  autoRoute: boolean
  autoRedirect: boolean
  autoDetectInterface: boolean
  strictRoute: boolean
  mtu: number
  dnsHijack: string[]
  routeAddresses: string[]
  routeExcludeAddresses: string[]
  endpointIndependentNat: boolean
}

export interface FilterFields {
  geoIp: boolean
  geoIpCode: string
  geoSite: string[]
  ipCidr: string[]
  domain: string[]
}

export interface DnsFields {
  enable: boolean
  listen: string
  ipv6: boolean
  resolutionMode: CanonicalValue<'DnsResolutionMode'>
  syntheticIpPool: string
  syntheticIpBypassPatterns: string[]
  defaultNameservers: string[]
  proxyServerNameservers: string[]
  nameservers: string[]
  fallback: string[]
  fallbackFilter: FilterFields
}

export interface SniffFields {
  protocol: CanonicalValue<'SniffProtocol'>
  ports: string[]
  overrideDestination: boolean | null
}

export interface SnifferFields {
  enable: boolean
  forceDnsMapping: boolean
  parsePureIp: boolean
  overrideDestination: boolean
  protocols: SniffFields[]
  skipDomains: string[]
  forceDomains: string[]
}

interface ExitBase {
  id: string
  name: string
  server: string
  port: number
  udp: boolean
  excludeFromAutoProbe: boolean
  hasSecret?: boolean
}

export interface ProxyProviderFields {
  id: string
  name: string
  sourceKind: CanonicalValue<'ProviderSourceKind'>
  localFilePath: string | null
  refreshIntervalSeconds: number | null
  healthCheckUrl: string | null
  healthCheckIntervalSeconds: number | null
  healthCheckLazy: boolean
  hasSecret?: boolean
}

export interface RuleProviderFields {
  id: string
  name: string
  sourceKind: CanonicalValue<'ProviderSourceKind'>
  localFilePath: string | null
  refreshIntervalSeconds: number | null
  behavior: CanonicalValue<'RuleSetBehavior'>
  format: CanonicalValue<'RuleSetFormat'>
  hasSecret?: boolean
}

export interface GroupFields {
  id: string
  name: string
  kind: CanonicalValue<'ProxyGroupKind'>
  proxies: string[]
  useProviders: string[]
  healthCheckUrl: string | null
  healthCheckIntervalSeconds: number | null
  healthCheckTimeoutMs: number | null
  lazy: boolean
  loadBalanceStrategy: ProxyGroupStrategy | null
}

export interface RuleFields {
  target: string
  matcher: MatcherFields
}

export interface MatcherFields {
  kind: CanonicalValue<'RuleKind'>
  value: string | null
  noResolve: boolean
  conditions: MatcherFields[] | null
}

export interface ShadowsocksFields {
  cipher: string
  udp: boolean
  plugin: string | null
  pluginMode: string | null
  pluginHost: string | null
}

export interface TrojanFields {
  sni: string | null
  alpn: string[]
  skipCertVerify: boolean
  udp: boolean
  network: string | null
  wsPath: string | null
  wsHost: string | null
  grpcServiceName: string | null
}

export interface VMessFields {
  cipher: string
  alterId: number
  tls: boolean
  serverName: string | null
  skipCertVerify: boolean
  udp: boolean
  network: string | null
  wsPath: string | null
  wsHost: string | null
  grpcServiceName: string | null
}

export interface VLessFields {
  flow: string | null
  tls: boolean
  serverName: string | null
  skipCertVerify: boolean
  udp: boolean
  network: string | null
  wsPath: string | null
  wsHost: string | null
  grpcServiceName: string | null
  clientFingerprint: string | null
  realityPublicKey: string | null
  realityShortId: string | null
}

export interface Hysteria2Fields {
  sni: string | null
  alpn: string[]
  skipCertVerify: boolean
  obfs: string | null
  up: string | null
  down: string | null
}

export interface WireGuardFields {
  ip: string
  publicKey: string
  ipv6: string | null
  mtu: number | null
  reserved: number[]
  udp: boolean
  persistentKeepalive: number | null
  remoteDnsResolve: boolean
  dns: string[]
  allowedIps: string[]
}

export interface Socks5Fields {
  username: string | null
  tls: boolean
  skipCertVerify: boolean
  udp: boolean
}

export interface HttpFields {
  username: string | null
  tls: boolean
  skipCertVerify: boolean
  sni: string | null
}

export interface TuicFields {
  sni: string | null
  alpn: string[]
  skipCertVerify: boolean
  congestionController: string | null
  udpRelayMode: string | null
  reduceRtt: boolean
}

export type ExitFields = ExitBase & (
  | { protocol: typeof canonicalEnums.ExitProtocol.Shadowsocks; options: ShadowsocksFields }
  | { protocol: typeof canonicalEnums.ExitProtocol.Trojan; options: TrojanFields }
  | { protocol: typeof canonicalEnums.ExitProtocol.VMess; options: VMessFields }
  | { protocol: typeof canonicalEnums.ExitProtocol.VLess; options: VLessFields }
  | { protocol: typeof canonicalEnums.ExitProtocol.Hysteria2; options: Hysteria2Fields }
  | { protocol: typeof canonicalEnums.ExitProtocol.WireGuard; options: WireGuardFields }
  | { protocol: typeof canonicalEnums.ExitProtocol.Socks5; options: Socks5Fields }
  | { protocol: typeof canonicalEnums.ExitProtocol.Http; options: HttpFields }
  | { protocol: typeof canonicalEnums.ExitProtocol.Tuic; options: TuicFields }
)

export interface ApplyConfigRequest {
  canonicalSnapshotJson: string
  summary: string
  expectedActiveRevision: number
  clientRequestKey: string
  newSecretPayloads?: Record<string, string>
  secretChanges?: SecretChangeDto[]
}

export interface RollbackRequest {
  targetRevision: number
  expectedActiveRevision: number
  clientRequestKey: string
}

type FailureKind = 'unauthorized' | 'forbidden' | 'conflict' | 'validation' | 'unavailable' | 'protocol' | 'network'
export type ApiFailure = {
  [K in FailureKind]: { kind: K; code: ErrorCode; message: string; status: number }
}[FailureKind]
export type ApiResult<T> = { ok: true; data: T; status: number } | { ok: false; error: ApiFailure }

function failure(kind: FailureKind, code: ErrorCode, message: string, status = 0): ApiResult<never> {
  return { ok: false, error: { kind, code, message, status } }
}

function record(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value)
}

function refusal(status: number, body: unknown) {
  const code = record(body) ? errorCodes.find(c => c === body['code']) : undefined
  const message = code && record(body) && typeof body['message'] === 'string' && code !== 'EngineError'
    ? body['message'] : 'The service refused this request.'
  if (status === 401) return failure('unauthorized', 'Unauthorized', message, status)
  if (status === 403) return failure('forbidden', code ?? 'Forbidden', message, status)
  if (status === 409) return failure('conflict', code ?? 'Conflict', message, status)
  if (status >= 500 || status === 429 || status === 408) return failure('unavailable', code ?? 'Unavailable', message, status)
  if (code && code !== 'ProtocolViolation' && (status === 400 || status === 422))
    return failure('validation', code, message, status)
  return failure('protocol', code ?? 'ProtocolViolation', message, status)
}

function permission(value: unknown): value is AccessPermission {
  return value === 'Observe' || value === 'Operate' || value === 'Administer'
}

function browserIdentity(value: unknown): value is SessionIdentity {
  if (!record(value) || value['authKind'] !== 'BrowserSession') return false
  const actor = value['actor']
  const grants = value['capabilities']
  return record(actor) && actor['kind'] === 'LocalOperator' && typeof actor['identifier'] === 'string'
    && permission(value['permission']) && actor['permission'] === value['permission']
    && Array.isArray(grants) && grants.every((cap: unknown) => typeof cap === 'string')
    && typeof value['csrfToken'] === 'string' && /^[\w-]+$/.test(value['csrfToken'])
    && typeof value['expiresAtUtc'] === 'string' && Date.parse(value['expiresAtUtc']) > Date.now()
}

function watermark(value: unknown): value is StreamWatermarkDto {
  return record(value) && typeof value['epoch'] === 'string' && value['epoch'].length > 0
    && typeof value['sequence'] === 'number' && Number.isSafeInteger(value['sequence']) && value['sequence'] >= 0
}

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'
type Shape = 'object' | 'list' | 'number' | 'empty' | 'session' | 'snapshot' | 'accepted'
export interface ClientOptions {
  onInvalidate?: (event: DomainEvent) => void
  onUnauthorized?: () => void
  onWatermark?: (cursor: StreamWatermarkDto) => void
  signal?: AbortSignal
}

function matches(value: unknown, shape: Shape): boolean {
  switch (shape) {
    case 'session': return browserIdentity(value)
    case 'list': return Array.isArray(value)
    case 'number': return Number.isSafeInteger(value)
    case 'empty': return record(value) && Object.keys(value).length === 0
    case 'snapshot': return record(value) && watermark(value['streamWatermark'])
    case 'accepted': return record(value) && typeof value['operationId'] === 'string'
      && typeof value['outcome'] === 'string' && Number.isSafeInteger(value['candidateRevision'])
    case 'object': return record(value)
  }
}

const auth = '/v1/platform/auth'
const expired = () => failure('unauthorized', 'Unauthorized', 'The session has ended.', 401)

async function request<T>(method: Method, path: string, shape: Shape, body?: unknown,
  csrfToken?: string, options: ClientOptions = {}): Promise<ApiResult<T>> {
  if (options.signal?.aborted) return expired()
  const headers = new Headers({ Accept: 'application/json' })
  // SECURITY INVARIANT: INV-AUTH-SEPARATION. The exchange is the only unauthenticated write.
  if (method !== 'GET' && path !== auth + '/exchange') {
    if (!csrfToken || !/^[\w-]+$/.test(csrfToken)) return failure('forbidden', 'Forbidden', 'Missing session proof.')
    headers.set('X-SwitchBoard-Csrf', csrfToken)
  }
  if (body !== undefined) headers.set('Content-Type', 'application/json')
  const timeout = AbortSignal.timeout(60_000)
  const signal = options.signal ? AbortSignal.any([options.signal, timeout]) : timeout
  let response: Response
  try {
    response = await fetch(path, {
      method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    })
  } catch {
    if (options.signal?.aborted) return expired()
    return timeout.aborted ? failure('unavailable', 'Timeout', 'The request timed out. Check its outcome before retrying.')
      : failure('network', 'Unavailable', 'Could not reach SwitchBoard. Check the service on this Mac.')
  }
  const { status } = response
  if (options.signal?.aborted) return expired()
  if (status === 401) {
    options.onUnauthorized?.()
    return expired()
  }
  if (status === 204 && shape === 'empty') return { ok: true, data: undefined as T, status }
  const value: unknown = await response.json().catch(() => null)
  if (options.signal?.aborted) return expired()
  if (!response.ok) return refusal(status, value)
  if (status !== (shape === 'accepted' ? 202 : 200) || !matches(value, shape))
    return failure('protocol', 'ProtocolViolation', 'The response did not match the requested resource.', status)
  if (record(value) && watermark(value['streamWatermark'])) options.onWatermark?.(value['streamWatermark'])
  return { ok: true, data: (shape === 'empty' ? undefined : value) as T, status }
}

export function extractFragmentNonce(hash: string): string | null {
  if (!hash.startsWith('#')) return null
  const values = new URLSearchParams(hash.slice(1)).getAll('nonce')
  const nonce = values[0]
  return values.length === 1 && nonce && /^[\w-]{1,128}$/.test(nonce) ? nonce : null
}

export const exchangeLoginNonce = (nonce: string) =>
  request<SessionIdentity>('POST', auth + '/exchange', 'session', { nonce })
export const getSessionIdentity = () => request<SessionIdentity>('GET', auth + '/me', 'session')
export const logoutSession = (csrfToken: string) =>
  request<undefined>('POST', auth + '/logout', 'empty', undefined, csrfToken)

function query(path: string, values: Record<string, number | string | undefined>) {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(values)) if (value !== undefined) params.set(key, String(value))
  return params.size ? path + '?' + params.toString() : path
}

export function createApi(csrfToken: string, options: ClientOptions = {}) {
  const controller = new AbortController()
  const signal = options.signal ? AbortSignal.any([options.signal, controller.signal]) : controller.signal
  const session = {
    ...options, signal,
    onUnauthorized() {
      controller.abort()
      options.onUnauthorized?.()
    },
  }
  const call = <T>(method: Method, path: string, shape: Shape, body?: unknown) =>
    request<T>(method, path, shape, body, csrfToken, session)
  const get = <T>(path: string, shape: Shape = 'snapshot') => call<T>('GET', path, shape)
  const post = <T>(path: string, body?: unknown, shape: Shape = 'object') => call<T>('POST', path, shape, body)
  const command = (path: string) => call<undefined>('POST', path, 'empty')
  // Some scans and update checks complete without a corresponding publication.
  async function refresh<T>(result: Promise<ApiResult<T>>, event: DomainEvent) {
    const response = await result
    if (response.ok && !signal.aborted) options.onInvalidate?.(event)
    return response
  }
  const network = '/v1/network'
  const routing = network + '/routing'
  const config = network + '/config'
  const platform = '/v1/platform'

  return {
    getHealth: () => get<{ status: 'ok' }>('/health', 'object'),
    getSessionIdentity: () => get<SessionIdentity>(auth + '/me', 'session'),
    logoutSession: () => command(auth + '/logout'),
    getNetworkStatus: () => get<NetworkStatusDto>(network + '/status'),
    getRoutingMap: (cursor?: string, limit?: number) =>
      get<RoutingMapSnapshotDto>(query(routing + '/map', { cursor, limit })),
    traceRoute: (input: RouteTraceRequestDto) => post<RouteTraceResultDto>(routing + '/trace', input),
    listProxyGroups: () => get<ProxyGroupSummaryDto[]>(routing + '/groups', 'list'),
    selectProxy: (group: string, proxyName: string) =>
      call<SelectProxyResultDto>('PUT', routing + '/groups/' + encodeURIComponent(group) + '/select', 'object', { proxyName }),
    getGlobalRouting: () => get<GlobalRoutingStateDto & Snapshot>(routing + '/global'),
    selectGlobalTarget: (target: string) =>
      call<SelectGlobalTargetResultDto>('PUT', routing + '/global', 'object', { target }),
    testExitDelay: (proxyName: string, probeUrl: string, timeoutMs = 5000) =>
      post<number>(routing + '/delay', { exitName: proxyName, testUrl: probeUrl, timeoutMilliseconds: timeoutMs }, 'number'),
    startEngine: () => command(network + '/engine/start'),
    stopEngine: () => command(network + '/engine/stop'),
    reloadEngine: () => command(network + '/engine/reload'),
    restartEngine: () => command(network + '/engine/restart'),
    getNetworkConfig: () => get<NetworkConfigSummaryDto>(config),
    listConfigRevisions: (limit?: number) => get<RevisionSummary[]>(query(config + '/revisions', { limit }), 'list'),
    getConfigRevisionDetail: (revisionNumber: number) => get<ConfigRevisionDetailDto>(config + '/revisions/' + String(revisionNumber)),
    validateNetworkConfig: (
      canonicalSnapshotJson: string,
      newSecretPayloads?: Record<string, string>,
      secretChanges?: readonly SecretChangeDto[],
    ) =>
      post<ValidationResponse>(config + '/validate', {
        canonicalSnapshotJson,
        ...(newSecretPayloads === undefined ? {} : { newSecretPayloads }),
        ...(secretChanges === undefined
          ? {}
          : {
              secretChanges: secretChanges.map(({ ownerKind, ownerId, action, secretPayload }) => ({
                ownerKind,
                ownerId,
                action,
                payloadJson: secretPayload,
              })),
            }),
      }),
    applyNetworkConfig: ({ secretChanges, ...input }: ApplyConfigRequest) =>
      call<ConfigApplyResultDto>('PUT', config, 'accepted', {
        ...input,
        secretChanges: secretChanges?.map(({ ownerKind, ownerId, action, secretPayload }) =>
          ({ ownerKind, ownerId, action, payloadJson: secretPayload })),
      }),
    rollbackNetworkConfig: (input: RollbackRequest) => post<ConfigApplyResultDto>(config + '/rollback', input, 'accepted'),
    getConfigOperation: (operationId: string) => get<ConfigOperationStatusDto>(config + '/operations/' + encodeURIComponent(operationId)),
    getConfigOperationByKey: (clientRequestKey: string) =>
      get<ConfigOperationStatusDto>(config + '/operations/by-key/' + encodeURIComponent(clientRequestKey)),
    exportNetworkConfig: () => post<ConfigSnapshot>(config + '/export'),
    importNetworkConfigPreview: (rawEngineConfigPayload: string) =>
      post<ConfigImportPreviewDto>(config + '/import', { rawEngineConfigPayload }),
    getGeodataStatus: () => get<GeodataStatusDto>(network + '/geodata'),
    fetchGeodata: (input: FetchRequest) => post<MaterializedAssetDto>(network + '/geodata/fetch', input),
    importGeodata: (input: ImportRequest) => post<MaterializedAssetDto>(network + '/geodata/import', input),
    getProvidersStatus: () => get<ProvidersStatusDto>(network + '/providers'),
    syncProvider: (input: SyncRequest) => post<MaterializedAssetDto>(network + '/providers/sync', input),
    getRecoveryStatus: () => get<RecoveryStatusDto>(network + '/recovery'),
    setRecoveryMode: (mode: RecoveryMode) => call<RecoveryStatusDto>('PUT', network + '/recovery/mode', 'object', { mode }),
    resetRecoveryCircuit: () => post<RecoveryStatusDto>(network + '/recovery/reset-circuit'),
    getGuardStatus: () => get<GuardStatusDto>(network + '/guard'),
    unsealGuard: () => command(network + '/guard/unseal'),
    getRoutes: () => get<RouteSummary | RouteSurveyDto>(network + '/routes'),
    runLeakAudit: () => post<LeakAuditResultDto>(network + '/leak-audit', undefined, 'snapshot'),
    getMachinePosture: () => get<MachinePostureDto & Snapshot>('/v1/machine/posture'),
    scanMachinePosture: () => refresh(post<MachinePostureDto>('/v1/machine/posture/scan'), 'machine.posture.updated'),
    getMachineTampering: () => get<MachineTamperingDto & Snapshot>('/v1/machine/tampering'),
    getWatchedSetMembers: (set: WatchedSet, cursor?: string, limit?: number) =>
      get<WatchedSetMembersDto>(query('/v1/machine/tampering/sets/' + encodeURIComponent(set) + '/members', { cursor, limit })),
    scanMachineTampering: () => refresh(post<MachineTamperingDto>('/v1/machine/tampering/scan'), 'machine.tampering.updated'),
    listAccessTokens: () => get<AccessTokenDto[]>(platform + '/tokens', 'list'),
    revokeAccessToken: (id: string) => call<undefined>('DELETE', platform + '/tokens/' + encodeURIComponent(id), 'empty'),
    queryAuditLog: (afterSequence?: number, limit?: number) =>
      get<AuditSummary | AuditQueryResultDto>(query(platform + '/audit', { afterSequence, limit })),
    verifyAuditChain: () => post<AuditVerificationResultDto>(platform + '/audit/verify'),
    queryFsmTransitions: (machine?: string, limit?: number, changesOnly?: boolean) =>
      get<FsmTransitionRecord[]>(query(platform + '/transitions', {
        machine,
        limit,
        changesOnly: changesOnly ? 'true' : undefined,
      }), 'list'),
    getUpdateStatus: () => get<UpdateStatusDto>(platform + '/update/status'),
    checkForUpdate: () => refresh(post<UpdateStatusDto>(platform + '/update/check', undefined, 'snapshot'), 'platform.update.updated'),
    getUserPreferences: () => get<UserPreferencesDto>(platform + '/preferences'),
    updateUserPreferences: (timeZone: string) =>
      refresh(call<UserPreferencesDto>('PUT', platform + '/preferences', 'snapshot', { timeZone }), 'platform.preferences.changed'),
  }
}

export type Api = ReturnType<typeof createApi>

export type ConnectionState = 'connecting' | 'live' | 'reconnecting' | 'resync_required' | 'ended'

// EventSource dispatches named events only to exact listeners. Include the current publishers too.
export const domainEvents = [
  'network.status.changed', 'network.routing.changed', 'network.config.operation', 'network.config.revision',
  'network.guard.changed', 'network.recovery.changed', 'network.routes.changed', 'network.assets.changed',
  'machine.posture.updated', 'machine.tampering.updated', 'platform.audit.appended', 'platform.audit.verified',
  'platform.access.changed', 'platform.update.updated', 'platform.preferences.changed', 'network.engine', 'network.config', 'network.diagnosis',
  'network.alert', 'network.recovery', 'network.recovery.proposed', 'machine.posture.regression',
  'machine.posture.alert', 'machine.tampering.drift', 'machine.tampering.anchor', 'ControlAction', 'runtime.alert',
] as const
export type DomainEvent = typeof domainEvents[number]
export interface StreamEventData extends StreamWatermarkDto {
  eventKind: DomainEvent
  occurredAtUtc: string
  summary: string
  payload: unknown
}
export interface StreamConnected extends StreamWatermarkDto { permission: AccessPermission }
export interface StreamResync extends StreamWatermarkDto { reason: string }
export interface StreamHandlers {
  onState: (state: ConnectionState) => void
  onEvent: (event: StreamEventData) => void
  onSessionEnd: (kind: 'session.changed' | 'session.revoked') => void
  onConnected?: (data: StreamConnected) => void
  onResync?: (data: StreamResync | null) => void
}

function readFrame(event: Event): (Record<string, unknown> & StreamWatermarkDto) | null {
  if (!(event instanceof MessageEvent) || typeof event.data !== 'string') return null
  try {
    const value: unknown = JSON.parse(event.data)
    return record(value) && watermark(value) ? value : null
  } catch {
    return null
  }
}

export function openEventStream(handlers: StreamHandlers): () => void {
  handlers.onState('connecting')
  const stream = new EventSource('/v1/events/stream')
  let closed = false
  const close = () => {
    closed = true
    stream.close()
  }
  const resync = (data: StreamResync | null) => {
    handlers.onState('resync_required')
    handlers.onResync?.(data)
  }
  stream.onerror = () => {
    if (!closed) handlers.onState(stream.readyState === EventSource.CLOSED ? 'ended' : 'reconnecting')
  }
  for (const kind of ['session.changed', 'session.revoked'] as const) {
    stream.addEventListener(kind, () => {
      if (closed) return
      close()
      handlers.onSessionEnd(kind)
      handlers.onState('ended')
    })
  }
  stream.addEventListener('stream.connected', event => {
    if (closed) return
    const data = readFrame(event)
    if (!data || !permission(data['permission'])) {
      resync(null)
      return
    }
    handlers.onState('live')
    handlers.onConnected?.({ epoch: data.epoch, sequence: data.sequence, permission: data['permission'] })
  })
  stream.addEventListener('resync.required', event => {
    if (closed) return
    const data = readFrame(event)
    resync(data && typeof data['reason'] === 'string'
      ? { epoch: data.epoch, sequence: data.sequence, reason: data['reason'] } : null)
  })
  for (const eventKind of domainEvents) {
    stream.addEventListener(eventKind, event => {
      if (closed) return
      const data = readFrame(event)
      if (!data || data['eventKind'] !== eventKind || typeof data['summary'] !== 'string'
        || typeof data['occurredAtUtc'] !== 'string' || !Number.isFinite(Date.parse(data['occurredAtUtc']))) {
        if (eventKind === 'platform.access.changed') {
          close()
          handlers.onSessionEnd('session.changed')
        } else resync(null)
        return
      }
      handlers.onEvent({
        epoch: data.epoch, sequence: data.sequence, eventKind, occurredAtUtc: data['occurredAtUtc'],
        summary: data['summary'], payload: data['payload'] ?? null,
      })
    })
  }
  return close
}
