import type {
  ControlActionKind, EngineState, ErrorCode, ExitProtocol, GuardState,
  ProtectionStanding, RecoveryMode, TamperingState,
} from '../api.ts'

export const destinations = [
  { id: 'overview', path: '/', label: 'Overview', short: 'Overview' },
  { id: 'engine', path: '/engine', label: 'Engine', short: 'Engine' },
  { id: 'routing', path: '/routing', label: 'Routing', short: 'Routing' },
  { id: 'recovery', path: '/recovery', label: 'Recovery & Guard', short: 'Recovery' },
  { id: 'security', path: '/security', label: 'Mac Security', short: 'Security' },
  { id: 'audit', path: '/audit', label: 'Audit', short: 'Audit' },
  { id: 'settings', path: '/settings', label: 'Settings', short: 'Settings' },
] as const
export type Destination = typeof destinations[number]['id']
export function parseDestination(pathname: string): Destination {
  const path = pathname.split(/[?#]/, 1)[0]?.replace(/\/$/, '') || '/'
  return destinations.find(item => item.path === path)?.id ?? 'overview'
}
export function destinationPath(destination: Destination) {
  return destinations.find(item => item.id === destination)?.path ?? '/'
}
export function destinationLabel(destination: Destination) {
  return destinations.find(item => item.id === destination)?.label ?? 'Overview'
}

export const errorLabels: Record<ErrorCode, string> = {
  None: 'No error', InvalidValue: 'Invalid value', BusinessRule: 'Action refused', NotFound: 'Not found',
  Unauthorized: 'Sign in required', Forbidden: 'Access denied', Conflict: 'Conflict', Timeout: 'Timed out',
  Unavailable: 'Unavailable', ValidationFailed: 'Validation failed', ProtocolViolation: 'Unexpected request or response',
  SecurityViolation: 'Security check failed', EngineError: 'Engine error', InventoryNotAsSeen: 'Inventory changed',
  NothingReadToApprove: 'No readings to approve', Internal: 'Service error', GeodataRequired: 'Geodata required',
}
export const actionLabels: Record<ControlActionKind, string> = {
  AccessTokenIssued: 'Issue token', AccessTokenRevoked: 'Revoke token', EngineStarted: 'Start Engine',
  EngineStopped: 'Stop Engine', EngineReloaded: 'Reload Engine', EngineRestarted: 'Restart Engine',
  ConfigurationApplied: 'Apply configuration', ConfigurationRolledBack: 'Roll back configuration',
  ProxySelected: 'Select proxy', RecoveryModeChanged: 'Change recovery mode', RecoveryCircuitReset: 'Reset recovery circuit',
  GuardUnsealed: 'Unseal guard', BaselineApproved: 'Approve baseline',
  PostureRegressed: 'Posture regressed', TamperingDriftDetected: 'Tampering drift',
  BaselineAnchorMismatch: 'Anchor mismatch', RecoveryActionRecorded: 'Recovery action',
  PreferencesUpdated: 'Update preferences',
}
export const standingLabels: Record<ProtectionStanding, string> = {
  Protected: 'Protected', Exposed: 'Exposed', NotRead: 'Not read', NotJudged: 'Not judged', Unverified: 'Unverified',
}
export const tamperingLabels: Record<TamperingState, string> = {
  NotRead: 'Not read', NotApproved: 'Not approved', AsApproved: 'As approved', Changed: 'Changed', Unverified: 'Unverified',
}
export const recoveryLabels: Record<RecoveryMode, string> = { Off: 'Off', Watch: 'Watch', Auto: 'Auto' }
export const guardLabels: Record<GuardState, string> = {
  Open: 'Open', Activating: 'Activating', GuardTunnelActive: 'Guard tunnel active', HoldingOnFault: 'Holding on fault',
  Unsealing: 'Unsealing', FaultedOpen: 'Faulted open', Unavailable: 'Unavailable',
}
export const engineLabels: Record<EngineState, string> = {
  Stopped: 'Stopped', VerifyingBinary: 'Verifying binary', Starting: 'Starting', Running: 'Running',
  Reloading: 'Reloading', Stopping: 'Stopping', Crashed: 'Crashed', Backoff: 'Backoff', Faulted: 'Faulted', Unavailable: 'Unavailable',
}
export const protocolLabels: Record<ExitProtocol, string> = {
  Shadowsocks: 'Shadowsocks', Trojan: 'Trojan', VMess: 'VMess', VLess: 'VLESS', Hysteria2: 'Hysteria 2',
  WireGuard: 'WireGuard', Socks5: 'SOCKS5', Http: 'HTTP', Tuic: 'TUIC',
}
