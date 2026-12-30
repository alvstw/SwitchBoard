import type { AuditEntrySummary, ControlAuditEntryDto, FsmTransitionRecord } from '../api.ts'
import { actionLabels } from '../lib/address.ts'

export const pageSizeOptions = [25, 50, 100, 250, 500] as const
export type PageSizeOption = typeof pageSizeOptions[number]

export function nextPageSize(current: number): PageSizeOption | null {
  return pageSizeOptions.find(option => option > current) ?? null
}

export function latestAuditAfter(
  tipSequence: number,
  limit: number,
  lastDroppedSequence: number | null = null,
): number {
  return Math.max(lastDroppedSequence ?? 0, tipSequence - limit)
}

export function olderAuditAfter(
  firstSequence: number | undefined,
  limit: number,
  lastDroppedSequence: number | null = null,
): number | null {
  const floor = lastDroppedSequence ?? 0
  if (firstSequence === undefined || firstSequence <= floor + 1) return null
  return Math.max(floor, firstSequence - 1 - limit)
}

export const knownTransitionMachines = [
  'MachinePostureFsm',
  'MachineTamperingFsm',
  'NetworkHealthFsm',
  'RecoveryFsm',
] as const

export type AuditOutcomeFilter = 'all' | 'succeeded' | 'failed'

function describeFallbackTarget(target: string): string {
  if (target === 'network-engine') return 'managed engine'
  if (target === 'network-config') return 'configuration'
  if (target === 'network-config:previous-good') return 'previous good configuration'
  if (target.startsWith('network-config:rev-')) return 'configuration revision ' + target.slice('network-config:rev-'.length)
  if (target.startsWith('proxy-group:')) return 'proxy group ' + target.slice('proxy-group:'.length)
  if (target === 'global-routing') return 'global routing'
  if (target.startsWith('access-token:')) return 'access token ' + target.slice('access-token:'.length)
  if (target.startsWith('recovery-mode:')) return 'recovery mode ' + target.slice('recovery-mode:'.length)
  if (target === 'recovery:RecoveryModeOff') return 'recovery mode Off'
  if (target === 'recovery:RecoveryModeWatch') return 'recovery mode Watch'
  if (target === 'recovery:RecoveryModeAuto') return 'recovery mode Auto'
  if (target === 'recovery:RecoveryCircuitReset') return 'recovery circuit reset'
  if (target === 'recovery:RecoveryConfirmed') return 'recovery confirmed'
  if (target === 'recovery:RecoveryActionDispatched') return 'recovery action dispatched'
  if (target === 'recovery:RecoveryActionFailed') return 'recovery action failed'
  if (target === 'recovery:RecoveryCircuitOpened') return 'recovery circuit opened'
  if (target === 'recovery-circuit') return 'recovery circuit'
  if (target === 'network-guard') return 'network guard'
  if (target === 'machine-baseline') return 'machine baseline'
  if (target === 'machine:posture') return 'security posture'
  if (target === 'machine:tampering') return 'tampering watch'
  if (target === 'machine:baseline') return 'baseline anchor'
  if (target === 'platform-preferences') return 'SwitchBoard preferences'
  return target
}

export function auditEntrySummary(entry: ControlAuditEntryDto): string {
  const detail = entry.detail?.trim()
  if (detail) return detail
  const target = describeFallbackTarget(entry.target)
  const outcome = entry.succeeded ? 'succeeded' : 'failed'
  switch (entry.actionKind) {
    case 'EngineStarted': return entry.succeeded ? 'Started ' + target : 'Failed to start ' + target
    case 'EngineStopped': return entry.succeeded ? 'Stopped ' + target : 'Failed to stop ' + target
    case 'EngineReloaded': return entry.succeeded ? 'Reloaded ' + target : 'Failed to reload ' + target
    case 'EngineRestarted': return entry.succeeded ? 'Restarted ' + target : 'Failed to restart ' + target
    case 'RecoveryActionRecorded': return 'Recorded ' + target
    case 'RecoveryModeChanged': return 'Changed ' + target
    case 'RecoveryCircuitReset': return 'Reset ' + target
    case 'GuardUnsealed': return 'Unsealed ' + target
    case 'BaselineApproved': return 'Approved ' + target
    case 'AccessTokenIssued': return 'Issued ' + target
    case 'AccessTokenRevoked': return 'Revoked ' + target
    case 'ConfigurationApplied': return 'Applied ' + target
    case 'ConfigurationRolledBack': return 'Rolled back to ' + target
    case 'ProxySelected': return 'Updated ' + target
    case 'PostureRegressed': return 'Detected regression in ' + target
    case 'TamperingDriftDetected': return 'Detected change in ' + target
    case 'BaselineAnchorMismatch': return 'Anchor check failed for ' + target
    case 'PreferencesUpdated': return 'Updated ' + target
    default: {
      const _exhaustive: never = entry.actionKind
      return String(_exhaustive) + ' · ' + target + ' (' + outcome + ')'
    }
  }
}

export function filterAuditEntries<T extends ControlAuditEntryDto | AuditEntrySummary>(
  entries: readonly T[],
  options: { outcome: AuditOutcomeFilter; query: string },
): T[] {
  const needle = options.query.trim().toLowerCase()
  return entries.filter(entry => {
    if (options.outcome === 'succeeded' && !entry.succeeded) return false
    if (options.outcome === 'failed' && entry.succeeded) return false
    if (!needle) return true
    const actionLabel = Object.hasOwn(actionLabels, entry.actionKind) ? actionLabels[entry.actionKind] : entry.actionKind
    const haystack = [
      '#' + String(entry.sequence),
      entry.actionKind,
      actionLabel,
      entry.succeeded ? 'succeeded' : 'failed',
      ...('actor' in entry
        ? [entry.actor, entry.target, entry.detail ?? '', auditEntrySummary(entry)]
        : [entry.targetCategory]),
    ]
    return haystack.some(part => part.toLowerCase().includes(needle))
  })
}

export function mergeTransitionMachines(
  existing: readonly string[],
  rows: readonly FsmTransitionRecord[],
): string[] {
  return [...new Set([...knownTransitionMachines, ...existing, ...rows.map(row => row.machineName)])].sort()
}

export function transitionMetaLabel(row: FsmTransitionRecord): string {
  const parts: string[] = []
  if (row.operationId > 0) parts.push('op #' + String(row.operationId))
  if (row.engineGeneration > 0) parts.push('gen ' + String(row.engineGeneration))
  return parts.join(' · ')
}

export function transitionDetailSummary(row: FsmTransitionRecord, full: boolean): string {
  if (!full) return 'Requires Administer access'
  const detail = row.detail?.trim()
  if (detail) return detail
  if (!row.accepted) return 'Transition refused'
  return row.fromState === row.toState ? 'No state change recorded' : 'State changed'
}

export function filterTransitions(
  rows: readonly FsmTransitionRecord[],
  query: string,
  full: boolean,
): FsmTransitionRecord[] {
  const needle = query.trim().toLowerCase()
  if (!needle) return [...rows]
  return rows.filter(row => {
    const haystack = [
      row.machineName,
      row.fromState,
      row.toState,
      row.eventName,
      row.accepted ? 'accepted' : 'refused',
      transitionMetaLabel(row),
      ...(full ? [transitionDetailSummary(row, true)] : []),
    ]
    return haystack.some(part => part.toLowerCase().includes(needle))
  })
}
