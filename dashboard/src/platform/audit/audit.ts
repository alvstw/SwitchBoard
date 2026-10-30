// The audit trail: who changed what, as the daemon recorded it. Every word shown is the record's own.

import type { ControlAuditEntry, ControlOutcome } from '../../api.ts'
import { passes } from '../../lib/filter.ts'
import type { Status } from '../../lib/status.ts'

// One exhaustive source for the outcome's presentation, counts, and filter choices.
const OutcomeMetadata = {
  Succeeded: { outcome: 'Succeeded', status: 'up', meaning: 'The change was applied. For ReserveEngineRestart, this means a reservation was made; the engine was not restarted.' },
  Rejected: { outcome: 'Rejected', status: 'attention', meaning: 'The model refused the request; nothing was sent to the engine.' },
  Failed: { outcome: 'Failed', status: 'down', meaning: 'The request could not be carried out, or the operation conclusively failed. This does not prove rollback or unchanged physical state.' },
  Accepted: { outcome: 'Accepted', status: 'idle', meaning: 'Pending: the operation was accepted; completion has not been observed.' },
  Uncertain: { outcome: 'Uncertain', status: 'attention', meaning: 'Unconfirmed: the operation’s disposition could not be confirmed. This is not proof that it failed or had no effect.' },
} satisfies { [Outcome in ControlOutcome]: { outcome: Outcome; status: Status; meaning: string } }

export const Outcomes = Object.values(OutcomeMetadata)
const NotKnown = 'The dashboard does not know this name. It is shown as the daemon gave it.'

export function statusOfOutcome(outcome: string): Status {
  return Outcomes.find((item) => item.outcome === outcome)?.status ?? 'unknown'
}

export function meaningOfOutcome(outcome: string): string {
  return Outcomes.find((item) => item.outcome === outcome)?.meaning ?? NotKnown
}

/** What was asked for, and what it replaced when the daemon knew. Empty when the action asked for no value. */
export function describeChange(entry: Pick<ControlAuditEntry, 'previousValue' | 'requestedValue'>): string {
  if (entry.requestedValue === null) {
    return ''
  }

  return entry.previousValue === null ? entry.requestedValue : `${entry.previousValue} → ${entry.requestedValue}`
}

/** Counts are audit rows, including repeated observations of the same operation. */
export function countOutcomes(entries: readonly ControlAuditEntry[]): Record<ControlOutcome, number> {
  const counts: Record<ControlOutcome, number> = { Succeeded: 0, Rejected: 0, Failed: 0, Accepted: 0, Uncertain: 0 }
  for (const { outcome } of Outcomes) {
    counts[outcome] = entries.filter((entry) => entry.outcome === outcome).length
  }

  return counts
}

/** Correlation identifiers are searchable as exact fields or as ordinary filter text. */
export function matchesAudit(entry: ControlAuditEntry, filter: string, only: ControlOutcome | null): boolean {
  return (only === null || entry.outcome === only) && passes(filter, {
    actor: entry.actor.name, kind: entry.actor.kind, action: entry.action, target: entry.target,
    outcome: entry.outcome, value: describeChange(entry), reason: entry.reason,
    requestId: entry.requestId, operationId: entry.operationId,
  })
}

/** The limits the audit trail is asked with. The daemon takes 1 to 500 and gives the newest first. */
export const AuditLimits = [50, 200, 500] as const
export type AuditLimit = (typeof AuditLimits)[number]

/** What a break in the trail's links means, by the kind the daemon names. Decided by the kind, never by a text. */
export function meaningOfBreak(kind: string): string {
  switch (kind) {
    case 'Altered':
      return 'altered: what it says is not what was linked.'
    case 'Removed':
      return 'missing: an entry that was recorded is no longer there.'
    case 'ReorderedOrReplaced':
      return 'out of place: it does not follow from the entry before it.'
    default:
      return `broken in a way this dashboard has no word for (${kind}).`
  }
}

