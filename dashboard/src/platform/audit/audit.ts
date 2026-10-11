// The audit trail: who changed what, as the daemon recorded it. Every word shown is the record's own.

import type { ControlAuditEntry, ControlOutcome } from '../../api.ts'
import type { Status } from '../../lib/status.ts'

const OutcomeStatuses: Record<ControlOutcome, Status> = { Succeeded: 'up', Rejected: 'attention', Failed: 'down' }

const OutcomeMeanings: Record<ControlOutcome, string> = {
  Succeeded: 'The change was applied.',
  Rejected: 'The model refused the request; nothing was sent to the engine.',
  Failed: 'The request was valid but could not be carried out.',
}

const NotKnown = 'The dashboard does not know this name. It is shown as the daemon gave it.'

export function statusOfOutcome(outcome: ControlOutcome): Status {
  return Object.hasOwn(OutcomeStatuses, outcome) ? OutcomeStatuses[outcome] : 'unknown'
}

export function meaningOfOutcome(outcome: ControlOutcome): string {
  return Object.hasOwn(OutcomeMeanings, outcome) ? OutcomeMeanings[outcome] : NotKnown
}

/** What was asked for, and what it replaced when the daemon knew. Empty when the action asked for no value. */
export function describeChange(entry: Pick<ControlAuditEntry, 'previousValue' | 'requestedValue'>): string {
  if (entry.requestedValue === null) {
    return ''
  }

  return entry.previousValue === null ? entry.requestedValue : `${entry.previousValue} → ${entry.requestedValue}`
}

/** How many entries ended each way, in the order the outcomes are listed. */
export function countOutcomes(entries: readonly ControlAuditEntry[]): Record<ControlOutcome, number> {
  const counts: Record<ControlOutcome, number> = { Succeeded: 0, Rejected: 0, Failed: 0 }
  for (const entry of entries) {
    if (Object.hasOwn(counts, entry.outcome)) {
      counts[entry.outcome] += 1
    }
  }

  return counts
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

