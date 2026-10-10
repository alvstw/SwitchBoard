import type { ControlAuditEntry } from '../api.ts'
import { describeFailure } from '../api.ts'
import type { Resource } from '../useResource.ts'

/** What was asked for, and what it replaced when the daemon knew. */
function describeChange(entry: ControlAuditEntry): string {
  if (entry.requestedValue === null) {
    return ''
  }

  return entry.previousValue === null ? entry.requestedValue : `${entry.previousValue} → ${entry.requestedValue}`
}

export function AuditTrail({ audit }: { audit: Resource<ControlAuditEntry[]> }) {
  return (
    <section>
      <h2>
        Control audit{' '}
        <button type="button" className="quiet" onClick={audit.refresh}>
          Refresh
        </button>
      </h2>
      {audit.error !== null && <p className="failure">{describeFailure(audit.error, 'Administer')}</p>}
      {audit.data?.length === 0 && <p className="hint">Nothing has been changed through SwitchBoard yet.</p>}
      {audit.data !== null && audit.data.length > 0 && (
        <table>
          <thead>
            <tr>
              <th>When</th>
              <th>Who</th>
              <th>Action</th>
              <th>Target</th>
              <th>Change</th>
              <th>Outcome</th>
            </tr>
          </thead>
          <tbody>
            {audit.data.map((entry) => (
              <tr key={entry.id} className={entry.outcome === 'Succeeded' ? undefined : 'refused'}>
                <td title={entry.occurredAt}>{new Date(entry.occurredAt).toLocaleString()}</td>
                <td>
                  {entry.actor.name}
                  {entry.actor.kind === 'LocalOperator' && ' (operator)'}
                </td>
                <td>{entry.action}</td>
                <td>{entry.target}</td>
                <td>{describeChange(entry)}</td>
                <td title={entry.reason ?? undefined}>{entry.outcome}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}
