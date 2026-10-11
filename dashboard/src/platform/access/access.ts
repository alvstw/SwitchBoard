// This session, in rows: what can be known of the token today, and where each thing is known from.

import type { Permission } from '../../api.ts'
import type { Grant, SessionView } from '../../lib/permissions.ts'
import { Permissions } from '../../lib/permissions.ts'
import type { Status } from '../../lib/status.ts'

export type AccessRowId = 'token' | 'name' | Permission | 'issuedAt' | 'expiresAt' | 'kept'

export interface AccessRow {
  id: AccessRowId
  name: string
  /** A status, where the row is one: a permission is held, lacking, or not known. */
  status: Status | null
  value: string
  /** Where it is known from, or why it is not. */
  from: string
}

const GrantStatuses: Record<Grant, Status> = { granted: 'up', lacking: 'notAsked', unknown: 'unknown' }
const GrantWords: Record<Grant, string> = { granted: 'held', lacking: 'lacking', unknown: 'not known' }

export function statusOfGrant(grant: Grant): Status {
  return GrantStatuses[grant]
}

export function wordOfGrant(grant: Grant): string {
  return GrantWords[grant]
}

const NoRoute = 'not known: this daemon has no route that says'

/** The session in rows. What only the daemon can say, and does not say yet, is a row that says so. */
export function rowsOf(view: SessionView): AccessRow[] {
  const known = view.knownFrom === 'session'
  return [
    { id: 'token', name: 'Token id', status: null, value: view.tokenId ?? 'not read', from: 'the token’s own shape: sb_<32 hex id>_<secret>' },
    { id: 'name', name: 'Name', status: null, value: view.name ?? 'not known', from: known ? 'the daemon' : NoRoute },
    ...Permissions.map(
      (permission): AccessRow => ({
        id: permission,
        name: permission,
        status: statusOfGrant(view.holds[permission].grant),
        value: wordOfGrant(view.holds[permission].grant),
        from: view.holds[permission].evidence,
      }),
    ),
    { id: 'issuedAt', name: 'Issued', status: null, value: view.issuedAt ?? 'not known', from: known ? 'the daemon' : NoRoute },
    { id: 'expiresAt', name: 'Expires', status: null, value: view.expiresAt ?? (known ? 'never' : 'not known'), from: known ? 'the daemon' : NoRoute },
    { id: 'kept', name: 'Kept', status: null, value: 'for this tab only', from: 'the tab’s session storage; gone when the tab closes' },
  ]
}
