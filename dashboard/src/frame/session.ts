// What a signed-in session hands to every page: the API, what was last read of everything, and what the
// session may do. One read of each thing serves the bar, home, and the thing's own page.
//
// The leak audit is not among the readings, on purpose. Everything here is asked again every few seconds, and
// the leak audit is asked only when its page is opened and when a person asks again there.

import { createContext, useContext } from 'react'
import type { AccessSession, ControlAuditTrail, EngineStatus, EngineUi, EngineUiGrant, MachineRoutes, NetworkWatch, Posture, ProxyGroup, StoredRecoveryMode, SwitchBoardApi } from '../api.ts'
import type { FeatureLine } from '../home/features.ts'
import type { SessionView } from '../lib/permissions.ts'
import type { AuditLimit } from '../platform/audit/audit.ts'
import type { Resource } from '../useResource.ts'

/** How often the daemon is asked again, in milliseconds. The page says so, and never calls itself live. */
export const RefreshEvery = 5000

export interface Readings {
  engine: Resource<EngineStatus>
  watch: Resource<NetworkWatch>
  mode: Resource<StoredRecoveryMode>
  groups: Resource<ProxyGroup[]>
  engineUi: Resource<EngineUi>
  /** This Mac's routes as the daemon last read them. The daemon answers from what it keeps, so asking reads nothing anew. */
  routes: Resource<MachineRoutes>
  /** This Mac's posture as the daemon last read it. The daemon answers from what it keeps, so asking reads nothing anew. */
  posture: Resource<Posture>
  audit: Resource<ControlAuditTrail>
  /** The session as the daemon describes it, or a null inside when the daemon has no route for it yet. */
  session: Resource<{ session: AccessSession | null }>
}

export interface Session {
  api: SwitchBoardApi
  readings: Readings
  /** What is known of this session and what it may do. */
  view: SessionView
  /** One line for each feature that exists, in the order of the rail. */
  lines: readonly FeatureLine[]
  /** How many entries the audit trail is asked for. */
  auditLimit: AuditLimit
  setAuditLimit: (limit: AuditLimit) => void
  /**
   * The engine UI's secret, from the one answer that carries it. It is held in memory for as long as the
   * engine UI is seen open and this tab stays, shown where it is used, and kept nowhere else.
   */
  grant: EngineUiGrant | null
  setGrant: (grant: EngineUiGrant | null) => void
  /** Ends the session in this tab. Nothing is sent: the token itself stays valid until it is revoked. */
  forget: () => void
  /** Asks the daemon for everything again, now. */
  askAgain: () => void
}

export const SessionContext = createContext<Session | null>(null)

export function useSession(): Session {
  const session = useContext(SessionContext)
  if (session === null) {
    throw new Error('There is no session here.')
  }

  return session
}
