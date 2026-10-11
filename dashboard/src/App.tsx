import { CSPProvider } from '@base-ui/react/csp-provider'
import { useCallback, useEffect, useMemo, useState, useSyncExternalStore } from 'react'
import type { EngineUiGrant } from './api.ts'
import { SwitchBoardApi, isUnauthenticated } from './api.ts'
import { Frame } from './frame/Frame.tsx'
import { Mishap } from './frame/Mishap.tsx'
import { TokenGate } from './frame/TokenGate.tsx'
import { CallsContext } from './frame/context.ts'
import type { Session } from './frame/session.ts'
import { RefreshEvery, SessionContext } from './frame/session.ts'
import { accessLine, auditLine, engineLine, networkLine, postureLine, routesLine, routingLine } from './home/features.ts'
import { CallLog } from './lib/calls.ts'
import { viewSession } from './lib/permissions.ts'
import type { AuditLimit } from './platform/audit/audit.ts'
import { useResource } from './useResource.ts'

// The token is kept for this tab only and is gone when the tab closes. It is never written anywhere that
// outlives the session.
const StorageKey = 'switchboard.token'

export function App() {
  const [token, setToken] = useState<string | null>(() => sessionStorage.getItem(StorageKey))

  // Why the gate is showing again, when it is because the daemon stopped accepting the token.
  const [rejected, setRejected] = useState(false)

  const remember = useCallback((accepted: string) => {
    sessionStorage.setItem(StorageKey, accepted)
    setRejected(false)
    setToken(accepted)
  }, [])

  const forget = useCallback(() => {
    sessionStorage.removeItem(StorageKey)
    setToken(null)
  }, [])

  const end = useCallback(() => {
    sessionStorage.removeItem(StorageKey)
    setRejected(true)
    setToken(null)
  }, [])

  // Base UI writes a style element for two of its components. The web gateway's policy refuses one, so it is
  // told to write none: every style the dashboard has is in its stylesheet.
  return (
    <CSPProvider disableStyleElements>
      {token === null ? (
        <TokenGate onAccepted={remember} ended={rejected} />
      ) : (
        <Mishap key={token} onForget={forget}>
          <SignedIn token={token} onForget={forget} onRejected={end} />
        </Mishap>
      )}
    </CSPProvider>
  )
}

function SignedIn({ token, onForget, onRejected }: { token: string; onForget: () => void; onRejected: () => void }) {
  const [log] = useState(() => new CallLog())
  const api = useMemo(() => new SwitchBoardApi(token, undefined, log.record), [token, log])
  const [auditLimit, setAuditLimit] = useState<AuditLimit>(50)
  const [grant, setGrant] = useState<EngineUiGrant | null>(null)

  const engine = useResource(useCallback((signal: AbortSignal) => api.getEngine(signal), [api]), RefreshEvery)
  const watch = useResource(useCallback((signal: AbortSignal) => api.getNetworkWatch(signal), [api]), RefreshEvery)
  const mode = useResource(useCallback((signal: AbortSignal) => api.getRecoveryMode(signal), [api]), RefreshEvery)
  const groups = useResource(useCallback((signal: AbortSignal) => api.listProxyGroups(signal), [api]), RefreshEvery)
  const engineUi = useResource(useCallback((signal: AbortSignal) => api.getEngineUi(signal), [api]), RefreshEvery)

  // The daemon reads this Mac's posture and its routes on its own clock and answers from what it last read, so
  // asking it every few seconds reads nothing anew. The leak audit is not asked here at all: its page asks for it.
  const routes = useResource(useCallback((signal: AbortSignal) => api.getRoutes(signal), [api]), RefreshEvery)
  const posture = useResource(useCallback((signal: AbortSignal) => api.getPosture(signal), [api]), RefreshEvery)
  const audit = useResource(useCallback((signal: AbortSignal) => api.readControlAudit(auditLimit, signal), [api, auditLimit]), RefreshEvery)

  // What a token is and may do does not change while it lives, so it is asked once, and again only by hand.
  const session = useResource(useCallback(async (signal: AbortSignal) => ({ session: await api.getSession(signal) }), [api]), null)

  // A token that stops being accepted, because it expired or was revoked, ends the session at once.
  const rejected = [engine.error, watch.error, mode.error, groups.error, engineUi.error, routes.error, posture.error, audit.error, session.error].some(isUnauthenticated)
  useEffect(() => {
    if (rejected) {
      onRejected()
    }
  }, [rejected, onRejected])

  // What a call proved about a permission is read from the calls the daemon answered, so that it is not
  // forgotten when a later call goes unanswered.
  const answered = useSyncExternalStore(log.subscribe, log.readAnswered)
  const described = session.data?.session ?? null
  const view = useMemo(() => viewSession(token, described, answered), [token, described, answered])

  const refreshes = [engine.refresh, watch.refresh, mode.refresh, groups.refresh, engineUi.refresh, routes.refresh, posture.refresh, audit.refresh, session.refresh]
  const askAgain = () => {
    for (const refresh of refreshes) {
      refresh()
    }
  }

  const readings = { engine, watch, mode, groups, engineUi, routes, posture, audit, session }
  const lines = [
    networkLine(watch, mode),
    routingLine(engine, groups),
    engineLine(engine, engineUi),
    routesLine(routes, routes.at ?? 0),
    postureLine(posture, posture.at ?? 0),
    accessLine(view),
    auditLine(audit, audit.at ?? 0),
  ]
  const value: Session = { api, readings, view, lines, auditLimit, setAuditLimit, grant, setGrant, forget: onForget, askAgain }

  return (
    <CallsContext value={log}>
      <SessionContext value={value}>
        <Frame />
      </SessionContext>
    </CallsContext>
  )
}
