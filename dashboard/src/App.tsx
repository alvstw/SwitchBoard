import { useCallback, useEffect, useMemo, useState } from 'react'
import { SwitchBoardApi, isUnauthenticated } from './api.ts'
import { AuditTrail } from './components/AuditTrail.tsx'
import { EngineCard } from './components/EngineCard.tsx'
import { EngineUiPanel } from './components/EngineUiPanel.tsx'
import { ProxyGroups } from './components/ProxyGroups.tsx'
import { TokenGate } from './components/TokenGate.tsx'
import { useResource } from './useResource.ts'

// The token is kept for this tab only and is gone when the tab closes. It is never written anywhere that
// outlives the session.
const StorageKey = 'switchboard.token'
const RefreshEvery = 5000
const AuditEntries = 50

export function App() {
  const [token, setToken] = useState<string | null>(() => sessionStorage.getItem(StorageKey))
  const api = useMemo(() => (token === null ? null : new SwitchBoardApi(token)), [token])

  const remember = useCallback((accepted: string) => {
    sessionStorage.setItem(StorageKey, accepted)
    setToken(accepted)
  }, [])

  const forget = useCallback(() => {
    sessionStorage.removeItem(StorageKey)
    setToken(null)
  }, [])

  return api === null ? <TokenGate onAccepted={remember} /> : <Dashboard api={api} onForget={forget} />
}

function Dashboard({ api, onForget }: { api: SwitchBoardApi; onForget: () => void }) {
  const engine = useResource(useCallback((signal: AbortSignal) => api.getEngine(signal), [api]), RefreshEvery)
  const groups = useResource(useCallback((signal: AbortSignal) => api.listProxyGroups(signal), [api]), RefreshEvery)
  const engineUi = useResource(useCallback((signal: AbortSignal) => api.getEngineUi(signal), [api]), RefreshEvery)
  const audit = useResource(useCallback((signal: AbortSignal) => api.listControlAudit(AuditEntries, signal), [api]), null)

  // A token that stops being accepted, because it expired or was revoked, ends the session at once.
  const rejected = [engine.error, groups.error, engineUi.error, audit.error].some(isUnauthenticated)
  useEffect(() => {
    if (rejected) {
      onForget()
    }
  }, [rejected, onForget])

  const refreshAudit = audit.refresh
  const refreshGroups = groups.refresh
  const refreshEngineUi = engineUi.refresh
  const afterSelection = useCallback(() => {
    refreshGroups()
    refreshAudit()
  }, [refreshGroups, refreshAudit])
  const afterEngineUi = useCallback(() => {
    refreshEngineUi()
    refreshAudit()
  }, [refreshEngineUi, refreshAudit])

  return (
    <>
      <header className="bar">
        <h1>SwitchBoard</h1>
        <button type="button" className="quiet" onClick={onForget}>
          Forget token
        </button>
      </header>
      <main>
        <EngineCard engine={engine} />
        <ProxyGroups api={api} groups={groups} onChanged={afterSelection} />
        <EngineUiPanel api={api} engineUi={engineUi} onChanged={afterEngineUi} />
        <AuditTrail audit={audit} />
      </main>
    </>
  )
}
