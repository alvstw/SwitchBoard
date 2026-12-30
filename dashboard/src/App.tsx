import { useCallback, useEffect, useState, type ComponentType } from 'react'
import { SessionProvider } from './frame/SessionContext.tsx'
import { Shell } from './frame/Shell.tsx'
import { destinationPath, parseDestination, type Destination } from './lib/address.ts'
import { AuditAccessPage } from './pages/AuditAccessPage.tsx'
import { ConfigPage } from './pages/ConfigPage.tsx'
import { EnginePage } from './pages/EnginePage.tsx'
import { MacSecurityPage } from './pages/MacSecurityPage.tsx'
import { OverviewPage } from './pages/OverviewPage.tsx'
import { RecoveryGuardPage } from './pages/RecoveryGuardPage.tsx'
import type { PageProps, StagedSetupDraft } from './pages/types.ts'

const pages: Record<Destination, ComponentType<PageProps>> = {
  overview: OverviewPage, engine: EnginePage, config: ConfigPage, recovery: RecoveryGuardPage, security: MacSecurityPage, audit: AuditAccessPage,
}

function Dashboard() {
  const [destination, setDestination] = useState(() => parseDestination(location.pathname))
  // Held strictly in memory inside LiveSession so logout or session end clears every draft and choice.
  const [stagedSetupDraft, setStagedSetupDraft] = useState<StagedSetupDraft | null>(null)
  const [pendingOpenAssets, setPendingOpenAssets] = useState(false)
  const [setupSkipped, setSetupSkipped] = useState(false)
  const [watchDismissed, setWatchDismissed] = useState(false)

  useEffect(() => {
    const back = () => {
      const next = parseDestination(location.pathname)
      if (next !== 'config') {
        setStagedSetupDraft(null)
        setPendingOpenAssets(false)
      }
      setDestination(next)
    }
    window.addEventListener('popstate', back)
    return () => { window.removeEventListener('popstate', back) }
  }, [])

  const navigate = useCallback((next: Destination) => {
    if (next !== 'config') {
      setStagedSetupDraft(null)
      setPendingOpenAssets(false)
    }
    const path = destinationPath(next)
    if (location.pathname !== path) history.pushState(null, '', path)
    setDestination(next)
  }, [])

  const openConfigWithDraft = useCallback((draft: StagedSetupDraft) => {
    setStagedSetupDraft(draft)
    navigate('config')
  }, [navigate])

  const consumeStagedSetupDraft = useCallback(() => {
    setStagedSetupDraft(null)
  }, [])

  const openConfigAssets = useCallback(() => {
    setPendingOpenAssets(true)
    navigate('config')
  }, [navigate])

  const consumeOpenAssets = useCallback(() => {
    setPendingOpenAssets(false)
  }, [])

  const Page = pages[destination]
  return <Shell destination={destination} navigate={navigate}>
    <Page
      navigate={navigate}
      stagedSetupDraft={stagedSetupDraft}
      openConfigWithDraft={openConfigWithDraft}
      consumeStagedSetupDraft={consumeStagedSetupDraft}
      pendingOpenAssets={pendingOpenAssets}
      openConfigAssets={openConfigAssets}
      consumeOpenAssets={consumeOpenAssets}
      setupSkipped={setupSkipped}
      setSetupSkipped={setSetupSkipped}
      watchDismissed={watchDismissed}
      setWatchDismissed={setWatchDismissed}
    />
  </Shell>
}

export function App() {
  return <SessionProvider><Dashboard /></SessionProvider>
}
