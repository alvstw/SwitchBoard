import { useCallback, useEffect, useState, type ComponentType } from 'react'
import { SessionProvider } from './frame/SessionContext.tsx'
import { Shell } from './frame/Shell.tsx'
import { destinationPath, parseDestination, type Destination } from './lib/address.ts'
import { AuditAccessPage } from './pages/AuditAccessPage.tsx'
import { ConfigPage } from './pages/ConfigPage.tsx'
import { MacSecurityPage } from './pages/MacSecurityPage.tsx'
import { OverviewPage } from './pages/OverviewPage.tsx'
import { RecoveryGuardPage } from './pages/RecoveryGuardPage.tsx'
import type { PageProps } from './pages/types.ts'

const pages: Record<Destination, ComponentType<PageProps>> = {
  overview: OverviewPage, config: ConfigPage, recovery: RecoveryGuardPage, security: MacSecurityPage, audit: AuditAccessPage,
}

function Dashboard() {
  const [destination, setDestination] = useState(() => parseDestination(location.pathname))
  useEffect(() => {
    const back = () => { setDestination(parseDestination(location.pathname)) }
    window.addEventListener('popstate', back)
    return () => { window.removeEventListener('popstate', back) }
  }, [])
  const navigate = useCallback((next: Destination) => {
    const path = destinationPath(next)
    if (location.pathname !== path) history.pushState(null, '', path)
    setDestination(next)
  }, [])
  const Page = pages[destination]
  return <Shell destination={destination} navigate={navigate}><Page navigate={navigate} /></Shell>
}

export function App() {
  return <SessionProvider><Dashboard /></SessionProvider>
}
