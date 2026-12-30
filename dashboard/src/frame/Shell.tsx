import { useEffect, useRef, useState, type ReactNode } from 'react'
import type { ConnectionState } from '../api.ts'
import { destinations, destinationLabel, type Destination } from '../lib/address.ts'
import { isTyping, matchShortcut } from '../lib/keys.ts'
import { tip, tips } from '../lib/tooltips.ts'
import type { Navigate } from '../pages/types.ts'
import { Badge } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { Kbd } from '../ui/Kbd.tsx'
import { Brand } from './Brand.tsx'
import { KeysDialog } from './KeysDialog.tsx'
import { useSession } from './SessionContext.tsx'

const status: Record<ConnectionState, string> = {
  connecting: 'Connecting', live: 'Live', reconnecting: 'Reconnecting', resync_required: 'Refreshing', ended: 'Offline',
}
const icons: Record<Destination, string> = {
  overview: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  engine: 'M12 2v10M18.36 6.64a9 9 0 1 1-12.73 0',
  routing: 'M6 3v12M18 9a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM6 21a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM18 9a9 9 0 0 1-9 9',
  recovery: 'M12 2 3 6v6q0 6 9 10 9-4 9-10V6zM7 12h3l2-4 2 8 1-4h2',
  security: 'M3 4h18v13H3zM8 21h8M12 17v4M9 10l2 2 4-4',
  audit: 'M5 3h14v18H5zM9 8h6M9 12h6M9 16h3',
  settings: 'M3 6h5m4 0h9M3 18h10m4 0h4M8 4h4v4H8zM13 16h4v4h-4z',
}

export function Shell({ destination, navigate, children }: {
  destination: Destination; navigate: Navigate; children: ReactNode
}) {
  const { session, connection, exposedCount, updateAvailable, logout, reconnect } = useSession()
  const [help, setHelp] = useState(false)
  const main = useRef<HTMLElement>(null)
  useEffect(() => {
    document.title = destinationLabel(destination) + ' · SwitchBoard'
    main.current?.focus({ preventScroll: true })
    window.scrollTo(0, 0)
    return () => { document.title = 'SwitchBoard' }
  }, [destination])
  useEffect(() => {
    function onKey(event: KeyboardEvent) {
      if (document.querySelector('dialog[open], [aria-modal=true]')) return
      const key = matchShortcut(event, isTyping(event.target))
      if (!key) return
      switch (key) {
        case 'help': setHelp(true); break
        case 'filter': {
          const field = main.current?.querySelector<HTMLElement>('[data-filter], input[type=search]')
          if (!field) return
          field.focus()
          break
        }
        case 'close': {
          const clear = main.current?.querySelector<HTMLButtonElement>('[data-clear-selection]')
          if (!clear) return
          clear.click()
          break
        }
        case 'next': case 'previous': {
          const rows = Array.from(document.querySelectorAll<HTMLElement>('main [data-list-item]:not(:disabled)'))
            .filter(row => row.getClientRects().length)
          const index = rows.findIndex(row => row.contains(document.activeElement))
          const target = rows[index < 0 ? 0 : index + (key === 'next' ? 1 : -1)]
          if (!target) return
          target.focus()
          break
        }
        default: navigate(key)
      }
      event.preventDefault()
    }
    window.addEventListener('keydown', onKey)
    return () => { window.removeEventListener('keydown', onKey) }
  }, [navigate])

  const stale = connection !== 'live' && connection !== 'connecting'
  return <div className="shell">
    <header className="masthead">
      <button type="button" onClick={() => { navigate('overview') }} aria-label="SwitchBoard overview"><Brand /></button>
      <div className="session-tools">
        <span role="status"><Badge tone={connection === 'live' ? 'ok' : 'warn'}
          tooltip={tips.connection[connection]} tooltipPos="bottom" tooltipAlign="end">
          <span className="status-dot" />{status[connection]}
        </Badge></span>
        {updateAvailable && <Button variant="ghost" aria-label="Update available"
          tooltip={tips.header.updateAvailable} tooltipPos="bottom" tooltipAlign="end"
          onClick={() => { navigate('settings') }}>
          <span className="status-dot update-dot" /><span className="update-label">Update available</span>
        </Button>}
        <span className="actor" title={session.actor.identifier}>{session.actor.identifier}</span>
        <Badge tooltip={tips.permission[session.permission]} tooltipPos="bottom" tooltipAlign="end">{session.permission}</Badge>
        <Button variant="ghost" aria-label="Keyboard shortcuts"
          tooltip={tips.header.shortcuts} tooltipPos="bottom" tooltipAlign="end"
          onClick={() => { setHelp(true) }}>?</Button>
        <span className="action-divider" aria-hidden="true" />
        <Button variant="caution" immediate
          tooltip={tips.header.signOut} tooltipPos="bottom" tooltipAlign="end"
          onClick={logout}>Sign out</Button>
      </div>
    </header>
    <nav aria-label="Dashboard">
      {destinations.map(({ id, path, label, short }, i) =>
        <a key={id} href={path} {...tip(tips.nav[id], 'right')} aria-label={id === 'security' && exposedCount ? label + ', ' + String(exposedCount) + ' exposed' : label} aria-current={id === destination ? 'page' : undefined}
          onClick={event => {
            if (event.metaKey || event.ctrlKey || event.shiftKey || event.altKey || event.button !== 0) return
            event.preventDefault()
            navigate(id)
          }}>
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.6"
            strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d={icons[id]} /></svg>
          <span className="nav-long">{label}</span><span className="nav-short">{short}</span>
          {id === 'security' && exposedCount !== null && exposedCount > 0 &&
            <span className="exposure" title={String(exposedCount) + ' exposed'}>{exposedCount}</span>}
          <Kbd>{i + 1}</Kbd>
        </a>)}
    </nav>
    <main ref={main} tabIndex={-1}>
      {stale && <div role="status" className="notice tone-warn">
        {connection === 'resync_required' ? 'Refreshing after a gap in live updates.' : 'Live updates interrupted. Readings may be stale.'}
        <Button onClick={reconnect}>Reconnect</Button>
      </div>}
      <div className="page-title"><h1>{destinationLabel(destination)}</h1></div>
      {children}
    </main>
    <KeysDialog open={help} onClose={() => { setHelp(false) }} />
  </div>
}
