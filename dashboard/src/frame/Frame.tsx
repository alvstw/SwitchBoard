import { useEffect, useState, useSyncExternalStore } from 'react'
import type { ReactNode } from 'react'
import { HomePage } from '../home/HomePage.tsx'
import type { PageId } from '../lib/address.ts'
import { Pages, formatAddress, pageOf } from '../lib/address.ts'
import { KeyDesk } from '../lib/desk.ts'
import type { KeyAction } from '../lib/keys.ts'
import { resolveKey } from '../lib/keys.ts'
import { goTo, setTheme, subscribeToAddress } from '../lib/stores.ts'
import { nextTheme } from '../lib/theme.ts'
import { PosturePage } from '../machine/posture/PosturePage.tsx'
import { ManagedNetworkPage } from '../network/ManagedNetworkPage.tsx'
import { EnginePage } from '../network/engine/EnginePage.tsx'
import { LeaksPage } from '../network/leaks/LeaksPage.tsx'
import { RoutesPage } from '../network/routes/RoutesPage.tsx'
import { RoutingPage } from '../network/routing/RoutingPage.tsx'
import { AccessPage } from '../platform/access/AccessPage.tsx'
import { AuditPage } from '../platform/audit/AuditPage.tsx'
import { Alerts } from './Alerts.tsx'
import { Bar } from './Bar.tsx'
import { KeysDialog } from './KeysDialog.tsx'
import { NarrowNav, Rail } from './Rail.tsx'
import { StatusLine } from './StatusLine.tsx'
import { DeskContext, SourcesContext, useAddress, useThemeChoice } from './context.ts'
import { useSession } from './session.ts'

const Typing = 'input, textarea, select, [contenteditable="true"]'
const Controls = 'button, a[href], summary, [role="button"]'

function show(page: PageId, rest: readonly string[]): ReactNode {
  switch (page) {
    case 'home':
      return <HomePage />
    case 'network':
      return <ManagedNetworkPage rest={rest} />
    case 'network/routing':
      return <RoutingPage rest={rest} />
    case 'network/engine':
      return <EnginePage rest={rest} />
    case 'network/leaks':
      return <LeaksPage rest={rest} />
    case 'network/routes':
      return <RoutesPage rest={rest} />
    case 'machine/posture':
      return <PosturePage rest={rest} />
    case 'platform/access':
      return <AccessPage rest={rest} />
    case 'platform/audit':
      return <AuditPage rest={rest} />
  }
}

/** An address that names no page says so, and lists the pages there are. It is never taken for home. */
function NoPage() {
  const written = useSyncExternalStore(subscribeToAddress, () => globalThis.location.hash)

  return (
    <div className="max-w-[40rem]">
      <h1 className="text-md font-semibold">There is no page at this address</h1>
      <p className="mt-1 text-ink-2">
        <span className="font-mono text-sm wrap-anywhere">{written}</span> names none of the pages. These are all there are:
      </p>
      <ul className="mt-3 grid gap-1">
        {Pages.map((page) => (
          <li key={page.id} className="flex items-baseline gap-3">
            <a href={formatAddress(page.id)} className="w-44 shrink-0 font-mono text-sm text-accent hover:underline">
              {formatAddress(page.id)}
            </a>
            <span className="text-ink-2">{page.answers}</span>
          </li>
        ))}
      </ul>
    </div>
  )
}

/**
 * The frame, which belongs to no module: the bar, the rail, the page, and the line at the bottom. It owns the
 * keys, and hands each to whoever answers it.
 */
export function Frame() {
  const { page, rest } = useAddress()
  const { view, lines, askAgain } = useSession()
  const theme = useThemeChoice()
  const [desk] = useState(() => new KeyDesk())
  const [keysOpen, setKeysOpen] = useState(false)

  // The calls behind a page are shown for that page: opening another page folds them again.
  const [sourcesOn, setSourcesOn] = useState<PageId | null>(null)
  const sources = page !== null && sourcesOn === page
  const toggleSources = () => {
    setSourcesOn(sources ? null : page)
  }

  // Asking again asks for everything the session reads, and tells the page that is showing, which asks again
  // for what it reads by hand. A page that is not showing is told nothing, and so asks for nothing.
  const askEverythingAgain = () => {
    askAgain()
    desk.send({ do: 'ask-again' })
  }

  // The tab is named for the page, so that a row of tabs, and the browser's history, say which is which.
  useEffect(() => {
    document.title = page === null || page === 'home' ? 'SwitchBoard' : `${pageOf(page).title} · SwitchBoard`
  }, [page])

  useEffect(() => {
    const answer = (action: KeyAction): boolean => {
      switch (action.do) {
        case 'go':
          goTo(action.page)
          return true
        case 'keys':
          setKeysOpen(true)
          return true
        case 'sources':
          setSourcesOn(sources ? null : page)
          return true
        case 'ask-again':
          askAgain()
          desk.send(action)
          return true
        case 'theme':
          setTheme(nextTheme(theme))
          return true
        default:
          return desk.send(action)
      }
    }

    const onKey = (event: KeyboardEvent): void => {
      const target = event.target instanceof HTMLElement ? event.target : null
      const typing = target?.closest(Typing) != null
      const action = resolveKey(
        { key: event.key, meta: event.metaKey, ctrl: event.ctrlKey, alt: event.altKey, repeat: event.repeat },
        { page, typing, onControl: target?.closest(Controls) != null, asking: desk.asking, dialog: keysOpen },
      )
      if (action === null) {
        return
      }

      // In a field the one key that is taken is the one that leaves it.
      if (typing) {
        target.blur()
        event.preventDefault()
        return
      }

      if (answer(action)) {
        event.preventDefault()
      }
    }

    window.addEventListener('keydown', onKey)
    return () => {
      window.removeEventListener('keydown', onKey)
    }
  }, [page, sources, theme, keysOpen, desk, askAgain])

  return (
    <DeskContext value={desk}>
      <SourcesContext value={sources}>
        <div className="flex h-dvh flex-col">
          <Bar page={page} lines={lines} />
          <Alerts />
          <NarrowNav page={page} />
          <div className="flex min-h-0 flex-1">
            <Rail page={page} view={view} />
            <main key={page ?? 'none'} className="min-w-0 flex-1 overflow-y-auto px-3 pt-3 pb-6 md:px-6 md:pt-5 md:pb-7">
              {page === null ? <NoPage /> : show(page, rest)}
            </main>
          </div>
          <StatusLine
            onKeys={() => {
              setKeysOpen(true)
            }}
            onSources={toggleSources}
            onAskAgain={askEverythingAgain}
          />
        </div>
        <KeysDialog open={keysOpen} onOpenChange={setKeysOpen} />
      </SourcesContext>
    </DeskContext>
  )
}
