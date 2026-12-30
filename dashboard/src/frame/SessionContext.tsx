import { createContext, useCallback, useContext, useEffect, useMemo, useState, type ReactNode } from 'react'
import {
  createApi, exchangeLoginNonce, extractFragmentNonce, getSessionIdentity, openEventStream,
  type Api, type ApiFailure, type ConnectionState, type DomainEvent, type SessionIdentity, type StreamWatermarkDto,
} from '../api.ts'
import { hasCapability } from '../lib/permissions.ts'
import { resolveSystemTimeZone } from '../lib/time.ts'
import { CliHint, commands } from '../ui/CliHint.tsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.tsx'
import { SignInGate } from './SignInGate.tsx'

interface Ticks {
  eventSequence: number
  networkTick: number
  routingTick: number
  configTick: number
  machineTick: number
  platformTick: number
  preferencesTick: number
}

export interface DisplayPreferences {
  timeZone: string
  updatedAtUtc: string | null
}

export interface SessionValue extends Ticks {
  session: SessionIdentity
  api: Api
  connection: ConnectionState
  streamWatermark: StreamWatermarkDto | null
  exposedCount: number | null
  updateAvailable: boolean
  preferences: DisplayPreferences
  systemTimeZone: string
  setPreferences: (next: DisplayPreferences) => void
  logout: () => void
  reconnect: () => void
}

export const SessionContext = createContext<SessionValue | null>(null)
export function useSession(): SessionValue {
  const value = useContext(SessionContext)
  if (!value) throw new Error('SessionProvider is required.')
  return value
}

const initialTicks: Ticks = {
  eventSequence: 0, networkTick: 0, routingTick: 0, configTick: 0, machineTick: 0, platformTick: 0, preferencesTick: 0,
}

function invalidate(ticks: Ticks, kind?: DomainEvent): Ticks {
  const all = !kind || kind === 'runtime.alert' || kind === 'ControlAction'
  const config = all || kind.startsWith('network.config') || kind.startsWith('network.assets')
  const routing = config || kind === 'network.routing.changed' || kind === 'network.engine' || kind === 'network.status.changed'
  const preferences = all || kind === 'platform.preferences.changed'
  const platform = all || (kind.startsWith('platform.') && kind !== 'platform.preferences.changed')
  return {
    eventSequence: ticks.eventSequence + 1,
    networkTick: ticks.networkTick + Number(all || kind.startsWith('network.')),
    routingTick: ticks.routingTick + Number(routing),
    configTick: ticks.configTick + Number(config),
    machineTick: ticks.machineTick + Number(all || kind.startsWith('machine.')),
    platformTick: ticks.platformTick + Number(platform),
    preferencesTick: ticks.preferencesTick + Number(preferences),
  }
}

interface ActiveSession {
  identity: SessionIdentity
  lifetime: AbortController
  generation: number
}

function LiveSession({ active, end, children }: {
  active: ActiveSession; end: (recheck?: boolean, error?: ApiFailure) => void; children: ReactNode
}) {
  const { identity: session, lifetime } = active
  const [connection, setConnection] = useState<ConnectionState>('connecting')
  const [streamWatermark, setWatermark] = useState<StreamWatermarkDto | null>(null)
  const [ticks, setTicks] = useState(initialTicks)
  const [exposedCount, setExposed] = useState<number | null>(null)
  const [updateAvailable, setUpdate] = useState(false)
  const [preferences, setPreferences] = useState<DisplayPreferences>({ timeZone: 'Local', updatedAtUtc: null })
  const systemTimeZone = useMemo(() => resolveSystemTimeZone(), [])
  const [attempt, setAttempt] = useState(0)
  const [confirmLogout, setConfirmLogout] = useState(false)
  const [loggingOut, setLoggingOut] = useState(false)
  const advance = useCallback(({ epoch, sequence }: StreamWatermarkDto) => {
    setWatermark(old => !old || (old.epoch === epoch && sequence > old.sequence) ? { epoch, sequence } : old)
  }, [])
  const api = useMemo(() => createApi(session.csrfToken, {
    onInvalidate: kind => { setTicks(previous => invalidate(previous, kind)) },
    signal: lifetime.signal, onUnauthorized: () => { end() }, onWatermark: advance,
  }), [advance, end, lifetime, session])

  useEffect(() => {
    const id = window.setTimeout(() => { end() }, Math.max(0, Date.parse(session.expiresAtUtc) - Date.now()))
    return () => { window.clearTimeout(id) }
  }, [end, session])

  useEffect(() => {
    if (!hasCapability(session, 'platform.events.stream')) return
    let checking = 0
    let stopped = false
    let connected = false
    let reconnectTimer: number | undefined
    const verify = async (state: ConnectionState) => {
      const version = ++checking
      const result = await api.getSessionIdentity()
      if (stopped || lifetime.signal.aborted || version !== checking) return
      if (!result.ok) {
        if (result.error.kind === 'network' || result.error.kind === 'unavailable') {
          setConnection('reconnecting')
          if (state !== 'reconnecting') reconnectTimer = window.setTimeout(() => { setAttempt(n => n + 1) }, 5000)
          return
        }
        end(false, result.error)
        return
      }
      const current = result.data
      if (current.csrfToken !== session.csrfToken || current.permission !== session.permission
        || current.actor.identifier !== session.actor.identifier
        || current.capabilities.length !== session.capabilities.length
        || current.capabilities.some(cap => !session.capabilities.includes(cap))) {
        end(true)
        return
      }
      if (state === 'ended') {
        reconnectTimer = window.setTimeout(() => { setAttempt(n => n + 1) }, 5000)
      } else if (state === 'live') {
        setTicks(previous => invalidate(previous))
        setConnection('live')
      }
    }
    const close = openEventStream({
      onState(state) {
        if (state === 'live' || lifetime.signal.aborted) return
        setConnection(state)
        if (state === 'reconnecting' || state === 'ended') {
          connected = true
          void verify(state)
        }
      },
      onConnected({ permission, epoch, sequence }) {
        if (permission !== session.permission) {
          end(true)
          return
        }
        setWatermark(old => old?.epoch === epoch && old.sequence > sequence ? old : { epoch, sequence })
        if (connected || attempt > 0) void verify('live')
        else {
          setConnection('live')
          setTicks(previous => invalidate(previous))
        }
        connected = true
      },
      onResync(cursor) {
        if (cursor) setWatermark({ epoch: cursor.epoch, sequence: cursor.sequence })
        void verify('live')
      },
      onEvent(event) {
        advance(event)
        if (event.eventKind === 'platform.access.changed') {
          // Other operators' logouts publish the same event. Only discard drafts if our grants changed.
          setConnection('resync_required')
          void verify('live')
          return
        }
        setTicks(previous => invalidate(previous, event.eventKind))
      },
      onSessionEnd(kind) { end(kind === 'session.changed') },
    })
    const resume = (event: PageTransitionEvent) => {
      if (event.persisted) end(true)
    }
    window.addEventListener('pageshow', resume)
    return () => {
      stopped = true
      window.clearTimeout(reconnectTimer)
      window.removeEventListener('pageshow', resume)
      close()
    }
  }, [advance, api, attempt, end, lifetime, session])

  const awaitingStream = connection === 'connecting' && hasCapability(session, 'platform.events.stream')
  useEffect(() => {
    if (awaitingStream || !hasCapability(session, 'machine.posture.read')) return
    let current = true
    void api.getMachinePosture().then(result => {
      if (current) setExposed(result.ok && Number.isSafeInteger(result.data.exposedCount) ? result.data.exposedCount : null)
    })
    return () => { current = false }
  }, [api, awaitingStream, session, ticks.machineTick])

  useEffect(() => {
    if (awaitingStream || !hasCapability(session, 'platform.update.read')) return
    let current = true
    void api.getUpdateStatus().then(result => {
      if (current) setUpdate(result.ok && result.data.updateEligible && result.data.signatureVerified)
    })
    return () => { current = false }
  }, [api, awaitingStream, session, ticks.platformTick])

  useEffect(() => {
    if (awaitingStream || !hasCapability(session, 'platform.preferences.read')) return
    let current = true
    void api.getUserPreferences().then(result => {
      if (current && result.ok) {
        setPreferences({ timeZone: result.data.timeZone, updatedAtUtc: result.data.updatedAtUtc })
      }
    })
    return () => { current = false }
  }, [api, awaitingStream, session, ticks.preferencesTick])

  function logout() {
    setConfirmLogout(true)
  }
  function performLogout() {
    if (loggingOut) return
    setLoggingOut(true)
    void api.logoutSession().then(result => {
      if (lifetime.signal.aborted) return
      setLoggingOut(false)
      setConfirmLogout(false)
      end(false, result.ok ? undefined : result.error)
    })
  }
  return <SessionContext.Provider value={{
    ...ticks, session, api, connection, streamWatermark, exposedCount, updateAvailable, preferences, systemTimeZone, setPreferences, logout,
    reconnect: () => { setAttempt(n => n + 1) },
  }}>
    {children}
    <ConfirmDialog open={confirmLogout} tone="caution" immediate title="Sign out of SwitchBoard?"
      confirmLabel="Sign out" busy={loggingOut}
      onClose={() => { if (!loggingOut) setConfirmLogout(false) }} onConfirm={performLogout}>
      <p>Signing out ends this browser session immediately and clears unsaved drafts in this tab.</p>
      <CliHint command={commands.ui} />
    </ConfirmDialog>
  </SessionContext.Provider>
}

export function SessionProvider({ children }: { children: ReactNode }) {
  const [generation, setGeneration] = useState(0)
  const [active, setActive] = useState<ActiveSession | null>(null)
  const [error, setError] = useState<ApiFailure | null>(null)
  const [busy, setBusy] = useState(true)
  const retry = useCallback(() => {
    setError(null)
    setBusy(true)
    setGeneration(n => n + 1)
  }, [])
  const end = useCallback((recheck = false, failure?: ApiFailure) => {
    if (!active || active.lifetime.signal.aborted) return
    // SECURITY INVARIANT: end the client's lifetime before unmounting every reading, draft and dialog.
    active.lifetime.abort()
    setActive(null)
    setError(failure ?? null)
    if (recheck) retry()
  }, [active, retry])

  useEffect(() => {
    const lifetime = new AbortController()
    const cancelled = () => lifetime.signal.aborted
    // Defer one microtask so development StrictMode cannot consume a single-use nonce twice.
    void Promise.resolve().then(async () => {
      if (cancelled()) return
      const nonce = extractFragmentNonce(location.hash)
      if (location.hash) history.replaceState(null, '', location.pathname + location.search)
      const result = await (nonce ? exchangeLoginNonce(nonce) : getSessionIdentity())
      if (cancelled()) return
      if (result.ok) setActive({ identity: result.data, lifetime, generation })
      else if (nonce || result.error.kind !== 'unauthorized') setError(result.error)
      setBusy(false)
    })
    return () => { lifetime.abort() }
  }, [generation])

  if (!active) return <SignInGate busy={busy} error={error} onRetry={retry} />
  return <LiveSession key={active.generation} active={active} end={end}>{children}</LiveSession>
}
