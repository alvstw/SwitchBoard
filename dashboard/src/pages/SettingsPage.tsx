import { useEffect, useMemo, useState } from 'react'
import type { AccessTokenDto, ApiFailure, ApiResult } from '../api.ts'
import { formatShellArg } from '../components/configPresentation.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { hasCapability } from '../lib/permissions.ts'
import {
  formatTimestamp, formatUtc, formatZoneOffset, listSupportedTimeZones, LOCAL_TIME_ZONE,
  relativeAge, UTC_TIME_ZONE,
} from '../lib/time.ts'
import { tip, tips } from '../lib/tooltips.ts'
import { Badge, ScopeTag } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { Card } from '../ui/Card.tsx'
import { Choices } from '../ui/Choices.tsx'
import { CliHint } from '../ui/CliHint.tsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.tsx'
import { Kv } from '../ui/Kv.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import { Table } from '../ui/Table.tsx'
import { Timestamp } from '../ui/Timestamp.tsx'

type TimeZoneMode = 'local' | 'utc' | 'iana'

function modeForZone(zone: string): TimeZoneMode {
  if (zone === LOCAL_TIME_ZONE) return 'local'
  if (zone === UTC_TIME_ZONE) return 'utc'
  return 'iana'
}

function useTickedReading<T>(read: () => Promise<ApiResult<T>>, sourceTick: number, label: string) {
  const { connection } = useSession()
  const [retry, setRetry] = useState(0)
  const [snapshot, setSnapshot] = useState<{ result: ApiResult<T>; query: typeof read; tick: number }>()
  const tick = sourceTick + retry
  useEffect(() => {
    let current = true
    void read().then(result => { if (current) setSnapshot({ result, query: read, tick }) })
    return () => { current = false }
  }, [read, tick])
  const refresh = () => { setRetry(n => n + 1) }
  const setData = (next: T) => {
    setSnapshot(prev => prev && prev.query === read && prev.tick > tick
      ? prev
      : { result: { ok: true, data: next, status: 200 }, query: read, tick })
  }
  const result = snapshot?.query === read ? snapshot.result : null
  const pending = snapshot?.tick !== tick || !result
  const status = pending ? <p role="status">{result ? 'Refreshing…' : 'Loading…'}</p>
    : !result.ok && <RefusalBanner action={label} error={result.error} onRetry={refresh} />
  return { data: result?.ok ? result.data : null, setData, status, refresh, pending, ready: !pending && result.ok && connection === 'live' }
}

function DisplayPreferences() {
  const { api, session, preferencesTick, preferences, systemTimeZone, setPreferences, connection } = useSession()
  const { data, setData, status, ready } = useTickedReading(api.getUserPreferences, preferencesTick, 'Read display preferences')
  const canWrite = hasCapability(session, 'platform.preferences.write')
  const zones = useMemo(() => listSupportedTimeZones(), [])
  const [draftZone, setDraftZone] = useState<string | null>(null)
  const [filter, setFilter] = useState('')
  const [saving, setSaving] = useState(false)
  const [savedZone, setSavedZone] = useState<string | null>(null)
  const [failure, setFailure] = useState<ApiFailure>()
  const [now, setNow] = useState(() => new Date())

  useEffect(() => {
    const timer = window.setInterval(() => { setNow(new Date()) }, 1000)
    return () => { window.clearInterval(timer) }
  }, [])

  const persistedZone = data?.timeZone ?? preferences.timeZone
  const availableZones = useMemo(() => (
    persistedZone !== LOCAL_TIME_ZONE && persistedZone !== UTC_TIME_ZONE && !zones.includes(persistedZone)
      ? [...zones, persistedZone].sort()
      : zones
  ), [zones, persistedZone])
  const persistedUpdatedAt = data ? data.updatedAtUtc : preferences.updatedAtUtc
  const activeDraft = draftZone ?? persistedZone
  const mode = modeForZone(activeDraft)
  const dirty = draftZone !== null && draftZone !== persistedZone
  const validDraft = activeDraft === LOCAL_TIME_ZONE || activeDraft === UTC_TIME_ZONE || availableZones.includes(activeDraft)
  const nowIso = now.toISOString()

  const filteredZones = useMemo(() => {
    const needle = filter.trim().toLowerCase()
    if (!needle) return availableZones
    return availableZones.filter(zone => zone.toLowerCase().includes(needle))
  }, [availableZones, filter])

  function chooseMode(nextMode: TimeZoneMode) {
    setSavedZone(null)
    setFailure(undefined)
    if (nextMode === 'local') {
      setDraftZone(LOCAL_TIME_ZONE)
      return
    }
    if (nextMode === 'utc') {
      setDraftZone(UTC_TIME_ZONE)
      return
    }
    if (mode !== 'iana') {
      const initial = activeDraft !== LOCAL_TIME_ZONE && activeDraft !== UTC_TIME_ZONE && availableZones.includes(activeDraft)
        ? activeDraft
        : availableZones.includes(systemTimeZone)
          ? systemTimeZone
          : availableZones.includes('Etc/UTC') ? 'Etc/UTC' : (availableZones[0] ?? 'America/New_York')
      setDraftZone(initial)
    }
  }

  function selectZone(zone: string) {
    setSavedZone(null)
    setFailure(undefined)
    setDraftZone(zone)
  }

  function reset() {
    setDraftZone(null)
    setFilter('')
    setSavedZone(null)
    setFailure(undefined)
  }

  async function save() {
    if (!canWrite || !ready || saving || !dirty || !validDraft || connection !== 'live') return
    setSaving(true)
    setFailure(undefined)
    setSavedZone(null)
    const result = await api.updateUserPreferences(activeDraft)
    setSaving(false)
    if (!result.ok) {
      setFailure(result.error)
      return
    }
    setData(result.data)
    setPreferences({ timeZone: result.data.timeZone, updatedAtUtc: result.data.updatedAtUtc })
    setDraftZone(null)
    setSavedZone(result.data.timeZone)
  }

  const systemOffset = formatZoneOffset(systemTimeZone, now)
  const effectiveLabel = activeDraft === LOCAL_TIME_ZONE
    ? `System local (${systemTimeZone})`
    : activeDraft

  return <Card title="Display Preferences" actions={canWrite
    ? <ScopeTag kind="live">Applies immediately</ScopeTag>
    : <Badge>Read-only</Badge>}>
    {status}
    {failure && <RefusalBanner action="Save preferences" error={failure} />}
    {savedZone && <p role="status" className="notice tone-ok text-xs">Saved · {savedZone}</p>}
    <div className="space-y-3">
      <div className="space-y-2">
        <div className="between">
          <span className="tip-label text-sm font-medium text-ink" {...tip(tips.settings.timezone, 'top', 'start')}>Timezone</span>
          <small className="text-xs">System local · {systemTimeZone} ({systemOffset})</small>
        </div>
        {canWrite ? <>
          <div className="seg" role="group" aria-label="Timezone">
            <button type="button" aria-pressed={mode === 'local'} disabled={!ready || saving}
              onClick={() => { chooseMode('local') }}>
              System local
            </button>
            <button type="button" aria-pressed={mode === 'utc'} disabled={!ready || saving}
              onClick={() => { chooseMode('utc') }}>
              UTC
            </button>
            <button type="button" aria-pressed={mode === 'iana'} disabled={!ready || saving}
              onClick={() => { chooseMode('iana') }}>
              Specific timezone
            </button>
          </div>
          {mode === 'iana' && <div className="space-y-2 rounded-lg border border-line bg-raised p-3">
            <div className="between">
              <input type="search" data-filter aria-label="Filter timezones" className="min-w-0 grow"
                placeholder="Filter IANA timezones (e.g. Asia/Taipei, America/New_York)"
                value={filter} onChange={event => { setFilter(event.target.value) }} />
              <small className="text-xs whitespace-nowrap">{filteredZones.length} shown</small>
            </div>
            {filteredZones.length ? <div className="max-h-56 space-y-1 overflow-auto pr-1">
              {filteredZones.map(zone => {
                const active = activeDraft === zone
                return <Button key={zone} data-list-item className="w-full justify-between text-left"
                  variant={active ? 'primary' : 'ghost'} aria-pressed={active}
                  disabled={!ready || saving}
                  onClick={() => { selectZone(zone) }}>
                  <span className="min-w-0 truncate">{zone}</span>
                  <span className="shrink-0 font-mono text-xs opacity-75">{formatZoneOffset(zone, now)}</span>
                </Button>
              })}
            </div> : <p className="text-xs">No timezones match this filter.</p>}
          </div>}
          <div className="actions pt-1">
            <Button variant="primary" immediate disabled={!ready || saving || !dirty || !validDraft} busy={saving}
              tooltip={tips.settings.saveTimezone} tooltipAlign="start"
              onClick={() => { void save() }}>
              Save timezone
            </Button>
            {dirty && <Button variant="ghost" disabled={saving} onClick={reset}>Reset</Button>}
          </div>
        </> : <p className="text-xs">Changing SwitchBoard preferences requires Administer access.</p>}
      </div>

      <div className="space-y-2 rounded-lg bg-raised p-4">
        <Kv rows={[
          ['Displayed', formatTimestamp(nowIso, activeDraft, systemTimeZone)],
          ['UTC', formatUtc(nowIso)],
          ['Effective zone', effectiveLabel],
          ['Saved', persistedUpdatedAt ? <Timestamp value={persistedUpdatedAt} /> : 'Default (not modified)'],
        ]} />
        <p className="text-xs">
          Backend storage, API payloads, CLI output, and audit digests remain in UTC. Hover any non-UTC timestamp to view its UTC value.
        </p>
        <CliHint command={'switchboard platform preferences set --timezone ' + formatShellArg(activeDraft)} />
      </div>
    </div>
  </Card>
}

function active(token: AccessTokenDto, now: number) {
  return token.revokedAtUtc === null && (token.expiresAtUtc === null || Date.parse(token.expiresAtUtc) > now)
}

function activeNow(token: AccessTokenDto) {
  return active(token, Date.now())
}

function AccessTokens({ now }: { now: number }) {
  const { api, session, platformTick } = useSession()
  const { data, ready, refresh, status } = useTickedReading(api.listAccessTokens, platformTick, 'List access tokens')
  const [selected, select] = useState<string>()
  const [busy, setBusy] = useState<string>()
  const [failure, setFailure] = useState<ApiFailure>()
  const canRevoke = hasCapability(session, 'platform.tokens.revoke')
  const target = data?.find(item => item.id === selected && active(item, now))

  async function revoke(token: AccessTokenDto) {
    if (!ready || busy || !activeNow(token) || !hasCapability(session, 'platform.tokens.revoke')) return
    select(undefined)
    setBusy(token.id)
    setFailure(undefined)
    const result = await api.revokeAccessToken(token.id)
    if (!result.ok) setFailure(result.error)
    refresh()
    setBusy(undefined)
  }

  return <section className="space-y-3 border-t border-line pt-4 [&_table]:min-w-[710px]">
    <div className="actions">
      <h3>Access Tokens</h3>
      {canRevoke && <ScopeTag kind="live">Applies immediately</ScopeTag>}
    </div>
    {status}
    {failure && <RefusalBanner action="Revoke token" error={failure} />}
    {data && (data.length ? <Table caption="Issued access tokens"
      headers={['Label', 'Permission', 'Created', 'Expires', 'Status', ...(canRevoke ? ['Action'] : [])]}>
      {data.map(token => <tr key={token.id}>
        <td><details><summary>{token.label}</summary><code>{token.id}</code></details></td>
        <td>{token.permission}</td><td><Timestamp value={token.createdAtUtc} /></td>
        <td>{token.expiresAtUtc === null ? 'Never' : <Timestamp value={token.expiresAtUtc} />}</td>
        <td>{token.revokedAtUtc ? <><Badge>Revoked</Badge><p><Timestamp value={token.revokedAtUtc} /></p></> :
          active(token, now) ? <Badge tone="ok">Active</Badge> : <Badge tone="warn">Expired</Badge>}</td>
        {canRevoke && <td>{active(token, now) && <Button variant="danger" immediate
          tooltip={tips.settings.revokeToken} tooltipAlign="end"
          busy={busy === token.id}
          disabled={!ready || !!busy} onClick={() => { select(token.id) }}>Revoke</Button>}</td>}
      </tr>)}
    </Table> : <p>No access tokens issued.</p>)}
    {canRevoke && target && <ConfirmDialog open tone="danger" immediate title="Revoke this token?" confirmLabel="Revoke token"
      busy={!ready || !!busy} onClose={() => { select(undefined) }} onConfirm={() => { void revoke(target) }}>
      <strong>{target.label} · {target.permission}</strong>
      <code className="my-3 block">{target.id}</code>
      <p>Automation using this token will lose access immediately. Revocation cannot be undone.</p>
      <CliHint command={'switchboard platform token revoke ' + formatShellArg(target.id)} />
    </ConfirmDialog>}
  </section>
}

const tokenPermissionTips: Record<string, string> = {
  observe: tips.permission.Observe,
  operate: tips.permission.Operate,
  administer: tips.permission.Administer,
}

function SessionAccess() {
  const { session, logout } = useSession()
  const [now, setNow] = useState(Date.now)
  const [permission, setPermission] = useState('observe')
  useEffect(() => {
    const timer = window.setInterval(() => { setNow(Date.now()) }, 15_000)
    return () => { window.clearInterval(timer) }
  }, [])
  return <Card title="Session & Access" actions={<div className="actions">
    <ScopeTag kind="live">Applies immediately</ScopeTag>
    <Button variant="caution" immediate tooltip={tips.header.signOut} tooltipAlign="end" onClick={logout}>Sign out</Button>
  </div>}>
    <div className="between">
      <div className="actions"><strong>{session.actor.identifier}</strong><Badge>{session.actor.kind}</Badge><Badge tooltip={tips.permission[session.permission]}>{session.permission}</Badge></div>
      <p>Expires <Timestamp value={session.expiresAtUtc} /> · {relativeAge(session.expiresAtUtc, now)}</p>
    </div>
    <details>
      <summary {...tip(tips.settings.capabilities, 'top', 'start')}>Session capabilities ({session.capabilities.length})</summary>
      <div className="actions mt-3">{session.capabilities.map(cap => <Badge key={cap}><code>{cap}</code></Badge>)}</div>
    </details>
    {hasCapability(session, 'platform.tokens.list') ? <AccessTokens now={now} /> :
      <p>Listing access tokens requires Administer access.</p>}
    <div className="between">
      <p>Issue tokens only in Terminal. Replace <code>LABEL</code> with a name.</p>
      <Choices label="Token permission" options={['observe', 'operate', 'administer']} value={permission} change={setPermission}
        tooltipFor={option => tokenPermissionTips[option]} />
    </div>
    <CliHint command={'switchboard platform token issue LABEL --permission ' + permission} />
  </Card>
}

function ReleaseUpdates() {
  const { api, session, platformTick } = useSession()
  const { data, status, pending } = useTickedReading(api.getUpdateStatus, platformTick, 'Read update status')
  const [checking, setChecking] = useState(false)
  const [failure, setFailure] = useState<ApiFailure>()
  async function check() {
    if (checking || !hasCapability(session, 'platform.update.check')) return
    setChecking(true)
    setFailure(undefined)
    const result = await api.checkForUpdate()
    if (!result.ok) setFailure(result.error)
    setChecking(false)
  }
  return <Card title="Release Updates" actions={hasCapability(session, 'platform.update.check') &&
    <Button disabled={pending} busy={checking} tooltip={tips.settings.checkUpdates} tooltipAlign="end" onClick={() => { void check() }}>
      {checking ? 'Checking…' : 'Check for updates'}
    </Button>}>
    {status}
    {failure && <RefusalBanner action="Check for updates" error={failure} />}
    {data && <>
      <div className="between">
        <div className="actions">
          <span>Signature</span>
          <Badge tone={data.signatureVerified ? 'ok' : 'warn'}
            tooltip={data.signatureVerified ? tips.settings.signatureVerified : tips.settings.signatureUnverified}>
            {data.signatureVerified ? 'Verified' : 'Unverified'}
          </Badge>
          <Badge tone={data.updateEligible && data.signatureVerified ? 'ok' : 'neutral'}
            tooltip={data.updateEligible ? tips.settings.updateEligible : tips.settings.updateNotEligible}>
            {data.updateEligible ? 'Eligible' : 'Not eligible'}
          </Badge>
        </div>
        <p>{data.lastCheckedAtUtc ? <>Last check · <Timestamp value={data.lastCheckedAtUtc} /></> : 'No check recorded'}</p>
      </div>
      <div className="card-grid">
        <Kv rows={[
          ['Channel', data.channel], ['Policy', data.mode], ['Feed', <code>{data.feedBaseUrl ?? 'Not configured'}</code>],
          ['Sequence', data.manifestSequence],
        ]} />
        <Kv rows={[
          ['Installed', data.currentVersion ?? 'Unknown'], ['Available', data.availableVersion ?? 'None reported'],
          ['Release channel', data.availableChannel], ['Expires', <Timestamp value={data.expiresAtUtc} />],
        ]} />
      </div>
      {data.lastError && <p role="alert" className="notice tone-alert">Last check · {data.lastError}</p>}
      {data.releaseNotesSummary && <div className="space-y-2"><h3>Release notes</h3>
        <p className="whitespace-pre-wrap">{data.releaseNotesSummary}</p></div>}
      {data.updateEligible && data.signatureVerified && <>
        <p>Checking does not install a release. Upgrade from the signed release in Terminal.</p>
        <CliHint command="sudo switchboard-installer upgrade" />
      </>}
    </>}
  </Card>
}

export function SettingsPage() {
  const { session } = useSession()
  return <div className="grid grid-cols-1 gap-5">
    <SessionAccess />
    {hasCapability(session, 'platform.preferences.read') ? <DisplayPreferences />
      : <Card title="Display Preferences"><p>Display preferences are unavailable with this session.</p></Card>}
    {hasCapability(session, 'platform.update.read') && <ReleaseUpdates />}
  </div>
}
