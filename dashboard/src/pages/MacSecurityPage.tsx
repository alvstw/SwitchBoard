import { useCallback, useEffect, useState, type ReactNode } from 'react'
import type {
  ApiFailure, ApiResult, MachinePostureDto, MachineTamperingDto, ProtectionReadingDto, ReadingStanding,
  SetState, WatchedSet, WatchedSetComparisonDto, WatchedSetMembersDto,
} from '../api.ts'
import {
  approvalCommand, changeMapForSet, describeWatchedSetChangeColumn, filterWatchedMembers,
  mergeWatchedSetMembersPage, postureSummary, readingValue,
} from '../components/macSecurityModel.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { standingLabels, tamperingLabels } from '../lib/address.ts'
import { hasCapability, type Capability } from '../lib/permissions.ts'
import { tip, tips } from '../lib/tooltips.ts'
import { Badge, type Tone } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { Card } from '../ui/Card.tsx'
import { CliHint } from '../ui/CliHint.tsx'
import { Dialog } from '../ui/Dialog.tsx'
import { Kv } from '../ui/Kv.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import { Table } from '../ui/Table.tsx'
import { Timestamp } from '../ui/Timestamp.tsx'

const tone: Record<ReadingStanding | SetState, Tone> = {
  Exposed: 'alert', NotRead: 'warn', Unverified: 'warn', Protected: 'ok', NotJudged: 'neutral',
  Changed: 'alert', NotApproved: 'warn', AsApproved: 'ok',
}
const mark: Record<ReadingStanding, string> = {
  Exposed: 'text-alert', NotRead: 'text-warn', Unverified: 'text-[#c3acd6]', Protected: 'text-ok', NotJudged: 'text-secondary',
}
const setNames: Record<WatchedSet, string> = {
  LaunchItems: 'Launch items', SystemExtensions: 'System extensions', TrustedCertificates: 'Trusted certificates',
  SystemProxy: 'System proxy', NameResolution: 'Name resolution', Authorization: 'Authorization',
  Authentication: 'Authentication', ManagementProfiles: 'Management profiles',
}

function ScanCard<T>({ title, label, tooltip, grant, read, scan, children }: {
  title: string; label: string; tooltip: string; grant: Capability; read: () => Promise<ApiResult<T>>
  scan: () => Promise<ApiResult<T>>; children: (snapshot: T, refresh: () => void) => ReactNode
}) {
  const { machineTick, session, connection } = useSession()
  const [snapshot, setSnapshot] = useState<{ result: ApiResult<T>; tick: number }>()
  const [retry, setRetry] = useState(0)
  const [scanning, setScanning] = useState(false)
  const [failure, setFailure] = useState<ApiFailure>()
  const tick = machineTick + retry
  const refresh = useCallback(() => { setRetry(n => n + 1) }, [])
  useEffect(() => {
    let current = true
    void read().then(result => { if (current) setSnapshot({ result, tick }) })
    return () => { current = false }
  }, [read, tick])

  async function run() {
    if (!hasCapability(session, grant) || scanning) return
    setScanning(true)
    setFailure(undefined)
    // Successful scans invalidate machineTick in the client, triggering an independent read.
    const result = await scan()
    if (!result.ok) setFailure(result.error)
    setScanning(false)
  }

  const result = snapshot?.result
  const refreshing = snapshot?.tick !== tick
  return <Card title={title} className="[&_table]:min-w-[690px]" actions={hasCapability(session, grant) &&
    <Button busy={scanning} tooltip={tooltip} tooltipAlign="end" disabled={refreshing || connection !== 'live'} onClick={() => { void run() }}>
      {scanning && <span className="size-4 rounded-full border-2 border-r-transparent motion-safe:animate-spin" aria-hidden="true" />}
      {scanning ? 'Scanning…' : label}
    </Button>}>
    {failure && <RefusalBanner action={label} error={failure} />}
    {refreshing && <p role="status">{snapshot ? 'Refreshing readings…' : 'Loading readings…'}</p>}
    {result && (result.ok ? children(result.data, refresh) :
      <RefusalBanner action={title} error={result.error} onRetry={refresh} />)}
  </Card>
}

function ReadingDetails({ reading, names, close }: { reading: ProtectionReadingDto; names: boolean; close: () => void }) {
  return <Dialog open title={reading.name} onClose={close}>
    <Badge tone={tone[reading.standing]}>{standingLabels[reading.standing]}</Badge>
    <Kv rows={[
      ['Protection', reading.protection], ['Reading', readingValue(reading, names)], ['Source', reading.source],
      ['Verified on macOS', reading.verifiedOnRange], ['Observed', <Timestamp value={reading.atUtc} />],
    ]} />
    <p className="my-4">{reading.detail}</p>
    {reading.state === 'Members' && <p className="mb-4">Only named members count. Nested groups and ID-only memberships are excluded.</p>}
    <CliHint command="switchboard machine posture show" />
  </Dialog>
}

function Posture({ data }: { data: MachinePostureDto }) {
  const { session } = useSession()
  const names = hasCapability(session, 'machine.posture.read_admin_names')
  const [filter, setFilter] = useState<ReadingStanding | null>(null)
  const [query, setQuery] = useState('')
  const [selected, select] = useState<ProtectionReadingDto['protection']>()
  const { ordered, segments } = postureSummary(data.readings)
  const search = query.trim().toLowerCase()
  const visible = ordered.filter(row => (!filter || filter === row.standing)
    && [row.name, row.protection, standingLabels[row.standing], readingValue(row, names), row.source]
      .some(value => value.toLowerCase().includes(search)))
  const reading = ordered.find(item => item.protection === selected)
  function reset() {
    setFilter(null)
    setQuery('')
  }
  return <>
    <div className="between">
      <div className="actions"><Badge tone={data.exposedCount ? 'alert' : data.unverifiedCount || data.notReadCount ? 'warn' : 'neutral'}>{data.phase}</Badge>This Mac · macOS {data.runningMacOsVersion ?? 'unknown'}</div>
      <p>{data.lastScanAtUtc ? <>Last scan · <Timestamp value={data.lastScanAtUtc} /></> : 'No scan recorded'}</p>
    </div>
    <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-[112px_repeat(5,minmax(0,1fr))]"
      role="group" aria-label="Filter protections by standing">
      <div className="relative grid place-items-center">
        <svg className="size-28" viewBox="0 0 112 112" aria-hidden="true">
          <circle cx="56" cy="56" r="48" stroke="var(--color-line)" strokeWidth="10" fill="none" />
          {segments.map(s => s.count > 0 && <circle key={s.standing} className={mark[s.standing]} cx="56" cy="56" r="48"
            pathLength="100" stroke="currentColor" strokeWidth="10" fill="none" transform="rotate(-90 56 56)"
            strokeDasharray={s.dashArray} strokeDashoffset={s.offset} />)}
        </svg>
        <div className="absolute text-center"><strong className="block text-2xl">{ordered.length}</strong><small>Protections</small></div>
      </div>
      {segments.map(({ standing, count, share }) =>
        <button type="button" key={standing} className={'security-tile tone-' + tone[standing] + ' px-3'}
          {...tip(tips.standing[standing], 'top', standing === 'NotJudged' ? 'end' : 'center')}
          aria-pressed={filter === standing} onClick={() => { setFilter(filter === standing ? null : standing) }}>
          <span className={'flex items-center gap-2 text-sm font-medium ' + mark[standing]}>
            <span className="status-dot shrink-0" />{standingLabels[standing]}
          </span>
          <strong className="text-3xl font-medium">{count}</strong>
          <svg className={'h-1 w-full rounded-full bg-edge ' + mark[standing]} viewBox="0 0 100 2" preserveAspectRatio="none" aria-hidden="true">
            <rect x="0" y="0" width={share} height="2" fill="currentColor" />
          </svg>
        </button>)}
    </div>
    <div className="between">
      <div className="actions">
        <Button data-clear-selection aria-pressed={!filter && !query} variant={!filter && !query ? 'primary' : 'secondary'}
          onClick={reset}>All ({ordered.length})</Button>
        <span aria-live="polite">{filter && standingLabels[filter] + ' · '}{visible.length} shown</span>
      </div>
      <input type="search" aria-label="Filter protections" placeholder="Filter protections" value={query}
        onChange={event => { setQuery(event.target.value) }} />
    </div>
    {visible.length ? <Table caption="Protection readings, exposure first"
      headers={['Protection', 'Standing', 'Reading', { label: 'macOS verification', tooltip: tips.security.macOsVerification }, 'Observed']}>
      {visible.map(row => <tr key={row.protection}>
        <td><button type="button" data-list-item className="text-left font-medium hover:underline"
          onClick={() => { select(row.protection) }}>{row.name} <span className="text-secondary">›</span></button></td>
        <td><Badge tone={tone[row.standing]} tooltip={tips.standing[row.standing]}>{standingLabels[row.standing]}</Badge></td>
        <td>{readingValue(row, names)}</td>
        <td className={row.verified ? 'text-secondary' : 'text-warn'}>{row.verified ? 'Verified' : 'Unverified'}</td>
        <td className="whitespace-nowrap text-secondary"><Timestamp value={row.atUtc} /></td>
      </tr>)}
    </Table> : <p>{ordered.length ? 'No protections match these filters.' : 'No protection readings yet.'}</p>}
    <details className="text-sm text-secondary">
      <summary>How to interpret these readings</summary>
      <p className="mt-2">Exposure comes first. Unverified and unread checks leave gaps. Versions and membership can be informational.
        Sharing reflects service settings. It cannot tell you which ports are listening. Update and login settings exclude profile overrides.
        {!names && ' Administrator names require Administer access.'}</p>
    </details>
    {reading && <ReadingDetails reading={reading} names={names} close={() => { select(undefined) }} />}
  </>
}

function WatchedSetRow({ item, observedInventoryDigest, onInventoryChanged }: {
  item: WatchedSetComparisonDto; observedInventoryDigest: string | null; onInventoryChanged: () => void
}) {
  const { api } = useSession()
  const [open, setOpen] = useState(false)
  const [retry, setRetry] = useState(0)
  const [query, setQuery] = useState('')
  const [loaded, setLoaded] = useState<{ key: string; result: ApiResult<WatchedSetMembersDto> }>()
  const [pendingMore, setPendingMore] = useState<{ key: string; cursor: string; base: WatchedSetMembersDto }>()
  const [loadMoreError, setLoadMoreError] = useState<{ key: string; error: ApiFailure }>()
  const requestKey = item.set + ':' + (observedInventoryDigest ?? '') + ':' + item.observedAtUtc + ':' + String(retry)
  const loadingMore = pendingMore?.key === requestKey
  const shouldFetch = open && item.state !== 'NotRead' && item.observedMemberCount > 0 && loaded?.key !== requestKey

  useEffect(() => {
    if (!shouldFetch) return
    let current = true
    void api.getWatchedSetMembers(item.set).then(result => {
      if (!current) return
      setLoaded({ key: requestKey, result })
      if (result.ok && result.data.observedInventoryDigest !== observedInventoryDigest) {
        onInventoryChanged()
      }
    })
    return () => { current = false }
  }, [api, item.set, observedInventoryDigest, onInventoryChanged, requestKey, shouldFetch])

  useEffect(() => {
    if (!pendingMore || pendingMore.key !== requestKey) return
    let current = true
    const req = pendingMore
    void api.getWatchedSetMembers(item.set, req.cursor).then(result => {
      if (!current) return
      setPendingMore(prev => prev === req ? undefined : prev)
      if (result.ok) {
        setLoaded(prev => {
          const base = prev?.key === req.key && prev.result.ok ? prev.result.data : req.base
          return { key: req.key, result: { ok: true, status: result.status, data: mergeWatchedSetMembersPage(base, result.data) } }
        })
        if (result.data.observedInventoryDigest !== observedInventoryDigest) {
          onInventoryChanged()
        }
      } else {
        setLoadMoreError({ key: req.key, error: result.error })
        if (result.error.status === 409) {
          onInventoryChanged()
        }
      }
    })
    return () => { current = false }
  }, [api, item.set, observedInventoryDigest, onInventoryChanged, pendingMore, requestKey])

  function loadMore(currentPage: WatchedSetMembersDto) {
    if (loadingMore || !currentPage.nextCursor) return
    setLoadMoreError(undefined)
    setPendingMore({ key: requestKey, cursor: currentPage.nextCursor, base: currentPage })
  }

  const activeResult = loaded?.key === requestKey ? loaded.result : undefined
  const activeLoadMoreError = loadMoreError?.key === requestKey ? loadMoreError.error : undefined
  const changeMap = changeMapForSet(item.changes)

  return <details className="border-t border-line py-3" onToggle={event => { setOpen(event.currentTarget.open) }}>
    <summary data-list-item>
      <span className="inline-grid w-[93%] grid-cols-2 items-center gap-2 align-middle sm:grid-cols-[2fr_1fr_1fr_1fr]">
        <strong className="font-medium">{setNames[item.set]}</strong>
        <span><Badge tone={tone[item.state]} tooltip={tips.tamperingState[item.state]}>{tamperingLabels[item.state]}</Badge></span>
        <span className="text-secondary">{item.state === 'NotRead' ? 'Count unknown' : String(item.observedMemberCount) + (item.observedMemberCount === 1 ? ' member' : ' members')}</span>
        <span className="text-secondary">{describeWatchedSetChangeColumn(item)}</span>
      </span>
    </summary>
    <div className="mt-3 space-y-3 rounded-lg bg-raised p-4">
      <div className="between"><code>{item.set} · {item.source}</code><p><Timestamp value={item.observedAtUtc} /></p></div>
      <p>{item.verified ? 'Verified' : 'Unverified'} on this macOS version {item.verifiedOnRange && '· Verified range ' + item.verifiedOnRange}</p>
      {item.notReadReason && <p className="text-warn">{item.notReadReason}</p>}
      {item.approvedAtUtc && <p>Approved <Timestamp value={item.approvedAtUtc} /> · {item.approvedBy} · macOS {item.approvedOnMacOsVersion ?? 'unknown'}</p>}
      {item.withNewMacOs && <p className="text-warn">macOS has changed since approval.</p>}
      {item.changes.length ? <Table caption={setNames[item.set] + ' differences'}
        headers={['Change', 'Member', 'Approved fingerprint', 'Current fingerprint']}>
        {item.changes.map(change => <tr key={change.identity}>
          <td><Badge tone={change.kind === 'Removed' ? 'alert' : 'warn'}>{change.kind}</Badge></td>
          <td><code>{change.identity}</code></td>
          <td><code>{change.approvedFingerprint ?? '—'}</code></td>
          <td><code>{change.currentFingerprint ?? '—'}</code></td>
        </tr>)}
      </Table> : item.state === 'AsApproved' ? <p className="text-sm text-secondary">Matches the approved baseline.</p>
        : item.state === 'Unverified' ? <p className="text-sm text-secondary">No member differences reported, but this reading is unverified on this macOS version.</p>
          : null}
      {item.state !== 'NotRead' && <div className="space-y-2.5 border-t border-line pt-3">
        <h4 className="text-sm font-medium">Observed members</h4>
        {item.observedMemberCount === 0 ? <p className="text-sm text-secondary">No members observed in this set.</p>
          : !activeResult ? <p role="status">Loading observed members…</p>
            : !activeResult.ok ? <RefusalBanner action={setNames[item.set] + ' members'} error={activeResult.error}
              onRetry={() => { setRetry(n => n + 1) }} />
              : (() => {
                const page = activeResult.data
                const hasDetails = page.members.some(member => member.detail !== null)
                const visibleMembers = filterWatchedMembers(page.members, query)
                return <>
                  <div className="between">
                    <div className="actions">
                      <span className="text-sm text-secondary">
                        {query.trim() ? String(visibleMembers.length) + ' of ' + String(page.members.length) + ' loaded'
                          : String(page.members.length) + (page.members.length === 1 ? ' member' : ' members')}
                      </span>
                      {page.truncated && <Badge tone="warn" tooltip={tips.security.observedMembersPartial}>Partial · {page.members.length} of {page.totalMemberCount} loaded</Badge>}
                    </div>
                    {(page.members.length > 8 || query.length > 0) && <input type="search"
                      aria-label={'Filter ' + setNames[item.set] + ' members'}
                      placeholder="Filter members" value={query} onChange={event => { setQuery(event.target.value) }} />}
                  </div>
                  {visibleMembers.length ? <div className="members-table-wrap">
                    <Table caption={setNames[item.set] + ' observed members'}
                      headers={hasDetails ? ['Member', 'Details', 'Fingerprint'] : ['Member', 'Fingerprint']}>
                      {visibleMembers.map(member => {
                        const changeKind = changeMap.get(member.identity)
                        return <tr key={member.identity}>
                          <td>
                            <span className="inline-flex flex-wrap items-center gap-2">
                              <code>{member.identity}</code>
                              {changeKind && <Badge tone="warn">{changeKind}</Badge>}
                            </span>
                          </td>
                          {hasDetails && <td className="text-secondary">{member.detail ?? '—'}</td>}
                          <td><code>{member.fingerprint}</code></td>
                        </tr>
                      })}
                    </Table>
                  </div> : <p className="text-sm text-secondary">No observed members match this filter.</p>}
                  {activeLoadMoreError && <RefusalBanner action={setNames[item.set] + ' members'} error={activeLoadMoreError}
                    onRetry={() => { loadMore(page) }} />}
                  {page.nextCursor && <Button busy={loadingMore} disabled={loadingMore}
                    tooltip={tips.security.loadMoreMembers} tooltipAlign="start"
                    onClick={() => { loadMore(page) }}>Load more members</Button>}
                </>
              })()}
      </div>}
    </div>
  </details>
}

function Tampering({ data, onRefresh }: { data: MachineTamperingDto; onRefresh: () => void }) {
  const command = approvalCommand(data)
  const anchor = data.anchorStatus
  const matched = anchor === 'Matched' && !!data.baselineAnchorDigest && data.baselineAnchorDigest === data.rootPinnedDigest
  return <>
    <div className="between">
      <div className="actions"><Badge>{data.phase}</Badge>{data.sets.length} watched sets</div>
      <p>{data.lastScanAtUtc ? <>Last scan · <Timestamp value={data.lastScanAtUtc} /></> : 'No scan recorded'}</p>
    </div>
    <Kv rows={[
      ['Root anchor', <Badge tone={matched ? 'ok' : anchor === 'Mismatch' || anchor === 'BaselineInvalid' ? 'alert' : 'warn'}>
        {anchor === 'Matched' && !matched ? 'Match unconfirmed' : anchor ?? 'Unavailable'}
      </Badge>, tips.security.rootAnchor],
      ['Seen digest', <code>{data.observedInventoryDigest ?? 'Unavailable'}</code>, tips.security.seenDigest],
    ]} />
    <details>
      <summary>Approved baseline and root anchor</summary>
      <Kv rows={[
        ['Baseline digest', <code>{data.baselineAnchorDigest ?? 'No baseline'}</code>, tips.security.baselineDigest],
        ['Root digest', <code>{data.rootPinnedDigest ?? 'Unavailable'}</code>, tips.security.rootDigest],
      ]} />
    </details>
    {data.notUnderstoodRowCount > 0 && <p className="notice tone-alert">Unreadable baseline rows · {data.notUnderstoodRowCount}</p>}
    {command && <div className="space-y-2.5 rounded-xl border border-edge bg-raised p-4">
      <div className="between">
        <h3>Approve the baseline in Terminal</h3>
        <Badge tone="warn">Local operator required</Badge>
      </div>
      <p className="text-xs">
        Review the watched sets below first. Approval runs over <code>local.sock</code> and pins the digest directly on Root so the browser cannot self-approve system changes.
      </p>
      <CliHint command="switchboard machine tampering approve" />
      <details>
        <summary className="text-xs">Or approve this exact scanned digest directly (for scripts)</summary>
        <div className="mt-2"><CliHint command={command} /></div>
      </details>
    </div>}
    {data.sets.length ? <div>{data.sets.map(item => <WatchedSetRow key={item.set} item={item}
      observedInventoryDigest={data.observedInventoryDigest} onInventoryChanged={onRefresh} />)}</div>
      : <p>No watched sets reported yet.</p>}
  </>
}

export function MacSecurityPage() {
  const { api, session } = useSession()
  return <div className="grid grid-cols-1 gap-5">
    {hasCapability(session, 'machine.posture.read') ?
      <ScanCard title="Posture" label="Scan posture" tooltip={tips.security.scanPosture} grant="machine.posture.scan"
        read={api.getMachinePosture} scan={api.scanMachinePosture}>{data => <Posture data={data} />}</ScanCard>
      : <Card title="Posture"><p>Protection readings are unavailable with this session.</p></Card>}
    {hasCapability(session, 'machine.tampering.read') ?
      <ScanCard title="Tampering & Baseline" label="Scan tampering" tooltip={tips.security.scanTampering} grant="machine.tampering.scan"
        read={api.getMachineTampering} scan={api.scanMachineTampering}>{(data, refresh) => <Tampering data={data} onRefresh={refresh} />}</ScanCard>
      : <Card title="Tampering & Baseline"><p>Watched system sets and baseline details require Administer access.</p></Card>}
  </div>
}
