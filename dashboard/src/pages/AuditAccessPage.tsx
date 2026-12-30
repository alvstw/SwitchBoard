import { useCallback, useEffect, useState } from 'react'
import type {
  AccessTokenDto, ApiFailure, ApiResult, AuditEntrySummary, AuditQueryResultDto, AuditSummary,
  AuditVerificationResultDto, ControlAuditEntryDto, FsmTransitionRecord,
} from '../api.ts'
import {
  auditEntrySummary, filterAuditEntries, filterTransitions, knownTransitionMachines,
  latestAuditAfter, mergeTransitionMachines, nextPageSize, olderAuditAfter, pageSizeOptions,
  transitionDetailSummary, transitionMetaLabel, type AuditOutcomeFilter, type PageSizeOption,
} from '../components/auditAccessModel.ts'
import { formatShellArg } from '../components/configPresentation.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { actionLabels } from '../lib/address.ts'
import { hasCapability } from '../lib/permissions.ts'
import { formatUtc, relativeAge } from '../lib/time.ts'
import { tip, tips } from '../lib/tooltips.ts'
import { Badge, ScopeTag } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { Card } from '../ui/Card.tsx'
import { CliHint } from '../ui/CliHint.tsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.tsx'
import { Kv } from '../ui/Kv.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import { Table } from '../ui/Table.tsx'

function usePlatformReading<T>(read: () => Promise<ApiResult<T>>, label: string) {
  const { platformTick, connection } = useSession()
  const [retry, setRetry] = useState(0)
  const [snapshot, setSnapshot] = useState<{ result: ApiResult<T>; query: typeof read; tick: number }>()
  const tick = platformTick + retry
  useEffect(() => {
    let current = true
    void read().then(result => { if (current) setSnapshot({ result, query: read, tick }) })
    return () => { current = false }
  }, [read, tick])
  const refresh = () => { setRetry(n => n + 1) }
  const result = snapshot?.query === read ? snapshot.result : null
  const pending = snapshot?.tick !== tick || !result
  const status = pending ? <p role="status">{result ? 'Refreshing…' : 'Loading…'}</p>
    : !result.ok && <RefusalBanner action={label} error={result.error} onRetry={refresh} />
  return { data: result?.ok ? result.data : null, status, refresh, pending, ready: !pending && result.ok && connection === 'live' }
}

function active(token: AccessTokenDto, now: number) {
  return token.revokedAtUtc === null && (token.expiresAtUtc === null || Date.parse(token.expiresAtUtc) > now)
}

function activeNow(token: AccessTokenDto) {
  return active(token, Date.now())
}

function AccessTokens({ now }: { now: number }) {
  const { api, session } = useSession()
  const { data, ready, refresh, status } = usePlatformReading(api.listAccessTokens, 'List access tokens')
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
        <td>{token.permission}</td><td>{formatUtc(token.createdAtUtc)}</td>
        <td>{token.expiresAtUtc === null ? 'Never' : formatUtc(token.expiresAtUtc)}</td>
        <td>{token.revokedAtUtc ? <><Badge>Revoked</Badge><p>{formatUtc(token.revokedAtUtc)}</p></> :
          active(token, now) ? <Badge tone="ok">Active</Badge> : <Badge tone="warn">Expired</Badge>}</td>
        {canRevoke && <td>{active(token, now) && <Button variant="danger" immediate
          tooltip={tips.audit.revokeToken} tooltipAlign="end"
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

// WKWebView reports a style-src-attr violation even for an empty native select under the gateway policy.
function Choices<T extends string | number>({ label, options, value, change, format, subtle = false, tooltipFor, labelTooltip }: {
  label: string; options: readonly T[]; value: T; change: (choice: T) => void
  format?: (choice: T) => string; subtle?: boolean; tooltipFor?: (option: T) => string | undefined; labelTooltip?: string
}) {
  const renderLabel = (option: T) => format ? format(option) : option === '' ? 'All' : option
  if (subtle) {
    return <div className="actions gap-2">
      <span className={'text-xs text-secondary' + (labelTooltip ? ' tip-label' : '')} {...tip(labelTooltip, 'top', 'start')}>{label}</span>
      <div className="seg" role="group" aria-label={label}>
        {options.map(option => <button key={option} type="button" aria-pressed={value === option}
          {...tip(tooltipFor?.(option))}
          onClick={() => { change(option) }}>
          {renderLabel(option)}
        </button>)}
      </div>
    </div>
  }
  return <div className="actions gap-1" role="group" aria-label={label}>
    <span className={'mr-2 text-sm text-secondary' + (labelTooltip ? ' tip-label' : '')} {...tip(labelTooltip, 'top', 'start')}>{label}</span>
    {options.map(option => {
      const optionTip = tooltipFor?.(option)
      return <Button key={option} aria-pressed={value === option}
        {...(optionTip ? { tooltip: optionTip } : {})}
        variant={value === option ? 'primary' : 'ghost'} onClick={() => { change(option) }}>
        {renderLabel(option)}
      </Button>
    })}
  </div>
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
      <p>Expires {formatUtc(session.expiresAtUtc)} · {relativeAge(session.expiresAtUtc, now)}</p>
    </div>
    <details>
      <summary {...tip(tips.audit.capabilities, 'top', 'start')}>Session capabilities ({session.capabilities.length})</summary>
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
  const { api, session } = useSession()
  const { data, status, pending } = usePlatformReading(api.getUpdateStatus, 'Read update status')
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
    <Button disabled={pending} busy={checking} tooltip={tips.audit.checkUpdates} tooltipAlign="end" onClick={() => { void check() }}>
      {checking ? 'Checking…' : 'Check for updates'}
    </Button>}>
    {status}
    {failure && <RefusalBanner action="Check for updates" error={failure} />}
    {data && <>
      <div className="between">
        <div className="actions">
          <span>Signature</span>
          <Badge tone={data.signatureVerified ? 'ok' : 'warn'}
            tooltip={data.signatureVerified ? tips.audit.signatureVerified : tips.audit.signatureUnverified}>
            {data.signatureVerified ? 'Verified' : 'Unverified'}
          </Badge>
          <Badge tone={data.updateEligible && data.signatureVerified ? 'ok' : 'neutral'}
            tooltip={data.updateEligible ? tips.audit.updateEligible : tips.audit.updateNotEligible}>
            {data.updateEligible ? 'Eligible' : 'Not eligible'}
          </Badge>
        </div>
        <p>{data.lastCheckedAtUtc ? 'Last check · ' + formatUtc(data.lastCheckedAtUtc) : 'No check recorded'}</p>
      </div>
      <div className="card-grid">
        <Kv rows={[
          ['Channel', data.channel], ['Policy', data.mode], ['Feed', <code>{data.feedBaseUrl ?? 'Not configured'}</code>],
          ['Sequence', data.manifestSequence],
        ]} />
        <Kv rows={[
          ['Installed', data.currentVersion ?? 'Unknown'], ['Available', data.availableVersion ?? 'None reported'],
          ['Release channel', data.availableChannel], ['Expires', formatUtc(data.expiresAtUtc)],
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

function AuditDetail({ entry }: { entry: ControlAuditEntryDto }) {
  const summary = auditEntrySummary(entry)
  const rawDetail = entry.detail?.trim()
  return <div className="min-w-52 space-y-1">
    <p className="whitespace-pre-wrap text-ink">{summary}</p>
    <details>
      <summary data-list-item className="text-xs text-secondary">Digests</summary>
      <div className="mt-2 min-w-48 space-y-1.5">
        <p className="text-xs">Entry ID</p><code>{entry.id}</code>
        {!rawDetail && <p className="text-xs text-secondary">No stored detail for this entry.</p>}
        {rawDetail && rawDetail !== summary && <><p className="text-xs">Stored detail</p><p className="whitespace-pre-wrap">{rawDetail}</p></>}
        <p className="text-xs">Previous digest</p><code>{entry.previousDigestHex}</code>
        <p className="text-xs">Entry digest</p><code>{entry.entryDigestHex}</code>
      </div>
    </details>
  </div>
}

function AuditTable({ data, outcome, newestFirst, search }: {
  data: AuditQueryResultDto | AuditSummary
  outcome: AuditOutcomeFilter
  newestFirst: boolean
  search: string
}) {
  const { session } = useSession()
  const full = 'tipDigestHex' in data && hasCapability(session, 'platform.audit.read_detail')
  const filtered = filterAuditEntries<ControlAuditEntryDto | AuditEntrySummary>(
    data.entries,
    { outcome, query: search },
  )
  const rows = newestFirst ? [...filtered].reverse() : filtered
  return <>
    <div className="actions">
      <Badge tooltip={tips.audit.tipSequence} tooltipAlign="start">Tip #{data.tipSequence}</Badge>
      <Badge tone={data.droppedWithinFloorCount ? 'warn' : 'neutral'} tooltip={tips.audit.droppedFloor}>Dropped within retention floor · {data.droppedWithinFloorCount}</Badge>
      <Badge tone={data.rootAnchorAvailable ? 'neutral' : 'warn'} tooltip={tips.audit.rootAnchor}>Root anchor · {data.rootAnchorAvailable
        ? full && data.rootAnchorSequence === null ? 'Missing' : 'Available' : 'Unavailable'}</Badge>
      {(outcome !== 'all' || search.trim()) && <Badge>Showing {rows.length} of {data.entries.length}</Badge>}
    </div>
    {full ? <details>
      <summary>Chain and retention details</summary>
      <Kv rows={[
        ['Tip digest', <code>{data.tipDigestHex}</code>], ['Root sequence', data.rootAnchorSequence],
        ['Root digest', <code>{data.rootAnchorDigestHex ?? '—'}</code>], ['Last dropped sequence', data.lastDroppedSequence],
        ['Last dropped digest', <code>{data.lastDroppedDigestHex ?? '—'}</code>],
      ]} />
    </details> : <p>Actor, exact target and entry details require Administer access.</p>}
    {!data.entries.length ? <p>No retained entries in this range.</p>
      : !rows.length ? <p>No entries match the current filters.</p>
        : <div className="max-h-120 overflow-auto [&_table]:min-w-[780px]"><Table caption="Audit entries"
          headers={['Sequence', 'Time', 'Action', ...(full ? ['Actor', 'Target'] : ['Target category']), 'Result', ...(full ? ['Detail'] : [])]}>
          {rows.map(entry => <tr key={entry.sequence}>
            <td>#{entry.sequence}</td><td className="whitespace-nowrap text-secondary">{formatUtc(entry.occurredAtUtc)}</td>
            <td>{Object.hasOwn(actionLabels, entry.actionKind) ? actionLabels[entry.actionKind] : entry.actionKind}</td>
            {full && <td>{'actor' in entry ? entry.actor : '—'}</td>}
            <td>{'targetCategory' in entry ? entry.targetCategory : full ? entry.target : 'Restricted'}</td>
            <td><Badge tone={entry.succeeded ? 'ok' : 'alert'}>{entry.succeeded ? 'Succeeded' : 'Failed'}</Badge></td>
            {full && <td>{'entryDigestHex' in entry && <AuditDetail entry={entry} />}</td>}
          </tr>)}
        </Table></div>}
  </>
}

function Verification({ result }: { result: AuditVerificationResultDto }) {
  return <div className="space-y-2 rounded-lg bg-raised p-3" role="status">
    <div className="actions">
      <span>{result.verifiedEntryCount} {result.verifiedEntryCount === 1 ? 'entry' : 'entries'} verified · Tip #{result.tipSequence}</span>
      <Badge tone={result.chainValid ? 'ok' : 'alert'}>{result.chainValid ? 'Chain valid' : 'Chain invalid'}</Badge>
      <Badge tone={result.anchorAvailable && result.anchorMatched ? 'ok' : 'warn'}>
        {!result.anchorAvailable ? 'Root anchor unavailable' : result.anchorMatched ? 'Root anchor matched' : 'Root anchor not confirmed'}
      </Badge>
    </div>
    {result.failureDetail && <p className="text-alert">{result.failureDetail}</p>}
  </div>
}

function AuditTrail() {
  const { api, session } = useSession()
  const [after, setAfter] = useState<number | null>(null)
  const [limit, setLimit] = useState<PageSizeOption>(50)
  const [outcome, setOutcome] = useState<AuditOutcomeFilter>('all')
  const [newestFirst, setNewestFirst] = useState(true)
  const [search, setSearch] = useState('')
  const read = useCallback(async () => {
    if (after !== null) return api.queryAuditLog(after, limit)
    const initial = await api.queryAuditLog(0, 1)
    if (!initial.ok || initial.data.tipSequence === 0 || initial.data.entries.length === 0) return initial
    if (initial.data.entries.length === 1 && initial.data.entries[0]?.sequence === initial.data.tipSequence) return initial
    const firstRetained = initial.data.entries[0]?.sequence ?? 1
    const targetAfter = Math.max(firstRetained - 1, initial.data.tipSequence - limit)
    return api.queryAuditLog(targetAfter, limit)
  }, [api, after, limit])
  const { data, status, pending } = usePlatformReading(read, 'Read audit trail')
  const [verification, setVerification] = useState<ApiResult<AuditVerificationResultDto>>()
  const [busy, setBusy] = useState(false)
  const floor = data && 'lastDroppedSequence' in data && data.lastDroppedSequence !== null ? data.lastDroppedSequence : 0
  const first = data?.entries[0]?.sequence
  const last = data?.entries.at(-1)?.sequence
  const latestAfter = data ? latestAuditAfter(data.tipSequence, limit, floor === 0 ? null : floor) : 0
  const effectiveAfter = after ?? latestAfter
  const olderAfter = olderAuditAfter(first, limit, floor === 0 ? null : floor)
  async function verify() {
    if (busy || !hasCapability(session, 'platform.audit.verify')) return
    setBusy(true)
    setVerification(undefined)
    setVerification(await api.verifyAuditChain())
    setBusy(false)
  }
  return <Card title="Audit Trail" actions={hasCapability(session, 'platform.audit.verify') &&
    <Button busy={busy} tooltip={tips.audit.verifyAuditChain} tooltipAlign="end" onClick={() => { void verify() }}>{busy ? 'Verifying…' : 'Verify audit chain'}</Button>}>
    {verification && (verification.ok ? <Verification result={verification.data} /> :
      <RefusalBanner action="Verify audit chain" error={verification.error} />)}
    <div className="between">
      <div className="actions">
        <Choices label="Outcome" labelTooltip={tips.audit.outcomeFilter} options={['all', 'succeeded', 'failed'] as const} value={outcome} change={setOutcome}
          format={choice => choice === 'all' ? 'All' : choice === 'succeeded' ? 'Succeeded' : 'Failed'} />
        <Button aria-pressed={newestFirst} variant="ghost" tooltip={tips.audit.sortOrder} onClick={() => { setNewestFirst(value => !value) }}>
          {newestFirst ? 'Newest first' : 'Oldest first'}
        </Button>
      </div>
      <label className="actions gap-2">
        <span className="sr-only">Filter audit entries</span>
        <input type="search" value={search} placeholder="Search action, target, or detail"
          aria-label="Filter audit entries" onChange={event => { setSearch(event.target.value) }} />
      </label>
    </div>
    {status}
    {data && <AuditTable data={data} outcome={outcome} newestFirst={newestFirst} search={search} />}
    <div className="between border-t border-line pt-3">
      <Choices label="Entries per page" labelTooltip={tips.audit.entriesPerPage} subtle options={pageSizeOptions} value={limit} change={setLimit} />
      <div className="actions">
        {effectiveAfter > floor && <Button tooltip={tips.audit.firstRetained} onClick={() => { setAfter(floor) }}>First retained</Button>}
        <Button disabled={pending || !data || olderAfter === null || olderAfter >= effectiveAfter}
          tooltip={tips.audit.loadOlder}
          onClick={() => { if (olderAfter !== null) setAfter(olderAfter) }}>Load older</Button>
        <Button disabled={pending || !data || last === undefined || last >= data.tipSequence}
          tooltip={tips.audit.loadNewer} tooltipAlign="end"
          onClick={() => { if (last !== undefined) setAfter(last) }}>Load newer</Button>
        {data && effectiveAfter < latestAfter && <Button tooltip={tips.audit.latestEntries} tooltipAlign="end" onClick={() => { setAfter(null) }}>Latest</Button>}
      </div>
    </div>
  </Card>
}

function Transitions() {
  const { api, session } = useSession()
  const [machine, setMachine] = useState('')
  const [machines, setMachines] = useState<string[]>([...knownTransitionMachines])
  const [changesOnly, setChangesOnly] = useState(true)
  const [limit, setLimit] = useState<PageSizeOption>(50)
  const [search, setSearch] = useState('')
  const read = useCallback(async () => {
    const result = await api.queryFsmTransitions(machine || undefined, limit, changesOnly)
    if (result.ok) setMachines(previous => mergeTransitionMachines(previous, result.data))
    return result
  }, [api, machine, limit, changesOnly])
  const { data, status, pending } = usePlatformReading<FsmTransitionRecord[]>(read, 'Read state transitions')
  const full = hasCapability(session, 'platform.transitions.read_detail')
  const rows = data ? filterTransitions(data, search, full) : null
  const nextLimit = nextPageSize(limit)
  return <Card title="State Transitions">
    <Choices label="Machine" labelTooltip={tips.audit.transitionsMachine} options={['', ...machines]} value={machine} change={setMachine} />
    <div className="between">
      <Choices label="View" labelTooltip={tips.audit.transitionsView} options={['changes', 'all'] as const} value={changesOnly ? 'changes' : 'all'}
        change={choice => { setChangesOnly(choice === 'changes') }}
        format={choice => choice === 'changes' ? 'State changes' : 'All events'} />
      <label className="actions gap-2">
        <span className="sr-only">Filter state transitions</span>
        <input type="search" value={search} placeholder="Search machine, event, or detail"
          aria-label="Filter state transitions" onChange={event => { setSearch(event.target.value) }} />
      </label>
    </div>
    {!full && <p>Transition details require Administer access.</p>}
    {status}
    {data && rows && (!data.length ? <p>No transitions recorded for this selection.</p>
      : !rows.length ? <p>No transitions match the current filter.</p>
        : <div className="max-h-112 overflow-auto [&_table]:min-w-[760px]"><Table caption="Recent state transitions"
          headers={['Time', 'Machine', 'Transition', 'Trigger', 'Result', 'Detail']}>
          {rows.map((row, i) => {
            const changed = row.fromState !== row.toState
            const meta = transitionMetaLabel(row)
            return <tr key={i}>
              <td className="whitespace-nowrap text-secondary">{formatUtc(row.atUtc)}</td>
              <td>{row.machineName}</td>
              <td className={changed ? 'whitespace-nowrap font-medium text-ink' : 'whitespace-nowrap text-secondary'}>
                {row.fromState} → {row.toState}
              </td>
              <td>{row.eventName}</td>
              <td><Badge tone={!row.accepted ? 'warn' : changed ? 'ok' : 'neutral'}
                tooltip={row.accepted ? tips.audit.transitionAccepted : tips.audit.transitionRefused}>
                {row.accepted ? 'Accepted' : 'Refused'}
              </Badge></td>
              <td>
                <div className="space-y-0.5">
                  <p className={full ? 'whitespace-pre-wrap text-ink' : 'text-secondary'}>{transitionDetailSummary(row, full)}</p>
                  {meta && <p className="text-xs text-secondary">{meta}</p>}
                </div>
              </td>
            </tr>
          })}
        </Table></div>)}
    <div className="between border-t border-line pt-3">
      <Choices label="Entries per page" labelTooltip={tips.audit.entriesPerPage} subtle options={pageSizeOptions} value={limit} change={setLimit} />
      <div className="actions">
        <Button disabled={pending || !data || data.length < limit || nextLimit === null}
          tooltip={tips.audit.loadMoreTransitions} tooltipAlign="end"
          onClick={() => { if (nextLimit !== null) setLimit(nextLimit) }}>Load more</Button>
      </div>
    </div>
  </Card>
}

export function AuditAccessPage() {
  const { session } = useSession()
  return <div className="grid grid-cols-1 gap-5">
    <SessionAccess />
    {hasCapability(session, 'platform.update.read') && <ReleaseUpdates />}
    {hasCapability(session, 'platform.audit.read_summary') && <AuditTrail />}
    {hasCapability(session, 'platform.transitions.read_summary') && <Transitions />}
  </div>
}
