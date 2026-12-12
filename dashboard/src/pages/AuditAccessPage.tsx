import { useCallback, useEffect, useState } from 'react'
import type {
  AccessTokenDto, ApiFailure, ApiResult, AuditQueryResultDto, AuditSummary, AuditVerificationResultDto,
  ControlAuditEntryDto, FsmTransitionRecord,
} from '../api.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { actionLabels } from '../lib/address.ts'
import { hasCapability } from '../lib/permissions.ts'
import { formatUtc, relativeAge } from '../lib/time.ts'
import { Badge } from '../ui/Badge.tsx'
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

function AccessTokens({ now }: { now: number }) {
  const { api, session } = useSession()
  const { data, ready, refresh, status } = usePlatformReading(api.listAccessTokens, 'List access tokens')
  const [selected, select] = useState<string>()
  const [busy, setBusy] = useState<string>()
  const [failure, setFailure] = useState<ApiFailure>()
  const canRevoke = hasCapability(session, 'platform.tokens.revoke')
  const target = data?.find(item => item.id === selected && active(item, now))

  async function revoke(token: AccessTokenDto) {
    if (!ready || busy || !active(token, Date.now()) || !hasCapability(session, 'platform.tokens.revoke')) return
    select(undefined)
    setBusy(token.id)
    setFailure(undefined)
    const result = await api.revokeAccessToken(token.id)
    if (!result.ok) setFailure(result.error)
    refresh()
    setBusy(undefined)
  }

  return <section className="space-y-3 border-t border-line pt-4 [&_table]:min-w-[710px]">
    <h3>Access Tokens</h3>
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
        {canRevoke && <td>{active(token, now) && <Button variant="danger" busy={busy === token.id}
          disabled={!ready || !!busy} onClick={() => { select(token.id) }}>Revoke</Button>}</td>}
      </tr>)}
    </Table> : <p>No access tokens issued.</p>)}
    {canRevoke && target && <ConfirmDialog open danger title="Revoke this token?" confirmLabel="Revoke token"
      busy={!ready || !!busy} onClose={() => { select(undefined) }} onConfirm={() => { void revoke(target) }}>
      <strong>{target.label} · {target.permission}</strong>
      <code className="my-3 block">{target.id}</code>
      <p>Automation using this token will lose access. Revocation cannot be undone.</p>
    </ConfirmDialog>}
  </section>
}

// WKWebView reports a style-src-attr violation even for an empty native select under the gateway policy.
function Choices<T extends string | number>({ label, options, value, change }: {
  label: string; options: readonly T[]; value: T; change: (choice: T) => void
}) {
  return <div className="actions gap-1" role="group" aria-label={label}>
    <span className="mr-2 text-sm text-secondary">{label}</span>
    {options.map(option => <Button key={option} aria-pressed={value === option}
      variant={value === option ? 'primary' : 'ghost'} onClick={() => { change(option) }}>
      {option === '' ? 'All' : option}
    </Button>)}
  </div>
}

function SessionAccess() {
  const { session, logout } = useSession()
  const [now, setNow] = useState(Date.now)
  const [permission, setPermission] = useState('observe')
  useEffect(() => {
    const timer = window.setInterval(() => { setNow(Date.now()) }, 15_000)
    return () => { window.clearInterval(timer) }
  }, [])
  return <Card title="Session & Access" actions={<Button onClick={logout}>Sign out</Button>}>
    <div className="between">
      <div className="actions"><strong>{session.actor.identifier}</strong><Badge>{session.actor.kind}</Badge><Badge>{session.permission}</Badge></div>
      <p>Expires {formatUtc(session.expiresAtUtc)} · {relativeAge(session.expiresAtUtc, now)}</p>
    </div>
    <details>
      <summary>Session capabilities ({session.capabilities.length})</summary>
      <div className="actions mt-3">{session.capabilities.map(cap => <Badge key={cap}><code>{cap}</code></Badge>)}</div>
    </details>
    {hasCapability(session, 'platform.tokens.list') ? <AccessTokens now={now} /> :
      <p>Listing access tokens requires Administer access.</p>}
    <div className="between">
      <p>Issue tokens only in Terminal. Replace <code>LABEL</code> with a name.</p>
      <Choices label="Token permission" options={['observe', 'operate', 'administer']} value={permission} change={setPermission} />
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
    <Button disabled={pending} busy={checking} onClick={() => { void check() }}>
      {checking ? 'Checking…' : 'Check for updates'}
    </Button>}>
    {status}
    {failure && <RefusalBanner action="Check for updates" error={failure} />}
    {data && <>
      <div className="between">
        <div className="actions">
          <span>Signature</span><Badge tone={data.signatureVerified ? 'ok' : 'warn'}>{data.signatureVerified ? 'Verified' : 'Unverified'}</Badge>
          <Badge tone={data.updateEligible && data.signatureVerified ? 'ok' : 'neutral'}>{data.updateEligible ? 'Eligible' : 'Not eligible'}</Badge>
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

function Evidence({ entry }: { entry: ControlAuditEntryDto }) {
  return <details>
    <summary data-list-item>Evidence</summary>
    <div className="mt-2 min-w-48 space-y-2">
      {entry.detail && <p className="whitespace-pre-wrap">{entry.detail}</p>}
      <p>Previous digest</p><code>{entry.previousDigestHex}</code>
      <p>Entry digest</p><code>{entry.entryDigestHex}</code>
    </div>
  </details>
}

function AuditTable({ data }: { data: AuditQueryResultDto | AuditSummary }) {
  const { session } = useSession()
  const full = 'tipDigestHex' in data && hasCapability(session, 'platform.audit.read_detail')
  return <>
    <div className="actions">
      <Badge>Tip #{data.tipSequence}</Badge>
      <Badge tone={data.droppedWithinFloorCount ? 'warn' : 'neutral'}>Dropped within retention floor · {data.droppedWithinFloorCount}</Badge>
      <Badge tone={data.rootAnchorAvailable ? 'neutral' : 'warn'}>Root anchor · {data.rootAnchorAvailable
        ? full && data.rootAnchorSequence === null ? 'Missing' : 'Available' : 'Unavailable'}</Badge>
    </div>
    {full ? <details>
      <summary>Chain and retention details</summary>
      <Kv rows={[
        ['Tip digest', <code>{data.tipDigestHex}</code>], ['Root sequence', data.rootAnchorSequence],
        ['Root digest', <code>{data.rootAnchorDigestHex ?? '—'}</code>], ['Last dropped sequence', data.lastDroppedSequence],
        ['Last dropped digest', <code>{data.lastDroppedDigestHex ?? '—'}</code>],
      ]} />
    </details> : <p>Actor, exact target and entry details require Administer access.</p>}
    {data.entries.length ? <div className="max-h-120 overflow-auto [&_table]:min-w-[690px]"><Table caption="Audit entries in sequence order"
      headers={['Sequence', 'Time', 'Action', ...(full ? ['Actor', 'Target'] : ['Target category']), 'Result', ...(full ? ['Detail'] : [])]}>
      {data.entries.map(entry => <tr key={entry.sequence}>
        <td>#{entry.sequence}</td><td className="whitespace-nowrap text-secondary">{formatUtc(entry.occurredAtUtc)}</td>
        <td>{Object.hasOwn(actionLabels, entry.actionKind) ? actionLabels[entry.actionKind] : entry.actionKind}</td>
        {full && <td>{'actor' in entry ? entry.actor : '—'}</td>}
        <td>{'targetCategory' in entry ? entry.targetCategory : full ? entry.target : 'Restricted'}</td>
        <td><Badge tone={entry.succeeded ? 'ok' : 'alert'}>{entry.succeeded ? 'Succeeded' : 'Failed'}</Badge></td>
        {full && <td>{'entryDigestHex' in entry && <Evidence entry={entry} />}</td>}
      </tr>)}
    </Table></div> : <p>No retained entries in this range.</p>}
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
  const [after, setAfter] = useState(0)
  const [limit, setLimit] = useState(25)
  const read = useCallback(() => api.queryAuditLog(after, limit), [api, after, limit])
  const { data, status, pending } = usePlatformReading(read, 'Read audit trail')
  const [verification, setVerification] = useState<ApiResult<AuditVerificationResultDto>>()
  const [busy, setBusy] = useState(false)
  const last = data?.entries.at(-1)?.sequence
  async function verify() {
    if (busy || !hasCapability(session, 'platform.audit.verify')) return
    setBusy(true)
    setVerification(undefined)
    setVerification(await api.verifyAuditChain())
    setBusy(false)
  }
  return <Card title="Audit Trail" actions={hasCapability(session, 'platform.audit.verify') &&
    <Button busy={busy} onClick={() => { void verify() }}>{busy ? 'Verifying…' : 'Verify audit chain'}</Button>}>
    {verification && (verification.ok ? <Verification result={verification.data} /> :
      <RefusalBanner action="Verify audit chain" error={verification.error} />)}
    {status}
    {data && <AuditTable data={data} />}
    <div className="between">
      <Choices label="Entries per page" options={[25, 50, 100, 250, 500]} value={limit} change={setLimit} />
      <div className="actions">
        {after > 0 && <Button onClick={() => { setAfter(0) }}>First retained</Button>}
        <Button disabled={pending || !data || last === undefined || last >= data.tipSequence}
          onClick={() => { if (last !== undefined) setAfter(last) }}>Load newer</Button>
      </div>
    </div>
  </Card>
}

function Transitions() {
  const { api, session } = useSession()
  const [machine, setMachine] = useState('')
  const [machines, setMachines] = useState<string[]>([])
  const read = useCallback(async () => {
    const result = await api.queryFsmTransitions(machine || undefined, 100)
    if (result.ok) setMachines(previous => [...new Set([...previous, ...result.data.map(row => row.machineName)])].sort())
    return result
  }, [api, machine])
  const { data, status } = usePlatformReading<FsmTransitionRecord[]>(read, 'Read state transitions')
  const full = hasCapability(session, 'platform.transitions.read_detail')
  return <Card title="State Transitions">
    <Choices label="Machine" options={['', ...machines]} value={machine} change={setMachine} />
    {status}
    {data && (data.length ? <div className="max-h-112 overflow-auto [&_table]:min-w-[680px]"><Table caption="Recent state transitions"
      headers={['Time', 'Machine', 'Transition', 'Trigger', 'Result', ...(full ? ['Detail'] : [])]}>
      {data.map((row, i) => <tr key={i}>
        <td className="whitespace-nowrap text-secondary">{formatUtc(row.atUtc)}</td><td>{row.machineName}</td>
        <td>{row.fromState} → {row.toState}</td><td>{row.eventName}</td>
        <td><Badge tone={row.accepted ? 'neutral' : 'warn'}>{row.accepted ? 'Accepted' : 'Refused'}</Badge></td>
        {full && <td>{row.detail ?? '—'}</td>}
      </tr>)}
    </Table></div> : <p>No transitions recorded for this selection.</p>)}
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
