import { useEffect, useState } from 'react'
import type {
  ApiFailure, ApiResult, FsmTransitionRecord, GuardState, LeakAuditResultDto, RecoveryMode, RouteSummary, RouteSurveyDto,
} from '../api.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { guardLabels, recoveryLabels } from '../lib/address.ts'
import { hasCapability } from '../lib/permissions.ts'
import { formatUtc } from '../lib/time.ts'
import { Badge, type Tone } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { Card } from '../ui/Card.tsx'
import { CliHint, commands } from '../ui/CliHint.tsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.tsx'
import { Kv } from '../ui/Kv.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import { Table } from '../ui/Table.tsx'

function useNetworkReading<T>(read: () => Promise<ApiResult<T>>, label: string) {
  const { networkTick, connection } = useSession()
  const [revision, setRevision] = useState(0)
  const [snapshot, setSnapshot] = useState<{ tick: number; result: ApiResult<T> }>()
  const tick = networkTick + revision
  useEffect(() => {
    let current = true
    void read().then(result => { if (current) setSnapshot({ tick, result }) })
    return () => { current = false }
  }, [read, tick])
  const refresh = () => { setRevision(n => n + 1) }
  const result = snapshot?.result
  const pending = snapshot?.tick !== tick
  const status = pending ? <p role="status">{snapshot ? 'Refreshing…' : 'Loading…'}</p>
    : result && !result.ok && <RefusalBanner action={label} error={result.error} onRetry={refresh} />
  return { data: result?.ok ? result.data : null, status, refresh, ready: !pending && !!result?.ok && connection === 'live', tick }
}

function LastTransition({ tick }: { tick: number }) {
  const { api } = useSession()
  const [history, setHistory] = useState<ApiResult<FsmTransitionRecord[]>>()
  useEffect(() => {
    let current = true
    void api.queryFsmTransitions('RecoveryFsm', 50, true).then(result => { if (current) setHistory(result) })
    return () => { current = false }
  }, [api, tick])
  if (!history) return 'Loading…'
  if (!history.ok) return 'History unavailable'
  const last = history.data.find(row => row.accepted && row.fromState !== row.toState)
  return last ? formatUtc(last.atUtc) : 'None in recent history'
}

function Monitor() {
  const { api, session } = useSession()
  const { data, ready, status, refresh, tick } = useNetworkReading(api.getRecoveryStatus, 'Read recovery status')
  const [confirm, setConfirm] = useState<'Auto' | 'Reset'>()
  const [busy, setBusy] = useState<RecoveryMode | 'Reset'>()
  const [failure, setFailure] = useState<ApiFailure>()
  const write = hasCapability(session, 'network.recovery.write')
  async function change(action: RecoveryMode | 'Reset') {
    if (!ready || busy || !hasCapability(session, 'network.recovery.write')) return
    setConfirm(undefined)
    setBusy(action)
    setFailure(undefined)
    const result = await (action === 'Reset' ? api.resetRecoveryCircuit() : api.setRecoveryMode(action))
    if (!result.ok) setFailure(result.error)
    refresh()
    setBusy(undefined)
  }

  return <Card title="Monitor & Diagnosis" className="[&_table]:min-w-[350px]" actions={data && <Badge>{data.phase}</Badge>}>
    {status}
    {failure && <RefusalBanner action="Change recovery" error={failure} />}
    {data && <>
      <div className="space-y-1">
        <h3>{data.healthPhase}</h3>
        {data.healthDetail && <p>{data.healthDetail}</p>}
        {data.lastFault && <p className="text-alert">Last fault · {data.lastFault}</p>}
      </div>
      {data.probes.length ? <Table caption="Consecutive probe results" headers={['Probe', 'Last result', 'Failures', 'Successes']}>
        {data.probes.map(probe => <tr key={probe.probe}>
          <td>{probe.probe}</td><td>{probe.lastOutcome ?? 'No reading'}</td>
          <td className={probe.consecutiveFailures ? 'text-warn' : ''}>{probe.consecutiveFailures}</td>
          <td>{probe.consecutiveSuccesses}</td>
        </tr>)}
      </Table> : <p>{data.mode === 'Off' ? 'Monitoring is off.' : 'No probe readings yet.'}</p>}
      <Kv rows={[
        ['Last transition', hasCapability(session, 'platform.transitions.read_summary') ? <LastTransition tick={tick} /> : 'Unavailable'],
        ['Policy updated', formatUtc(data.updatedAtUtc)],
        ['Actions in 15 min', <>{data.recentActionCount} / 3 · Level {data.escalationLevel}</>],
        ['Circuit breaker', <Badge tone={data.circuitTripped ? 'alert' : 'neutral'}>{data.circuitTripped ? 'Tripped' : 'Not tripped'}</Badge>],
      ]} />
      <div className="between">
        <h3>Recovery mode</h3>
        {write ? <div className="actions" role="group" aria-label="Recovery mode">
          {(['Off', 'Watch', 'Auto'] as const).map(mode => <Button key={mode} aria-pressed={mode === data.mode}
            variant={mode === data.mode ? 'primary' : 'secondary'} busy={busy === mode} disabled={!ready || !!busy}
            onClick={() => {
              if (mode === data.mode) return
              if (mode === 'Auto') setConfirm(mode)
              else void change(mode)
            }}>{recoveryLabels[mode]}</Button>)}
        </div> : <Badge>{recoveryLabels[data.mode]}</Badge>}
      </div>
      <p>{data.mode === 'Watch' ? 'Watch records proposed actions without taking them.' :
        data.mode === 'Auto' ? 'Auto permits recovery actions. A manual exit change pauses them for 120 seconds.' : 'Off disables monitoring.'}</p>
      {write && <Button disabled={!ready || !!busy || !data.circuitTripped} busy={busy === 'Reset'}
        onClick={() => { setConfirm('Reset') }}>Reset circuit</Button>}
      {write && confirm && <ConfirmDialog open danger title={confirm === 'Auto' ? 'Enable automatic recovery?' : 'Reset recovery circuit?'}
        confirmLabel={confirm === 'Auto' ? 'Enable Auto' : 'Reset circuit'} onClose={() => { setConfirm(undefined) }}
        busy={!ready || !!busy} onConfirm={() => { void change(confirm) }}>
        <p>{confirm === 'Auto' ? 'SwitchBoard may reload or restart the Engine automatically. Active connections may be interrupted.'
          : 'This clears the recovery action history and can allow automatic actions again. Check the last fault first.'}</p>
      </ConfirmDialog>}
    </>}
  </Card>
}

const guardMessage: Record<GuardState, [Tone, string]> = {
  Open: ['neutral', 'The guard is open. Traffic can leave directly.'],
  Activating: ['warn', 'The guard is starting. Coverage is not yet confirmed.'],
  GuardTunnelActive: ['ok', 'The guard tunnel is active for eligible traffic.'],
  HoldingOnFault: ['alert', 'The Engine faulted. The guard is holding eligible traffic.'],
  Unsealing: ['warn', 'Release is in progress. Restoration has not been confirmed.'],
  FaultedOpen: ['alert', 'The guard faulted open. Check the routes before relying on coverage.'],
  Unavailable: ['warn', 'Current guard coverage is unknown.'],
}

function Guard() {
  const { api, session } = useSession()
  const { data, status, ready, refresh } = useNetworkReading(api.getGuardStatus, 'Read guard status')
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<ApiFailure>()
  const canUnseal = hasCapability(session, 'network.guard.unseal')
  const phase = data?.supervisorReachable ? data.phase : 'Unavailable'
  const [tone, message] = Object.hasOwn(guardMessage, phase) ? guardMessage[phase] : guardMessage.Unavailable
  async function unseal() {
    if (!ready || busy || !hasCapability(session, 'network.guard.unseal')) return
    setConfirm(false)
    setBusy(true)
    setFailure(undefined)
    const result = await api.unsealGuard()
    if (!result.ok) setFailure(result.error)
    refresh()
    setBusy(false)
  }
  return <Card title="Guard Tunnel" actions={data && <Badge tone={tone}>{guardLabels[phase]}</Badge>}>
    {status}
    {failure && <RefusalBanner action="Unseal guard" error={failure} />}
    {data && <>
      <p className={'notice tone-' + tone}>{message}</p>
      <Kv rows={[
        ['Mode', data.mode], ['State', phase], ['Fault policy', data.faultPolicy],
        ...(data.faultPolicy === 'ReleaseAfterTimeout' ? [['Release after', String(data.faultReleaseTimeoutSeconds) + ' s'] as const] : []),
        ['IPv6 when disabled in Engine', data.blockIpv6WhenEngineIpv6Disabled ? 'Block' : 'Allow'],
        ['Dropped packets', data.supervisorReachable ? data.droppedPacketCount : 'Unknown'],
      ]} />
      <p>Interface-bound traffic and higher-priority VPN routes are outside the hold.</p>
      {canUnseal && <Button variant="danger" disabled={!ready} busy={busy}
        onClick={() => { setConfirm(true) }}>Unseal guard</Button>}
      {canUnseal && confirm && <ConfirmDialog open danger title="Unseal the guard?" confirmLabel="Unseal guard"
        busy={!ready || busy} onClose={() => { setConfirm(false) }} onConfirm={() => { void unseal() }}>
        <p>This releases the guard and restores network settings. Traffic may leave this Mac directly, even while the Engine is unavailable.</p>
      </ConfirmDialog>}
    </>}
    <div className="space-y-3 border-t border-line pt-4">
      <h3>Emergency unseal</h3>
      <p>Run on this Mac through <code>local.sock</code> even if the daemon is down. Direct traffic may become possible.</p>
      <CliHint command={commands.unseal} />
    </div>
  </Card>
}

function LeakAudit() {
  const { api, session } = useSession()
  const [result, setResult] = useState<ApiResult<LeakAuditResultDto>>()
  const [busy, setBusy] = useState(false)
  const detail = hasCapability(session, 'network.leak_audit.read_detail')
  async function run() {
    if (busy || !hasCapability(session, 'network.leak_audit.run_summary')) return
    setBusy(true)
    setResult(await api.runLeakAudit())
    setBusy(false)
  }
  const data = result?.ok ? result.data : null
  return <Card title="Leak Audit" actions={hasCapability(session, 'network.leak_audit.run_summary') &&
    <Button busy={busy} onClick={() => { void run() }}>{busy ? 'Checking…' : 'Run leak audit'}</Button>}>
    {!result && <p>Check the available evidence for traffic that could bypass Managed Network.</p>}
    {result && !result.ok && <RefusalBanner action="Run leak audit" error={result.error} />}
    {data && <>
      <div className="actions" role="status">
        {data.missingEvidence.length > 0 && <Badge tone="warn">Incomplete</Badge>}
        {data.findings.length > 0 ? <Badge tone="alert">{data.findings.length} {data.findings.length === 1 ? 'finding' : 'findings'}</Badge>
          : !data.missingEvidence.length && (data.clean ? <Badge tone="ok">Passed</Badge> : <Badge tone="warn">Inconclusive</Badge>)}
        <p>{formatUtc(data.evaluatedAtUtc)}</p>
      </div>
      {data.missingEvidence.length > 0 && <p className="text-warn">Missing evidence · {data.missingEvidence.join(', ')}</p>}
      {data.findings.map((finding, index) => <div className="space-y-2 border-t border-line pt-3" key={index}>
        <div className="actions"><Badge tone="warn">{finding.severity}</Badge><code>{finding.code}</code></div>
        <strong>{finding.summary}</strong>
        {detail && finding.detail && <p>{finding.detail}</p>}
      </div>)}
      {!detail && <p>Finding details require Administer access.</p>}
    </>}
  </Card>
}

function presence(value: boolean | null) {
  return value === null ? 'Unknown' : value ? 'Present' : 'Absent'
}

function Routes({ data }: { data: RouteSummary | RouteSurveyDto }) {
  const { session } = useSession()
  const [query, setQuery] = useState('')
  const [defaults, setDefaults] = useState(false)
  const search = query.trim().toLowerCase()
  const rows = data.routes?.filter(route => (!defaults || route.isDefault)
    && [route.destination, route.gateway, route.interfaceName, route.flags, route.isIpv6 ? 'IPv6' : 'IPv4']
      .some(value => value.toLowerCase().includes(search)))
  return <>
    <div className="between">
      <div className="actions"><Badge>{data.routeCount} {data.routeCount === 1 ? 'route' : 'routes'}</Badge>{data.truncated && <Badge tone="warn">Truncated</Badge>}</div>
      <p>{formatUtc(data.observedAtUtc)}</p>
    </div>
    {'primaryInterfacePresent' in data ? <>
      <Kv rows={[
        ['Primary interface', presence(data.primaryInterfacePresent)], ['IPv4 default', presence(data.hasDefaultIpv4)],
        ['IPv6 default', presence(data.hasDefaultIpv6)], ['Tunnel route', presence(data.hasTunnelRoute)],
      ]} />
      <p>The full route table requires Administer access.</p>
    </> : rows && hasCapability(session, 'network.routes.read_detail') && <>
      <div className="between">
        <p>Primary interface · <code>{data.primaryInterface ?? 'Unknown'}</code></p>
        <div className="actions">
          <label className="flex items-center gap-2"><input type="checkbox" checked={defaults}
            onChange={event => { setDefaults(event.target.checked) }} />Default only</label>
          <input type="search" aria-label="Filter routes" placeholder="Filter routes" value={query}
            onChange={event => { setQuery(event.target.value) }} />
        </div>
      </div>
      {rows.length ? <div className="max-h-112 overflow-auto [&_table]:min-w-[500px]"><Table caption="Routes on this Mac"
        headers={['Destination', 'Gateway', 'Interface', 'Flags', 'Family']}>
        {rows.map((route, i) => <tr key={i}>
          <td><code>{route.destination}</code> {route.isDefault && <Badge>Default</Badge>}</td>
          <td><code>{route.gateway}</code></td><td>{route.interfaceName}</td>
          <td><code>{route.flags}</code></td><td>{route.isIpv6 ? 'IPv6' : 'IPv4'}</td>
        </tr>)}
      </Table></div> : <p>{data.routes.length ? 'No routes match these filters.' : 'No routes reported.'}</p>}
    </>}
  </>
}

function MacRoutes() {
  const { api } = useSession()
  const { data, status } = useNetworkReading(api.getRoutes, 'Read routes')
  return <Card title="Mac Routes">{status}{data && <Routes data={data} />}</Card>
}

export function RecoveryGuardPage() {
  return <div className="grid grid-cols-1 gap-5">
    <div className="card-grid"><Monitor /><Guard /></div>
    <LeakAudit />
    <MacRoutes />
  </div>
}
