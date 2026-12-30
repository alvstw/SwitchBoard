import { useMemo, useState } from 'react'
import type {
  ApiFailure, ApiResult, ConfigSnapshot, GlobalRoutingStateDto, NetworkStatusDto, ProxyGroupSummaryDto,
} from '../api.ts'
import { parseSnapshot } from '../components/configEditorSchema.ts'
import {
  computeActiveRoutingScope, formatLatencyLabel, formatSelectGlobalCommand, getEngineStartState, getOverviewTrafficLabel,
} from '../components/configPresentation.ts'
import { ProxyGroupsPanel, useLiveRoutingControls } from '../components/ProxyGroupsPanel.tsx'
import { RoutingMap, useReading } from '../components/RoutingMap.tsx'
import { useSession } from '../frame/SessionContext.tsx'
import { engineLabels, guardLabels, recoveryLabels } from '../lib/address.ts'
import { hasCapability } from '../lib/permissions.ts'
import { tip, tips } from '../lib/tooltips.ts'
import { Badge, ScopeTag } from '../ui/Badge.tsx'
import { Button, ImmediateIcon } from '../ui/Button.tsx'
import { Card } from '../ui/Card.tsx'
import { CliHint } from '../ui/CliHint.tsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import type { PageProps } from './types.ts'

type Action = 'Start' | 'Stop' | 'Reload' | 'Restart'

function EngineRuntimeHeader({
  status, disabled, refresh, onOpenConfig,
}: {
  status: NetworkStatusDto
  disabled: boolean
  refresh: () => void
  onOpenConfig: () => void
}) {
  const { api, session } = useSession()
  const [confirm, setConfirm] = useState<Action>()
  const [busy, setBusy] = useState<Action>()
  const [result, setResult] = useState<ApiResult<undefined>>()
  const canControl = hasCapability(session, 'network.engine.control')
  const hasActiveConfig = status.activeRevision > 0
  const startState = getEngineStartState(status)
  const canStart = startState.canStart
  const running = status.enginePhase === 'Running'

  const commands = { Start: api.startEngine, Stop: api.stopEngine, Reload: api.reloadEngine, Restart: api.restartEngine }
  async function run(action: Action) {
    if (busy || disabled || !canControl) return
    if (action === 'Start' && !canStart) return
    if (action !== 'Start' && !status.supervisorReachable) return
    setBusy(action)
    setConfirm(undefined)
    setResult(undefined)
    setResult(await commands[action]())
    setBusy(undefined)
    refresh()
  }

  return <div className="space-y-2.5 w-full">
    <div className="between">
      <div className="actions">
        <h2 className="text-base font-semibold tracking-tight">Engine</h2>
        <Badge tone={running ? 'ok' : hasActiveConfig ? 'warn' : 'neutral'}>
          <span className="status-dot" />
          {engineLabels[status.enginePhase]}
        </Badge>
        {hasActiveConfig && <ScopeTag kind="live">Applies immediately</ScopeTag>}
        <small className="text-xs">
          {guardLabels[status.guardPhase]} · Health {status.healthPhase} · Rev {status.activeRevision || '—'}
        </small>
      </div>
      <div className="actions">
        {canControl && !running && (hasActiveConfig || !status.supervisorReachable) && <Button
          variant="primary"
          immediate
          disabled={disabled || !!busy || !canStart}
          busy={busy === 'Start'}
          tooltip={startState.reason ?? tips.engine.start}
          tooltipAlign="end"
          onClick={() => { setConfirm('Start') }}>
          Start
        </Button>}
        {canControl && running && <>
          <Button immediate disabled={disabled || !!busy || !status.supervisorReachable} busy={busy === 'Reload'}
            tooltip={tips.engine.reload}
            variant="secondary" onClick={() => { setConfirm('Reload') }}>Reload</Button>
          <Button immediate disabled={disabled || !!busy || !status.supervisorReachable} busy={busy === 'Restart'}
            tooltip={tips.engine.restart}
            variant="caution" onClick={() => { setConfirm('Restart') }}>Restart</Button>
          <Button immediate disabled={disabled || !!busy || !status.supervisorReachable} busy={busy === 'Stop'}
            tooltip={tips.engine.stop} tooltipAlign="end"
            variant="danger" onClick={() => { setConfirm('Stop') }}>Stop</Button>
        </>}
        {canControl && <span className="action-divider" aria-hidden="true" />}
        <Button variant="ghost" tooltip={tips.engine.refresh} tooltipAlign="end" onClick={refresh}>Refresh</Button>
      </div>
    </div>
    {!running && !hasActiveConfig && status.supervisorReachable &&
      <p className="text-xs">
        {hasCapability(session, 'network.config.write')
          ? <>No active configuration yet. <button type="button" className="underline text-ink" onClick={onOpenConfig}>Build or import Revision 1 on Routing</button> to start the engine.</>
          : 'No active configuration yet.'}
      </p>}
    {result && !result.ok && <RefusalBanner action="Engine control" error={result.error} />}
    {confirm && <ConfirmDialog open immediate title={confirm + ' Engine?'} confirmLabel={confirm + ' Engine'}
      tone={confirm === 'Stop' ? 'danger' : confirm === 'Restart' ? 'caution' : 'primary'} busy={disabled}
      onConfirm={() => { void run(confirm) }} onClose={() => { setConfirm(undefined) }}>
      <p>{confirm === 'Start'
        ? `Starts the engine immediately using active revision ${String(status.activeRevision || '—')}.`
        : confirm === 'Reload'
          ? `Reloads active revision ${String(status.activeRevision || '—')} immediately. Routing changes take effect without stopping the engine process.`
          : confirm === 'Restart'
            ? 'Restarts the engine process immediately. Active connections may be interrupted. Check Guard coverage before continuing.'
            : 'Stops the engine process immediately. Traffic may be held or leave directly depending on Guard mode. Check Guard coverage before continuing.'}</p>
      <CliHint command={'switchboard network engine ' + confirm.toLowerCase()} />
    </ConfirmDialog>}
  </div>
}

function latencyTone(ms: number | 'error' | undefined): string {
  if (ms === undefined) return ''
  if (ms === 'error') return 'lat-slow'
  if (ms < 60) return 'lat-fast'
  if (ms < 120) return 'lat-mid'
  return 'lat-slow'
}

function GlobalRoutingCard({
  globalRouting,
  configuredFallback,
  liveGroups,
  config,
  latencies,
  engineRunning,
  disabled,
  onRefreshLive,
  onOpenConfig,
}: {
  globalRouting: GlobalRoutingStateDto | null
  configuredFallback: string | null
  liveGroups: readonly ProxyGroupSummaryDto[]
  config: ConfigSnapshot | null
  latencies: Readonly<Record<string, number | 'error'>>
  engineRunning: boolean
  disabled: boolean
  onRefreshLive: () => void
  onOpenConfig: () => void
}) {
  const { api, session, connection } = useSession()
  const [pendingTarget, setPendingTarget] = useState<string | null>(null)
  const [busyTarget, setBusyTarget] = useState<string | null>(null)
  const [switchStatus, setSwitchStatus] = useState<string | null>(null)
  const [switchError, setSwitchError] = useState<ApiFailure | null>(null)

  const canSelect = hasCapability(session, 'network.routing.select')
  const locked = disabled || connection !== 'live' || !engineRunning || !canSelect

  const selectedTarget = globalRouting?.selectedTarget ?? null
  const configuredTarget = globalRouting?.configuredTarget ?? configuredFallback
  const candidates = globalRouting?.candidates ?? []
  const groupNames = useMemo(() => new Set(liveGroups.map(g => g.name).concat(config?.proxyGroups.map(g => g.name) ?? [])), [liveGroups, config])
  const exitsByName = useMemo(() => new Map((config?.exits ?? []).map(x => [x.name, x])), [config])
  const groupCandidates = candidates.filter(name => groupNames.has(name))
  const proxyCandidates = candidates.filter(name => !groupNames.has(name))

  const chainParts = globalRouting
    ? [...globalRouting.groupChain, ...(globalRouting.resolvedExit ? [globalRouting.resolvedExit] : [])]
    : []
  const pathText = chainParts.length > 0
    ? `Global → ${chainParts.join(' → ')}`
    : selectedTarget ? `Global → ${selectedTarget}` : configuredTarget ? `Configured: ${configuredTarget}` : 'Unresolved'

  async function confirmSwitch(target: string) {
    if (locked || busyTarget || target === selectedTarget) return
    setPendingTarget(null)
    setBusyTarget(target)
    setSwitchError(null)
    setSwitchStatus(null)
    const response = await api.selectGlobalTarget(target)
    setBusyTarget(null)
    if (response.ok) {
      setSwitchStatus(`${response.data.selectedTarget}${response.data.resolvedExit && response.data.resolvedExit !== response.data.selectedTarget ? ` → ${response.data.resolvedExit}` : ''}`)
    } else {
      setSwitchError(response.error)
    }
    onRefreshLive()
  }

  function renderTile(name: string, subtitle: string, showLatency: boolean) {
    const active = selectedTarget === name
    const busy = busyTarget === name
    const canSwitchThis = !locked && !active && !busyTarget
    const ms = showLatency ? latencies[name] : undefined
    return <button key={name} type="button" data-list-item
      {...(canSwitchThis ? { 'data-immediate': 'true' } : {})}
      className={'exit-tile' + (active ? ' exit-tile-active' : '')}
      disabled={!canSwitchThis}
      aria-pressed={active}
      onClick={() => { if (canSwitchThis) setPendingTarget(name) }}>
      <span className="min-w-0 flex-1 text-left">
        <span className="block truncate text-xs font-semibold text-ink" title={name}>{active ? '● ' : ''}{name}</span>
        <span className="block truncate font-mono text-[11px] text-secondary" title={subtitle}>{subtitle}</span>
      </span>
      <span className="flex shrink-0 items-center gap-1.5">
        {ms !== undefined && <span className={'lat-pill ' + latencyTone(ms)} {...tip(tips.groups.latencyPill, 'top', 'end')}>{formatLatencyLabel(ms)}</span>}
        {busy ? <Badge>…</Badge>
          : active ? <span className="shrink-0 text-[11px] font-medium text-ok" {...tip(tips.groups.activeMember, 'top', 'end')}>Active</span>
            : canSwitchThis ? <span className="exit-switch-pill" {...tip(tips.engine.globalSwitch, 'top', 'end')}><ImmediateIcon size={10} />Switch</span>
              : null}
      </span>
    </button>
  }

  return <section className="card card-live rail-card space-y-3" aria-label="Global routing">
    <div className="between">
      <div className="actions">
        <h2 className="text-sm font-semibold tracking-tight" {...tip(tips.engine.globalRouting, 'top', 'start')}>Global Routing</h2>
        <Badge tone={globalRouting?.resolutionStatus === 'Resolved' ? 'ok' : 'warn'}>{pathText}</Badge>
        {engineRunning
          ? <ScopeTag kind="live" tooltip={tips.scope.liveSwitch}>Live switch · Applies immediately</ScopeTag>
          : <Badge>Engine stopped</Badge>}
      </div>
      <div className="actions">
        <small className="text-xs">
          Default: <strong>{configuredTarget ?? 'Unset'}</strong>
        </small>
        <Button variant="ghost" tooltip={tips.engine.openConfig} tooltipAlign="end" onClick={onOpenConfig}>Change default →</Button>
      </div>
    </div>

    {selectedTarget && configuredTarget && selectedTarget !== configuredTarget &&
      <div className="notice tone-warn text-xs">
        <span>Live selection (<strong>{selectedTarget}</strong>) differs from configured default (<strong>{configuredTarget}</strong>).</span>
      </div>}
    {!configuredTarget && globalRouting &&
      <div className="notice tone-warn text-xs">
        <span>No default Global target is configured{selectedTarget ? <> (live selection: <strong>{selectedTarget}</strong>)</> : ''}. Set a Global target on Routing and apply, or switch live below.</span>
      </div>}
    {!engineRunning && <p className="text-xs">Start the engine to switch the active Global target live.</p>}
    {switchStatus && <div role="status" className="notice tone-ok text-xs">
      <span>Live switched · Global → {switchStatus}</span>
      <Button variant="ghost" aria-label="Dismiss Global switch notice" onClick={() => { setSwitchStatus(null) }}>×</Button>
    </div>}
    {switchError && <RefusalBanner action="Switch Global target" error={switchError} />}

    {!globalRouting ? <p className="text-xs">Loading Global routing candidates…</p>
      : !candidates.length ? <p className="text-xs">No proxy groups or proxies configured. Add one on Routing to route Global traffic.</p>
      : <div className="space-y-2.5">
      {groupCandidates.length > 0 && <div className="space-y-1.5">
        <small className="block text-[11px] uppercase tracking-wide">Proxy groups ({groupCandidates.length})</small>
        <div className="exit-grid">
          {groupCandidates.map(name => {
            const group = liveGroups.find(g => g.name === name)
            return renderTile(name, group ? `${group.kind} → ${group.resolvedExit ?? (group.selectedProxy || 'Unresolved')}` : 'Proxy group', false)
          })}
        </div>
      </div>}
      {proxyCandidates.length > 0 && <div className="space-y-1.5">
        <small className="block text-[11px] uppercase tracking-wide">Proxies ({proxyCandidates.length})</small>
        <div className="exit-grid">
          {proxyCandidates.map(name => {
            const exit = exitsByName.get(name)
            return renderTile(name, exit ? `${exit.server}:${String(exit.port)}` : 'Configured proxy', true)
          })}
        </div>
      </div>}
    </div>}

    {pendingTarget && <ConfirmDialog open immediate busy={locked || !!busyTarget} title="Switch Global target?" confirmLabel="Switch Global"
      onClose={() => { setPendingTarget(null) }}
      onConfirm={() => { void confirmSwitch(pendingTarget) }}>
      <div className="space-y-2.5">
        <p>Global · {selectedTarget ?? configuredTarget ?? 'Unresolved'} → <strong>{pendingTarget}</strong>. All traffic routes through this target immediately and automatic recovery pauses for 120 s.</p>
        <CliHint command={formatSelectGlobalCommand(pendingTarget)} />
      </div>
    </ConfirmDialog>}
  </section>
}

export function EnginePage({ navigate }: PageProps) {
  const { api, session, networkTick, routingTick, configTick, connection } = useSession()
  const canReadSummary = hasCapability(session, 'network.config.read_summary')
  const canReadDetail = hasCapability(session, 'network.config.read_detail')
  const canWriteConfig = hasCapability(session, 'network.config.write')

  const network = useReading(api.getNetworkStatus, networkTick, 'Engine')
  const groups = useReading(api.listProxyGroups, routingTick, 'live proxy groups')
  const configSummary = useReading(api.getNetworkConfig, configTick, 'configuration', canReadSummary)

  const status = network.data
  const cfg = configSummary.data
  const activeRevision = status?.activeRevision ?? cfg?.activeRevision ?? 0
  const hasActiveConfig = activeRevision > 0
  const routingMap = useReading(api.getRoutingMap, routingTick, 'active rules', hasActiveConfig)

  const [latencies, setLatencies] = useState<Record<string, number | 'error'>>({})
  const liveGroups = useMemo(() => groups.data ?? [], [groups.data])
  const refreshLive = () => {
    network.refresh()
    groups.refresh()
    configSummary.refresh()
    if (hasActiveConfig) routingMap.refresh()
  }
  const controls = useLiveRoutingControls({
    liveGroups,
    latencies,
    onLatenciesChange: setLatencies,
    onRefreshLive: refreshLive,
    disabled: connection !== 'live' || !groups.fresh,
  })

  const activeSnapshot = useMemo(
    () => canReadDetail ? parseSnapshot(cfg?.canonicalSnapshotJson ?? null) : null,
    [canReadDetail, cfg?.canonicalSnapshotJson],
  )

  const trafficMode = status?.trafficMode ?? cfg?.trafficMode
  const liveGlobalTarget = routingMap.data?.globalRouting?.selectedTarget ?? null
  const routingMode = cfg?.routingMode === 'Global'
    ? `Global → ${liveGlobalTarget ?? cfg.globalTarget ?? 'Unset'}`
    : (cfg?.routingMode ?? '—')
  const engineScope = useMemo(() => {
    const mode = cfg?.routingMode === 'Global' ? 'Global' : cfg?.routingMode === 'Direct' ? 'Direct' : 'Rule'
    const target = mode === 'Global'
      ? (routingMap.data?.globalRouting?.selectedTarget ?? routingMap.data?.globalRouting?.configuredTarget ?? cfg?.globalTarget ?? null)
      : null
    const groupList = liveGroups.length > 0
      ? liveGroups.map(g => ({ name: g.name, members: g.candidates }))
      : (activeSnapshot?.proxyGroups.map(g => ({ name: g.name, members: g.proxies })) ?? [])
    const groupNameSet = new Set(groupList.map(g => g.name))
    const proxyNames = activeSnapshot
      ? activeSnapshot.exits.map(x => x.name)
      : (routingMap.data?.globalRouting?.candidates ?? []).filter(name => !groupNameSet.has(name))
    return computeActiveRoutingScope({ mode, target, groups: groupList, proxyNames })
  }, [cfg?.routingMode, cfg?.globalTarget, routingMap.data?.globalRouting, liveGroups, activeSnapshot])
  const port = cfg && cfg.activeRevision === activeRevision ? cfg.proxyPort : null
  const inventoryText = (() => {
    if (!hasActiveConfig) return 'Not configured'
    if (!cfg) return 'Inventory unavailable'
    const parts = [
      `${String(cfg.exitCount)} ${cfg.exitCount === 1 ? 'proxy' : 'proxies'}`,
      `${String(cfg.proxyGroupCount)} ${cfg.proxyGroupCount === 1 ? 'group' : 'groups'}`,
      `${String(cfg.ruleCount)} ${cfg.ruleCount === 1 ? 'rule' : 'rules'}`,
    ]
    if (cfg.proxyProviderCount > 0) {
      parts.push(`${String(cfg.proxyProviderCount)} proxy ${cfg.proxyProviderCount === 1 ? 'provider' : 'providers'}`)
    }
    if (cfg.ruleProviderCount > 0) {
      parts.push(`${String(cfg.ruleProviderCount)} rule ${cfg.ruleProviderCount === 1 ? 'provider' : 'providers'}`)
    }
    return parts.join(' · ')
  })()

  return <div className="space-y-4">
    {network.notice}{groups.notice}{configSummary.notice}

    {status && <section className="engine-scope-card" aria-label="Engine status and controls">
      <div className="engine-scope-runtime">
        <EngineRuntimeHeader
          status={status}
          disabled={connection !== 'live' || !network.fresh}
          refresh={refreshLive}
          onOpenConfig={() => { navigate('routing') }}
        />
      </div>

      <div className="engine-scope-policy">
        <div className="policy-band-head">
          <div className="actions">
            <span className="text-xs font-semibold uppercase tracking-wide text-secondary">Engine state</span>
            <Badge>Rev {activeRevision || '—'}</Badge>
            {cfg?.routingMode === 'Global' && <Badge tone="warn">Global → {liveGlobalTarget ?? cfg.globalTarget ?? 'Unset'}</Badge>}
            {cfg?.routingMode === 'Direct' && <Badge tone="warn">Direct mode</Badge>}
            {status.faultKind !== 'None' && <Badge tone="alert" tooltip={tips.engine.circuitTripped}>Fault · {status.faultKind}</Badge>}
            {status.circuitTripped && <Badge tone="alert" tooltip={tips.engine.circuitTripped}>Circuit tripped</Badge>}
            {!status.supervisorReachable && <Badge tone="warn" tooltip={tips.engine.supervisorUnreachable}>Supervisor unreachable</Badge>}
          </div>
          <div className="actions">
            <Button variant="ghost" tooltip={tips.engine.openRecovery} onClick={() => { navigate('recovery') }}>Recovery &amp; Guard →</Button>
            <Button variant="ghost" tooltip={tips.engine.openConfig} tooltipAlign="end" onClick={() => { navigate('routing') }}>
              {hasActiveConfig ? 'Edit routing →' : 'Set up routing →'}
            </Button>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3 lg:grid-cols-3">
          <div className="policy-tile" {...tip(tips.engineState.process, 'top', 'start')}>
            <strong className="text-xs uppercase tracking-wide text-secondary">Engine Process</strong>
            <span className="text-sm font-semibold text-ink">{engineLabels[status.enginePhase]}</span>
            <small className="text-xs">
              PID {status.enginePid ?? '—'} · Gen {status.engineGeneration}
            </small>
            <small className="text-xs">
              {status.engineVersion ?? 'Version unavailable'} · {status.supervisorReachable ? 'Supervisor reachable' : 'Supervisor unreachable'}
            </small>
          </div>

          <div className="policy-tile" {...tip(tips.engineState.revision)}>
            <strong className="text-xs uppercase tracking-wide text-secondary">Revision &amp; Inventory</strong>
            <span className="text-sm font-semibold text-ink">
              Rev {activeRevision || '—'} · {status.revisionPhase}
            </span>
            <small className="text-xs">
              Previous good: {status.previousGoodRevision > 0 ? `Rev ${String(status.previousGoodRevision)}` : 'None'}
            </small>
            <small className="text-xs">{inventoryText}</small>
          </div>

          <div className="policy-tile" {...tip(tips.engineState.traffic, 'top', 'end')}>
            <strong className="text-xs uppercase tracking-wide text-secondary">Traffic &amp; Mode</strong>
            <span className="text-sm font-semibold text-ink">
              {getOverviewTrafficLabel(trafficMode ?? null, activeRevision)} · {routingMode}
            </span>
            <small className="text-xs">
              Stack {cfg?.tunnelStack ?? '—'} · DNS {cfg?.dnsResolutionMode ?? '—'}
            </small>
            <small className="text-xs">
              {port == null ? 'Port unavailable' : port > 0 ? `Proxy port ${String(port)}` : 'Proxy port disabled'}
            </small>
          </div>

          <div className="policy-tile" {...tip(tips.engineState.guard, 'top', 'start')}>
            <strong className="text-xs uppercase tracking-wide text-secondary">Leak Guard</strong>
            <span className="text-sm font-semibold text-ink">
              {status.guardMode === 'GuardTunnel' ? 'Protected' : status.guardMode === 'Off' ? 'Off' : '—'}
            </span>
            <small className="text-xs">{guardLabels[status.guardPhase]}</small>
            <small className="text-xs">
              {cfg?.guardFaultPolicy ?? '—'} · {String(status.droppedPacketCount)} dropped{cfg?.blockIpv6WhenEngineIpv6Disabled ? ' · IPv6 blocked' : ''}
            </small>
          </div>

          <div className="policy-tile" {...tip(tips.engineState.health)}>
            <strong className="text-xs uppercase tracking-wide text-secondary">Health &amp; Faults</strong>
            <span className="text-sm font-semibold text-ink">{status.healthPhase}</span>
            <small className="text-xs">Fault: {status.faultKind}</small>
            <small className="text-xs">
              {status.circuitTripped ? 'Recovery circuit tripped' : 'Circuit normal'}
            </small>
          </div>

          <div className="policy-tile" {...tip(tips.engineState.recovery, 'top', 'end')}>
            <strong className="text-xs uppercase tracking-wide text-secondary">Recovery Monitor</strong>
            <span className="text-sm font-semibold text-ink">{recoveryLabels[status.recoveryMode]}</span>
            <small className="text-xs">Phase: {status.recoveryPhase}</small>
            <small className="text-xs">
              {cfg?.faultReleaseTimeoutSeconds != null
                ? `Release timeout ${String(cfg.faultReleaseTimeoutSeconds)}s`
                : 'Read-only status'}
            </small>
          </div>
        </div>

        {!hasActiveConfig && <div className="between gap-3 pt-1">
          <p className="text-xs">No active configuration applied yet. Build or import Revision 1 on Routing to start the engine.</p>
          {canWriteConfig && <Button variant="primary" onClick={() => { navigate('routing') }}>Configure Revision 1 →</Button>}
        </div>}

        {cfg && cfg.warnings.length > 0 && <div className="space-y-1 pt-1">
          {cfg.warnings.map((warning, i) => <p key={i} className="text-xs text-warn">{warning}</p>)}
        </div>}
      </div>
    </section>}

    {status && cfg?.routingMode === 'Global' && <GlobalRoutingCard
      globalRouting={routingMap.data?.globalRouting ?? null}
      configuredFallback={cfg.globalTarget ?? null}
      liveGroups={liveGroups}
      config={activeSnapshot}
      latencies={latencies}
      engineRunning={status.enginePhase === 'Running'}
      disabled={connection !== 'live' || !routingMap.fresh}
      onRefreshLive={refreshLive}
      onOpenConfig={() => { navigate('routing') }}
    />}

    {(status || liveGroups.length > 0) && <ProxyGroupsPanel
      config={activeSnapshot}
      revision={activeRevision}
      liveGroups={liveGroups}
      controls={controls}
      latencies={latencies}
      routingScope={engineScope}
      onOpenConfig={() => { navigate('routing') }}
    />}

    {hasActiveConfig ? <>
      {routingMap.notice}
      {routingMap.data && <RoutingMap
        key={routingMap.data.snapshotId}
        snapshot={routingMap.data}
        refresh={refreshLive}
        disabled={!routingMap.fresh}
        initialView="list"
        readOnly
        onOpenConfig={() => { navigate('routing') }}
      />}
    </> : status && <Card title="Active rules" actions={<Button variant="ghost" onClick={() => { navigate('routing') }}>Set up routing →</Button>}>
      <p className="text-xs">No active rules yet. Build or import Revision 1 on Routing to inspect active routing rules.</p>
    </Card>}
  </div>
}
