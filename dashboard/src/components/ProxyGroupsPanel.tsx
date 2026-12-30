import { useEffect, useMemo, useRef, useState, type Dispatch, type SetStateAction } from 'react'
import type {
  ApiFailure, ConfigSnapshot, ExitFields, ProxyGroupSummaryDto, SecretChangeDto,
} from '../api.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { hasCapability } from '../lib/permissions.ts'
import { tip, tips } from '../lib/tooltips.ts'
import { Badge, ScopeTag } from '../ui/Badge.tsx'
import { Button, ImmediateIcon } from '../ui/Button.tsx'
import { CliHint } from '../ui/CliHint.tsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import {
  buildProxyGroupPanelEntries, collectPingableExitNames, filterGroupCandidates, formatLatencyLabel,
  formatSelectProxyCommand, getLiveRailEmptyMessages, groupCandidatesForLiveGroup, renderReadableYaml,
  type ActiveRoutingScope, type ProxyGroupDraftStatus, type ProxyGroupPanelEntry,
} from './configPresentation.ts'

const DEFAULT_PROBE_URL = 'https://www.gstatic.com/generate_204'

function latencyTone(ms: number | 'error' | undefined): string {
  if (ms === undefined) return ''
  if (ms === 'error') return 'lat-slow'
  if (ms < 60) return 'lat-fast'
  if (ms < 120) return 'lat-mid'
  return 'lat-slow'
}

function draftStatusBadge(status: ProxyGroupDraftStatus) {
  switch (status) {
    case 'draft-only': return <Badge tone="warn">Draft</Badge>
    case 'modified': return <Badge tone="warn">Edited</Badge>
    case 'removed': return <Badge tone="alert">Removing</Badge>
    case 'clean':
    case 'stopped':
      return null
  }
}

function entryMicroHint(entry: ProxyGroupPanelEntry): string {
  if (entry.source === 'configured') {
    return entry.draftStatus === 'draft-only'
      ? 'Unsaved · apply below to activate'
      : 'Engine stopped · click to inspect'
  }
  if (entry.switchable) return 'Click to switch proxy'
  if (entry.live.kind === 'Select') return 'Single member · add more on Routing'
  return 'Automatic · click to inspect'
}

function entryDetailText(entry: ProxyGroupPanelEntry, canSelect: boolean): string {
  if (entry.source === 'configured') {
    return entry.draftStatus === 'draft-only'
      ? 'Unsaved draft group · apply below to activate in the engine'
      : 'Configured group · start the engine to inspect live state'
  }
  if (entry.live.kind === 'Select') {
    if (!canSelect) return 'Read-only'
    if (entry.live.candidates.length <= 1) return 'Single member · edit this group on Routing to add more proxies'
    return 'Select a proxy to switch live (asks confirmation)'
  }
  return `Automatic (${entry.live.kind}) · engine picks the active proxy`
}

function filterPanelEntries(
  entries: readonly ProxyGroupPanelEntry[],
  query: string,
  exitsByName: ReadonlyMap<string, ExitFields>,
): { entry: ProxyGroupPanelEntry; candidates: readonly string[] }[] {
  const q = query.trim().toLowerCase()
  const results: { entry: ProxyGroupPanelEntry; candidates: readonly string[] }[] = []
  for (const entry of entries) {
    const allCandidates = entry.source === 'live' ? entry.live.candidates : entry.configured.proxies
    if (!q) {
      results.push({ entry, candidates: allCandidates })
      continue
    }
    const activeExit = entry.source === 'live' ? (entry.live.resolvedExit ?? entry.live.selectedProxy) : ''
    const headerMatches = entry.name.toLowerCase().includes(q)
      || entry.kind.toLowerCase().includes(q)
      || activeExit.toLowerCase().includes(q)
    if (headerMatches) {
      results.push({ entry, candidates: allCandidates })
      continue
    }
    const matchingCandidates = filterGroupCandidates(allCandidates, q, exitsByName)
    if (matchingCandidates.length > 0) {
      results.push({ entry, candidates: matchingCandidates })
    }
  }
  return results
}

export function useLiveRoutingControls({
  liveGroups, onLatenciesChange, onRefreshLive, disabled,
}: {
  liveGroups: readonly ProxyGroupSummaryDto[]
  latencies: Readonly<Record<string, number | 'error'>>
  onLatenciesChange: Dispatch<SetStateAction<Record<string, number | 'error'>>>
  onRefreshLive: () => void
  disabled: boolean
}) {
  const { api, session, connection } = useSession()
  const [switchingKey, setSwitchingKey] = useState<string | null>(null)
  const [switchStatus, setSwitchStatus] = useState<string | null>(null)
  const [switchError, setSwitchError] = useState<ApiFailure | null>(null)
  const [pingingScope, setPingingScope] = useState<string | null>(null)
  const mountedRef = useRef(true)

  useEffect(() => {
    mountedRef.current = true
    return () => { mountedRef.current = false }
  }, [])

  const canSelect = hasCapability(session, 'network.routing.select')
  const canDelay = hasCapability(session, 'network.routing.delay')
  const locked = disabled || connection !== 'live'

  const allGroupNames = useMemo(() => new Set(liveGroups.map(g => g.name)), [liveGroups])
  const allPingableExits = useMemo(
    () => collectPingableExitNames(liveGroups.flatMap(g => g.candidates), allGroupNames),
    [liveGroups, allGroupNames],
  )

  async function selectLiveMember(group: ProxyGroupSummaryDto, member: string) {
    if (locked || !canSelect || group.kind !== 'Select' || member === group.selectedProxy || switchingKey) return
    setSwitchingKey(group.id + ':' + member)
    setSwitchError(null)
    setSwitchStatus(null)
    const response = await api.selectProxy(group.name, member)
    if (!mountedRef.current) return
    setSwitchingKey(null)
    if (response.ok) {
      setSwitchStatus(`${group.name} → ${response.data.selectedProxy}`)
      onRefreshLive()
    } else {
      setSwitchError(response.error)
    }
  }

  async function pingNames(scope: string, names: readonly string[]) {
    if (locked || !canDelay || pingingScope || !names.length) return
    setPingingScope(scope)
    const results: (readonly [string, number | 'error'])[] = []
    let cursor = 0
    const workerCount = Math.min(4, names.length)
    await Promise.all(Array.from({ length: workerCount }, async () => {
      while (cursor < names.length) {
        const index = cursor++
        const name = names[index]
        if (!name) continue
        const res = await api.testExitDelay(name, DEFAULT_PROBE_URL, 5000)
        results.push([name, res.ok ? res.data : 'error'] as const)
      }
    }))
    if (!mountedRef.current) return
    onLatenciesChange(prev => {
      const next: Record<string, number | 'error'> = { ...prev }
      for (const [name, value] of results) next[name] = value
      return next
    })
    setPingingScope(null)
  }

  async function pingAllExits() {
    await pingNames('all', allPingableExits)
  }

  async function pingGroupExits(group: ProxyGroupSummaryDto) {
    await pingNames(group.id, collectPingableExitNames(group.candidates, allGroupNames))
  }

  return {
    canSelect,
    canDelay,
    locked,
    allGroupNames,
    allPingableExits,
    switchingKey,
    switchStatus,
    clearSwitchStatus: () => { setSwitchStatus(null) },
    switchError,
    pingingScope,
    selectLiveMember,
    pingAllExits,
    pingGroupExits,
  }
}

export type LiveRoutingControls = ReturnType<typeof useLiveRoutingControls>

function ExitMembersGrid({
  group, candidates, liveGroups, exitsByName, latencies, controls, onRequestSwitch,
}: {
  group: ProxyGroupSummaryDto | null
  candidates: readonly string[]
  liveGroups: readonly ProxyGroupSummaryDto[]
  exitsByName: ReadonlyMap<string, ExitFields>
  latencies: Readonly<Record<string, number | 'error'>>
  controls: LiveRoutingControls
  onRequestSwitch: (group: ProxyGroupSummaryDto, member: string) => void
}) {
  const grouped = useMemo(
    () => groupCandidatesForLiveGroup(candidates, controls.allGroupNames, exitsByName),
    [candidates, controls.allGroupNames, exitsByName],
  )

  if (!candidates.length) {
    return <p className="text-xs">No matching members.</p>
  }

  function renderMemberRow(name: string, subtitle: string, exit: ExitFields | null) {
    const selected = group !== null && group.selectedProxy === name
    const isSelect = group !== null && group.kind === 'Select'
    const selectable = isSelect && controls.canSelect && !controls.locked
    const busy = group !== null && controls.switchingKey === group.id + ':' + name
    const upper = name.toUpperCase()
    const ms = exit || (!controls.allGroupNames.has(name) && upper !== 'DIRECT' && upper !== 'REJECT')
      ? latencies[name]
      : undefined
    const canSwitchThis = selectable && !selected
    const content = <>
      <span className="min-w-0 flex-1 text-left">
        <span className="block truncate text-xs font-semibold text-ink" title={name}>{selected ? '● ' : ''}{name}</span>
        <span className="block truncate font-mono text-[11px] text-secondary" title={subtitle}>{subtitle}</span>
      </span>
      <span className="flex shrink-0 items-center gap-1.5">
        {ms !== undefined && <span className={'lat-pill ' + latencyTone(ms)} {...tip(tips.groups.latencyPill, 'top', 'end')}>{formatLatencyLabel(ms)}</span>}
        {busy ? <Badge>…</Badge>
          : selected ? <span className="shrink-0 text-[11px] font-medium text-ok" {...tip(tips.groups.activeMember, 'top', 'end')}>Active</span>
            : canSwitchThis ? <span className="exit-switch-pill" {...tip(tips.groups.switchMember, 'top', 'end')}><ImmediateIcon size={10} />Switch</span>
              : null}
      </span>
    </>
    if (group === null || !isSelect) {
      return <div key={name} className={'exit-tile exit-tile-readonly' + (selected ? ' exit-tile-active' : '')}>
        {content}
      </div>
    }
    return <button key={name} type="button" data-list-item
      {...(canSwitchThis ? { 'data-immediate': 'true' } : {})}
      className={'exit-tile' + (selected ? ' exit-tile-active' : '')}
      disabled={!selectable || selected || !!controls.switchingKey}
      aria-pressed={selected}
      onClick={() => {
        if (canSwitchThis) onRequestSwitch(group, name)
      }}>
      {content}
    </button>
  }

  return <div className="space-y-2.5">
    {grouped.nestedGroups.length > 0 && <div className="space-y-1.5">
      <small className="block text-[11px] uppercase tracking-wide">Groups ({grouped.nestedGroups.length})</small>
      <div className="exit-grid">
        {grouped.nestedGroups.map(name => {
          const sub = liveGroups.find(g => g.name === name)
          return renderMemberRow(
            name,
            sub ? `${sub.kind} → ${sub.resolvedExit ?? sub.selectedProxy}` : 'Proxy group',
            null,
          )
        })}
      </div>
    </div>}

    {grouped.exitBuckets.map(bucket => <div key={bucket.label} className="space-y-1.5">
      <small className="block text-[11px] uppercase tracking-wide">{bucket.label} ({bucket.members.length})</small>
      <div className="exit-grid">
        {bucket.members.map(({ name, exit }) => renderMemberRow(
          name,
          exit ? `${exit.server}:${String(exit.port)}` : 'Provider proxy',
          exit,
        ))}
      </div>
    </div>)}

    {grouped.builtIns.length > 0 && <div className="space-y-1.5">
      <small className="block text-[11px] uppercase tracking-wide">Built-in</small>
      <div className="exit-grid">
        {grouped.builtIns.map(name => renderMemberRow(
          name,
          name.toUpperCase() === 'DIRECT' ? 'Direct Mac' : 'Drop',
          null,
        ))}
      </div>
    </div>}
  </div>
}

export function ProxyGroupsPanel({
  config, revision, liveGroups, controls, latencies, routingScope, onOpenConfig,
}: {
  config: ConfigSnapshot | null
  revision: number
  liveGroups: readonly ProxyGroupSummaryDto[]
  controls: LiveRoutingControls
  latencies: Readonly<Record<string, number | 'error'>>
  routingScope?: ActiveRoutingScope
  onOpenConfig?: () => void
}) {
  const [expandedAll, setExpandedAll] = useState(false)
  const [openGroupKey, setOpenGroupKey] = useState<string | null>(null)
  const [trayFilter, setTrayFilter] = useState('')
  const [matrixFilter, setMatrixFilter] = useState('')
  const [revealedKey, setRevealedKey] = useState<string | null>(null)
  const [pendingSwitch, setPendingSwitch] = useState<{ group: ProxyGroupSummaryDto; member: string } | null>(null)

  const scopeKey = `${routingScope?.mode ?? 'Rule'}:${routingScope?.target ?? ''}`
  const groupsBypassed = routingScope?.groupsBypassed ?? false
  const collapsed = groupsBypassed && revealedKey !== scopeKey

  function groupScopeState(name: string): 'target' | 'path' | 'unused' | 'normal' {
    if (!routingScope || routingScope.mode === 'Rule') return 'normal'
    if (routingScope.mode === 'Global' && !routingScope.target) return 'normal'
    if (routingScope.mode === 'Global' && name === routingScope.target) return 'target'
    if (routingScope.mode === 'Global' && routingScope.activeGroupNames.has(name)) return 'path'
    return 'unused'
  }

  const exitsByName = useMemo(() => new Map((config?.exits ?? []).map(x => [x.name, x])), [config])
  const entries = useMemo(() => buildProxyGroupPanelEntries({
    liveGroups,
    configuredGroups: config?.proxyGroups ?? [],
    activeGroups: null,
    hasActiveRevision: revision > 0,
  }), [liveGroups, config, revision])

  const openEntry = entries.find(entry => entry.key === openGroupKey) ?? null
  const openCandidates = openEntry
    ? (openEntry.source === 'live' ? openEntry.live.candidates : openEntry.configured.proxies)
    : []
  const openGroupPingableCount = openEntry?.source === 'live'
    ? collectPingableExitNames(openEntry.live.candidates, controls.allGroupNames).length
    : 0
  const filteredTrayCandidates = openEntry
    ? filterGroupCandidates(openCandidates, trayFilter, exitsByName)
    : []

  const filteredEntries = useMemo(
    () => filterPanelEntries(entries, matrixFilter, exitsByName),
    [entries, matrixFilter, exitsByName],
  )

  const hasPingAll = controls.canDelay && controls.allPingableExits.length > 0

  function requestSwitch(group: ProxyGroupSummaryDto, member: string) {
    setPendingSwitch({ group, member })
  }

  return <section className={groupsBypassed ? 'card rail-card space-y-3 border-dashed border-line/80' : 'card card-live rail-card space-y-3'} aria-label="Proxy groups">
    <div className="between">
      <div className="actions">
        <h2 className="text-sm font-semibold tracking-tight">Proxy Groups</h2>
        <Badge>{entries.length}</Badge>
        {groupsBypassed
          ? <Badge tone="warn">{routingScope?.mode === 'Direct'
            ? 'Bypassed in Direct'
            : routingScope?.target ? `Unused · Global → ${routingScope.target}` : 'Unused in Global'}</Badge>
          : <>
              {routingScope?.mode === 'Global' && routingScope.activeGroupNames.size > 0 && routingScope.target &&
                <Badge tone="ok">Active: {routingScope.target}</Badge>}
              {liveGroups.length > 0
                ? <ScopeTag kind="live" tooltip={tips.scope.liveSwitch}>Live switch · Applies immediately</ScopeTag>
                : entries.length > 0
                  ? <Badge>Engine stopped</Badge>
                  : null}
            </>}
      </div>
      <div className="actions">
        {!collapsed && hasPingAll && <Button
          variant="secondary"
          tooltip={tips.groups.pingAll}
          disabled={controls.locked || !!controls.pingingScope}
          busy={controls.pingingScope === 'all'}
          onClick={() => { void controls.pingAllExits() }}>
          Ping all
        </Button>}
        {!collapsed && entries.length > 0 && <Button variant="ghost" tooltip={tips.groups.toggleExpand} onClick={() => { setExpandedAll(v => !v); setMatrixFilter('') }}>
          {expandedAll ? 'Compact view' : 'Expand all'}
        </Button>}
        {groupsBypassed && <Button variant={collapsed ? 'secondary' : 'ghost'} aria-expanded={!collapsed}
          onClick={() => { setRevealedKey(collapsed ? scopeKey : null) }}>
          {collapsed ? 'Show groups' : 'Hide groups'}
        </Button>}
        {onOpenConfig && ((!collapsed && (hasPingAll || entries.length > 0)) || groupsBypassed) && <span className="action-divider" aria-hidden="true" />}
        {onOpenConfig && <Button variant="ghost" tooltip={tips.groups.editInConfig} tooltipAlign="end" onClick={onOpenConfig}>Edit in Routing →</Button>}
      </div>
    </div>

    {controls.switchStatus && <div role="status" className="notice tone-ok text-xs">
      <span>Live switched · {controls.switchStatus}</span>
      <Button variant="ghost" aria-label="Dismiss switch notice" onClick={controls.clearSwitchStatus}>×</Button>
    </div>}
    {controls.switchError && <RefusalBanner action="Switch live proxy" error={controls.switchError} />}

    {collapsed ? <p className="text-xs">
      {routingScope?.mode === 'Direct'
        ? 'No proxy group carries traffic while Routing Mode is Direct. Show groups to inspect or pre-switch them.'
        : <>No proxy group carries traffic while Global routes directly via <strong>{routingScope?.target}</strong>. Show groups to inspect or pre-switch them.</>}
    </p>
      : !entries.length ? <p className="text-xs">
      No live proxy groups reported. Start the engine to inspect or switch groups live.
    </p>
      : !expandedAll ? <>
        <div className="live-ribbon-grid">
          {entries.map(entry => {
            const activeExit = entry.source === 'live' ? (entry.live.resolvedExit ?? entry.live.selectedProxy) : null
            const activeMs = activeExit ? latencies[activeExit] : undefined
            const isOpen = openEntry?.key === entry.key
            const displayName = entry.name || 'Untitled'
            const scopeState = groupScopeState(entry.name)
            const cardClasses = 'live-ribbon-card'
              + (isOpen ? ' live-ribbon-card-open' : '')
              + (entry.draftStatus === 'draft-only' ? ' live-ribbon-card-draft' : '')
              + (entry.draftStatus === 'modified' || entry.draftStatus === 'removed' ? ' live-ribbon-card-modified' : '')
              + (scopeState === 'target' ? ' border-ok/45 bg-ok/5' : '')
              + (scopeState === 'path' ? ' border-ok/35' : '')
              + (scopeState === 'unused' ? ' opacity-45 hover:opacity-90 transition-opacity' : '')
            const hint = scopeState === 'unused' && routingScope
              ? `Unused in ${routingScope.mode} · click to inspect`
              : scopeState === 'target'
                ? `● Global target · ${entryMicroHint(entry)}`
                : scopeState === 'path'
                  ? `● In Global path · ${entryMicroHint(entry)}`
                  : entryMicroHint(entry)
            return <button key={entry.key} type="button"
              className={cardClasses}
              aria-expanded={isOpen}
              onClick={() => {
                setOpenGroupKey(isOpen ? null : entry.key)
                setTrayFilter('')
              }}>
              <span className="live-ribbon-row">
                <strong className="min-w-0 flex-1 truncate text-sm font-semibold text-ink" title={displayName}>
                  {displayName}
                </strong>
                <span className="flex shrink-0 items-center gap-1">
                  {draftStatusBadge(entry.draftStatus)}
                  <span className={'kind-tag' + (entry.kind === 'Select' ? ' kind-tag-select' : '')} {...tip(tips.groupKind[entry.kind])}>{entry.kind}</span>
                </span>
              </span>
              <span className="live-ribbon-row">
                {entry.source === 'live'
                  ? <span className={'min-w-0 flex-1 truncate font-mono text-xs ' + (activeExit ? 'text-ok' : 'text-warn')}
                      title={activeExit || 'Unresolved'}>
                      {entry.kind === 'Select' ? '● ' : '→ '}{activeExit || 'Unresolved'}
                    </span>
                  : <span className="min-w-0 flex-1 truncate text-xs text-secondary">
                      {entry.draftStatus === 'draft-only' ? 'Pending apply' : 'Engine stopped'}
                    </span>}
                {activeMs !== undefined
                  ? <span className={'lat-pill ' + latencyTone(activeMs)} {...tip(tips.groups.latencyPill, 'top', 'end')}>{formatLatencyLabel(activeMs)}</span>
                  : <small className="shrink-0 text-[11px] text-secondary">
                      {entry.memberCount} member{entry.memberCount === 1 ? '' : 's'}
                    </small>}
              </span>
              <span className={'block truncate text-[11px] ' + (scopeState === 'target' || scopeState === 'path' ? 'font-medium text-ok' : 'text-secondary')}>{hint}</span>
            </button>
          })}
        </div>

        {openEntry && <div className="live-tray space-y-2.5">
          <div className="between">
            <div className="actions">
              <strong className="text-sm text-ink">{openEntry.name || 'Untitled'}</strong>
              <span className={'kind-tag' + (openEntry.kind === 'Select' ? ' kind-tag-select' : '')} {...tip(tips.groupKind[openEntry.kind])}>{openEntry.kind}</span>
              {draftStatusBadge(openEntry.draftStatus)}
              <small className="text-xs">{entryDetailText(openEntry, controls.canSelect)}</small>
            </div>
            <div className="actions">
              {openEntry.source === 'live' && controls.canDelay && openGroupPingableCount > 0 && <Button
                variant="secondary"
                tooltip={tips.groups.pingGroup}
                disabled={controls.locked || !!controls.pingingScope}
                busy={controls.pingingScope === openEntry.live.id}
                onClick={() => { void controls.pingGroupExits(openEntry.live) }}>
                Ping
              </Button>}
              <Button variant="ghost" data-clear-selection aria-label="Close group switcher"
                onClick={() => { setOpenGroupKey(null); setTrayFilter('') }}>
                Close ×
              </Button>
            </div>
          </div>

          {openCandidates.length > 8 && <input
            type="search"
            className="w-full max-w-xs text-xs"
            aria-label={'Filter proxies in ' + (openEntry.name || 'group')}
            placeholder="Filter proxies…"
            value={trayFilter}
            onChange={ev => { setTrayFilter(ev.target.value) }}
          />}

          <ExitMembersGrid
            group={openEntry.live}
            candidates={filteredTrayCandidates}
            liveGroups={liveGroups}
            exitsByName={exitsByName}
            latencies={latencies}
            controls={controls}
            onRequestSwitch={requestSwitch}
          />
        </div>}
      </> : <div className="space-y-3">
        <div className="between">
          <div className="actions">
            <input
              type="search"
              data-filter
              className="w-64 text-xs"
              aria-label="Filter proxy groups or proxies"
              placeholder="Filter groups, proxies, or server…"
              value={matrixFilter}
              onChange={ev => { setMatrixFilter(ev.target.value) }}
            />
            <small>{filteredEntries.length} of {entries.length} groups</small>
          </div>
        </div>

        {!filteredEntries.length ? <p className="text-xs">No matching proxy groups or proxies.</p>
          : <div className="space-y-3">
            {filteredEntries.map(({ entry, candidates }) => {
              const activeExit = entry.source === 'live' ? (entry.live.resolvedExit ?? entry.live.selectedProxy) : null
              const activeMs = activeExit ? latencies[activeExit] : undefined
              const groupPingableCount = entry.source === 'live'
                ? collectPingableExitNames(entry.live.candidates, controls.allGroupNames).length
                : 0
              const scopeState = groupScopeState(entry.name)
              const sectionClass = 'exit-group-card'
                + (scopeState === 'target' ? ' border-ok/45 bg-ok/5' : '')
                + (scopeState === 'path' ? ' border-ok/35' : '')
                + (scopeState === 'unused' ? ' opacity-45 hover:opacity-90 transition-opacity' : '')
              return <section key={entry.key} className={sectionClass}>
                <div className="between px-3 py-2.5">
                  <div className="actions min-w-0">
                    <strong className="text-sm font-semibold text-ink">{entry.name || 'Untitled'}</strong>
                    <span className={'kind-tag' + (entry.kind === 'Select' ? ' kind-tag-select' : '')} {...tip(tips.groupKind[entry.kind])}>{entry.kind}</span>
                    {scopeState === 'target' && <Badge tone="ok">Global target</Badge>}
                    {scopeState === 'path' && <Badge tone="ok">In Global path</Badge>}
                    {draftStatusBadge(entry.draftStatus)}
                    {entry.source === 'live'
                      ? <span className={'truncate font-mono text-xs ' + (activeExit ? 'text-ok' : 'text-warn')}
                          title={activeExit || 'Unresolved'}>
                          {entry.kind === 'Select' ? '● ' : '→ '}{activeExit || 'Unresolved'}
                        </span>
                      : <small className="text-xs">
                          {entry.draftStatus === 'draft-only' ? 'Pending apply' : 'Engine stopped'}
                        </small>}
                    {activeMs !== undefined && <span className={'lat-pill ' + latencyTone(activeMs)} {...tip(tips.groups.latencyPill, 'top', 'end')}>
                      {formatLatencyLabel(activeMs)}
                    </span>}
                    <small className="text-xs">{entryDetailText(entry, controls.canSelect)}</small>
                  </div>
                  <div className="actions">
                    {entry.source === 'live' && controls.canDelay && groupPingableCount > 0 && <Button
                      variant="secondary"
                      tooltip={tips.groups.pingGroup} tooltipAlign="end"
                      disabled={controls.locked || !!controls.pingingScope}
                      busy={controls.pingingScope === entry.live.id}
                      onClick={() => { void controls.pingGroupExits(entry.live) }}>
                      Ping
                    </Button>}
                  </div>
                </div>
                <div className="border-t border-line p-3">
                  <ExitMembersGrid
                    group={entry.live}
                    candidates={candidates}
                    liveGroups={liveGroups}
                    exitsByName={exitsByName}
                    latencies={latencies}
                    controls={controls}
                    onRequestSwitch={requestSwitch}
                  />
                </div>
              </section>
            })}
          </div>}
      </div>}

    {pendingSwitch && <ConfirmDialog
      open={!controls.locked}
      immediate
      title="Switch active proxy?"
      confirmLabel="Switch proxy"
      busy={!!controls.switchingKey}
      onClose={() => { setPendingSwitch(null) }}
      onConfirm={() => {
        const target = pendingSwitch
        setPendingSwitch(null)
        void controls.selectLiveMember(target.group, target.member)
      }}>
      <div className="space-y-2.5">
        <p className="text-sm text-ink">
          <strong>{pendingSwitch.group.name}</strong>: <code>{pendingSwitch.group.selectedProxy || 'Unresolved'}</code> → <code>{pendingSwitch.member}</code>
        </p>
        <p className="text-xs">
          Applies immediately to new connections routed through this group without modifying your saved configuration revision.
          Automatic recovery is paused for 120 seconds.
        </p>
        <CliHint command={formatSelectProxyCommand(pendingSwitch.group.name, pendingSwitch.member)} />
      </div>
    </ConfirmDialog>}
  </section>
}

export function PolicyYamlView({
  config, changes, hasDraftChanges = false, hasConfig = config !== null,
}: {
  config: ConfigSnapshot | null
  changes: readonly SecretChangeDto[]
  hasDraftChanges?: boolean
  hasConfig?: boolean
}) {
  const { session } = useSession()
  const [yamlMode, setYamlMode] = useState<'effective' | 'user'>('effective')
  const [yamlCopied, setYamlCopied] = useState(false)
  const copyTimerRef = useRef<number | null>(null)

  useEffect(() => () => {
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current)
  }, [])

  const canReadDetail = hasCapability(session, 'network.config.read_detail')
  const emptyMessages = getLiveRailEmptyMessages({ hasConfig, canReadDetail })
  const yamlLines = useMemo(() => config ? renderReadableYaml(config, changes, yamlMode) : [], [config, changes, yamlMode])

  return <div className="space-y-2.5">
    <div className="between">
      <div className="seg" role="group" aria-label="YAML view mode">
        <button type="button" aria-pressed={yamlMode === 'effective'} {...tip(tips.config.yamlEffective, 'bottom', 'start')} onClick={() => { setYamlMode('effective') }}>Effective</button>
        <button type="button" aria-pressed={yamlMode === 'user'} {...tip(tips.config.yamlUser, 'bottom')} onClick={() => { setYamlMode('user') }}>Your YAML</button>
      </div>
      <div className="actions">
        {hasDraftChanges && <Badge tone="warn">Includes unsaved</Badge>}
        {config && <Button variant="ghost" tooltip={tips.config.copyYaml} tooltipPos="bottom" tooltipAlign="end" onClick={() => {
          void navigator.clipboard.writeText(yamlLines.map(l => l.text).join('\n')).then(() => {
            setYamlCopied(true)
            if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current)
            copyTimerRef.current = window.setTimeout(() => { setYamlCopied(false); copyTimerRef.current = null }, 1800)
          }).catch(() => undefined)
        }}>{yamlCopied ? 'Copied' : 'Copy'}</Button>}
      </div>
    </div>
    <small className="block">
      {yamlMode === 'effective'
        ? 'Blue lines are guardrails enforced automatically by SwitchBoard. Secrets stay redacted.'
        : 'Live readable YAML summary of your current draft.'}
    </small>
    {config ? <div className="yaml-view" role="region" aria-label="Configuration YAML preview">
      {yamlLines.map((line, i) => <span key={i} className={'yaml-line' + (line.kind !== 'normal' ? ' yaml-' + line.kind : '')}>{line.text}</span>)}
    </div> : <p className="text-xs">{emptyMessages.yaml}</p>}
  </div>
}
