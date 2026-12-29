import { useEffect, useMemo, useRef, useState, type Dispatch, type SetStateAction } from 'react'
import type {
  ApiFailure, ConfigSnapshot, ExitFields, ProxyGroupSummaryDto, SecretChangeDto,
} from '../api.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { hasCapability } from '../lib/permissions.ts'
import { Badge } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import {
  collectPingableExitNames, filterGroupCandidates, filterLiveGroups, formatLatencyLabel, getLiveRailEmptyMessages,
  groupCandidatesForLiveGroup, renderReadableYaml,
} from './configPresentation.ts'

const DEFAULT_PROBE_URL = 'https://www.gstatic.com/generate_204'

function latencyTone(ms: number | 'error' | undefined): string {
  if (ms === undefined) return ''
  if (ms === 'error') return 'lat-slow'
  if (ms < 60) return 'lat-fast'
  if (ms < 120) return 'lat-mid'
  return 'lat-slow'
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
  group, candidates, liveGroups, exitsByName, latencies, controls,
}: {
  group: ProxyGroupSummaryDto
  candidates: readonly string[]
  liveGroups: readonly ProxyGroupSummaryDto[]
  exitsByName: ReadonlyMap<string, ExitFields>
  latencies: Readonly<Record<string, number | 'error'>>
  controls: LiveRoutingControls
}) {
  const grouped = useMemo(
    () => groupCandidatesForLiveGroup(candidates, controls.allGroupNames, exitsByName),
    [candidates, controls.allGroupNames, exitsByName],
  )

  if (!candidates.length) {
    return <p className="text-xs">No matching exits.</p>
  }

  function renderMemberRow(name: string, subtitle: string, exit: ExitFields | null) {
    const selected = group.selectedProxy === name
    const isSelect = group.kind === 'Select'
    const selectable = isSelect && controls.canSelect && !controls.locked
    const busy = controls.switchingKey === group.id + ':' + name
    const upper = name.toUpperCase()
    const ms = exit || (!controls.allGroupNames.has(name) && upper !== 'DIRECT' && upper !== 'REJECT')
      ? latencies[name]
      : undefined
    const content = <>
      <span className="min-w-0 flex-1 text-left">
        <span className="block truncate text-xs font-semibold text-ink" title={name}>{selected ? '● ' : ''}{name}</span>
        <span className="block truncate font-mono text-[11px] text-secondary" title={subtitle}>{subtitle}</span>
      </span>
      {busy ? <Badge>…</Badge>
        : ms !== undefined ? <span className={'lat-pill ' + latencyTone(ms)}>{formatLatencyLabel(ms)}</span>
          : <span className="shrink-0 text-[11px] text-secondary">{selected ? 'Active' : selectable ? 'Use' : ''}</span>}
    </>
    if (!isSelect) {
      return <div key={name} className={'exit-tile exit-tile-readonly' + (selected ? ' exit-tile-active' : '')}>
        {content}
      </div>
    }
    return <button key={name} type="button" data-list-item
      className={'exit-tile' + (selected ? ' exit-tile-active' : '')}
      disabled={!selectable || !!controls.switchingKey}
      aria-pressed={selected}
      onClick={() => { void controls.selectLiveMember(group, name) }}>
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
          exit ? `${exit.server}:${String(exit.port)}` : 'Provider exit',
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

export function LiveExitsRibbon({
  config, liveGroups, controls, latencies, onOpenAllLive, onManageGroups,
}: {
  config: ConfigSnapshot | null
  liveGroups: readonly ProxyGroupSummaryDto[]
  controls: LiveRoutingControls
  latencies: Readonly<Record<string, number | 'error'>>
  onOpenAllLive?: () => void
  onManageGroups?: () => void
}) {
  const [openGroupId, setOpenGroupId] = useState<string | null>(null)
  const [trayFilter, setTrayFilter] = useState('')

  const exitsByName = useMemo(() => new Map((config?.exits ?? []).map(x => [x.name, x])), [config])
  const openGroup = liveGroups.find(g => g.id === openGroupId) ?? null
  const openGroupPingableCount = openGroup
    ? collectPingableExitNames(openGroup.candidates, controls.allGroupNames).length
    : 0
  const filteredTrayCandidates = openGroup
    ? filterGroupCandidates(openGroup.candidates, trayFilter, exitsByName)
    : []

  return <section className="card card-live rail-card space-y-3" aria-label="Live exits">
    <div className="between">
      <div className="actions">
        <h2 className="text-sm font-semibold tracking-tight">Live Exits</h2>
        <span className="scope-tag scope-tag-live">Applies immediately</span>
        {liveGroups.length > 0 && <small className="text-xs">Select a group to switch exits</small>}
      </div>
      <div className="actions">
        {controls.canDelay && controls.allPingableExits.length > 0 && <Button
          variant="secondary"
          disabled={controls.locked || !!controls.pingingScope}
          busy={controls.pingingScope === 'all'}
          onClick={() => { void controls.pingAllExits() }}>
          Ping all
        </Button>}
        {onOpenAllLive && liveGroups.length > 0 && <Button variant="ghost" onClick={onOpenAllLive}>
          View all ({liveGroups.length})
        </Button>}
        {onManageGroups && <Button variant="ghost" onClick={onManageGroups}>Edit groups</Button>}
      </div>
    </div>

    {controls.switchStatus && <div role="status" className="notice tone-ok text-xs">
      <span>Live switched · {controls.switchStatus}</span>
      <Button variant="ghost" aria-label="Dismiss switch notice" onClick={controls.clearSwitchStatus}>×</Button>
    </div>}
    {controls.switchError && <RefusalBanner action="Switch live exit" error={controls.switchError} />}

    {!liveGroups.length ? <p className="text-xs">No live proxy groups reported. Start the engine to switch exits live.</p>
      : <>
        <div className="live-ribbon-grid">
          {liveGroups.map(group => {
            const activeExit = group.resolvedExit ?? group.selectedProxy
            const activeMs = activeExit ? latencies[activeExit] : undefined
            const isOpen = openGroup?.id === group.id
            return <button key={group.id} type="button"
              className={'live-ribbon-card' + (isOpen ? ' live-ribbon-card-open' : '')}
              aria-expanded={isOpen}
              onClick={() => {
                setOpenGroupId(isOpen ? null : group.id)
                setTrayFilter('')
              }}>
              <span className="live-ribbon-row">
                <strong className="min-w-0 flex-1 truncate text-sm font-semibold text-ink" title={group.name}>
                  {group.name}
                </strong>
                <span className={'kind-tag' + (group.kind === 'Select' ? ' kind-tag-select' : '')}>{group.kind}</span>
              </span>
              <span className="live-ribbon-row">
                <span className={'min-w-0 flex-1 truncate font-mono text-xs ' + (activeExit ? 'text-ok' : 'text-warn')}
                  title={activeExit || 'Unresolved'}>
                  {group.kind === 'Select' ? '● ' : '→ '}{activeExit || 'Unresolved'}
                </span>
                {activeMs !== undefined
                  ? <span className={'lat-pill ' + latencyTone(activeMs)}>{formatLatencyLabel(activeMs)}</span>
                  : <small className="shrink-0 text-[11px] text-secondary">{group.candidates.length}</small>}
              </span>
            </button>
          })}
        </div>

        {openGroup && <div className="live-tray space-y-2.5">
          <div className="between">
            <div className="actions">
              <strong className="text-sm text-ink">{openGroup.name}</strong>
              <span className={'kind-tag' + (openGroup.kind === 'Select' ? ' kind-tag-select' : '')}>{openGroup.kind}</span>
              <small className="text-xs">
                {openGroup.kind === 'Select'
                  ? (controls.canSelect ? 'Click an exit to switch live' : 'Read-only')
                  : `Automatic (${openGroup.kind}) · engine picks the active exit`}
              </small>
            </div>
            <div className="actions">
              {controls.canDelay && openGroupPingableCount > 0 && <Button
                variant="secondary"
                disabled={controls.locked || !!controls.pingingScope}
                busy={controls.pingingScope === openGroup.id}
                onClick={() => { void controls.pingGroupExits(openGroup) }}>
                Ping
              </Button>}
              <Button variant="ghost" data-clear-selection aria-label="Close group switcher"
                onClick={() => { setOpenGroupId(null); setTrayFilter('') }}>
                Close ×
              </Button>
            </div>
          </div>

          {openGroup.candidates.length > 8 && <input
            type="search"
            className="w-full max-w-xs text-xs"
            aria-label={'Filter exits in ' + openGroup.name}
            placeholder="Filter exits…"
            value={trayFilter}
            onChange={ev => { setTrayFilter(ev.target.value) }}
          />}

          <ExitMembersGrid
            group={openGroup}
            candidates={filteredTrayCandidates}
            liveGroups={liveGroups}
            exitsByName={exitsByName}
            latencies={latencies}
            controls={controls}
          />
        </div>}
      </>}
  </section>
}

export function LiveExitsMatrix({
  config, liveGroups, controls, latencies, onManageGroups,
}: {
  config: ConfigSnapshot | null
  liveGroups: readonly ProxyGroupSummaryDto[]
  controls: LiveRoutingControls
  latencies: Readonly<Record<string, number | 'error'>>
  onManageGroups?: () => void
}) {
  const [filterQuery, setFilterQuery] = useState('')
  const exitsByName = useMemo(() => new Map((config?.exits ?? []).map(x => [x.name, x])), [config])
  const filteredGroups = useMemo(
    () => filterLiveGroups(liveGroups, filterQuery, exitsByName),
    [liveGroups, filterQuery, exitsByName],
  )

  return <div className="space-y-3">
    <div className="between">
      <div className="actions">
        <input
          type="search"
          data-filter
          className="w-64 text-xs"
          aria-label="Filter proxy groups or exits"
          placeholder="Filter groups, exits, or server…"
          value={filterQuery}
          onChange={ev => { setFilterQuery(ev.target.value) }}
        />
        <small>{filteredGroups.length} of {liveGroups.length} groups</small>
      </div>
      <div className="actions">
        {controls.canDelay && controls.allPingableExits.length > 0 && <Button
          variant="secondary"
          disabled={controls.locked || !!controls.pingingScope}
          busy={controls.pingingScope === 'all'}
          onClick={() => { void controls.pingAllExits() }}>
          Ping all
        </Button>}
        {onManageGroups && <Button variant="ghost" onClick={onManageGroups}>Edit groups</Button>}
      </div>
    </div>

    {controls.switchStatus && <div role="status" className="notice tone-ok text-xs">
      <span>Live switched · {controls.switchStatus}</span>
      <Button variant="ghost" aria-label="Dismiss switch notice" onClick={controls.clearSwitchStatus}>×</Button>
    </div>}
    {controls.switchError && <RefusalBanner action="Switch live exit" error={controls.switchError} />}

    {!liveGroups.length ? <p className="text-xs">No live proxy groups reported. Start the engine to switch exits live.</p>
      : !filteredGroups.length ? <p className="text-xs">No matching proxy groups or exits.</p>
        : <div className="space-y-3">
          {filteredGroups.map(({ group, candidates }) => {
            const activeExit = group.resolvedExit ?? group.selectedProxy
            const activeMs = activeExit ? latencies[activeExit] : undefined
            const groupPingableCount = collectPingableExitNames(group.candidates, controls.allGroupNames).length
            return <section key={group.id} className="exit-group-card">
              <div className="between px-3 py-2.5">
                <div className="actions min-w-0">
                  <strong className="text-sm font-semibold text-ink">{group.name}</strong>
                  <span className={'kind-tag' + (group.kind === 'Select' ? ' kind-tag-select' : '')}>{group.kind}</span>
                  <span className={'truncate font-mono text-xs ' + (activeExit ? 'text-ok' : 'text-warn')}
                    title={activeExit || 'Unresolved'}>
                    {group.kind === 'Select' ? '● ' : '→ '}{activeExit || 'Unresolved'}
                  </span>
                  {activeMs !== undefined && <span className={'lat-pill ' + latencyTone(activeMs)}>
                    {formatLatencyLabel(activeMs)}
                  </span>}
                  {group.kind !== 'Select' && <small className="text-xs">
                    Automatic ({group.kind}) · engine picks the active exit
                  </small>}
                </div>
                {controls.canDelay && groupPingableCount > 0 && <Button
                  variant="secondary"
                  disabled={controls.locked || !!controls.pingingScope}
                  busy={controls.pingingScope === group.id}
                  onClick={() => { void controls.pingGroupExits(group) }}>
                  Ping
                </Button>}
              </div>
              <div className="border-t border-line p-3">
                <ExitMembersGrid
                  group={group}
                  candidates={candidates}
                  liveGroups={liveGroups}
                  exitsByName={exitsByName}
                  latencies={latencies}
                  controls={controls}
                />
              </div>
            </section>
          })}
        </div>}
  </div>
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
        <button type="button" aria-pressed={yamlMode === 'effective'} onClick={() => { setYamlMode('effective') }}>Effective</button>
        <button type="button" aria-pressed={yamlMode === 'user'} onClick={() => { setYamlMode('user') }}>Your YAML</button>
      </div>
      <div className="actions">
        {hasDraftChanges && <Badge tone="warn">Includes unsaved</Badge>}
        {config && <Button variant="ghost" onClick={() => {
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
