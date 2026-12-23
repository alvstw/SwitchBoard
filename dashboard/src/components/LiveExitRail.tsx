import { useEffect, useMemo, useRef, useState } from 'react'
import type {
  ApiFailure, ConfigSnapshot, ExitFields, ProxyGroupSummaryDto, SecretChangeDto,
} from '../api.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { hasCapability } from '../lib/permissions.ts'
import { Badge } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import { groupCandidatesForLiveGroup, renderReadableYaml } from './configPresentation.ts'

type RailTab = 'groups' | 'yaml'
const DEFAULT_PROBE_URL = 'https://www.gstatic.com/generate_204'

function latencyTone(ms: number | 'error' | undefined): string {
  if (ms === undefined) return ''
  if (ms === 'error') return 'lat-slow'
  if (ms < 60) return 'lat-fast'
  if (ms < 120) return 'lat-mid'
  return 'lat-slow'
}

export function LiveExitRail({
  config, liveGroups, changes, disabled, latencies, onLatenciesChange, onRefreshLive, onManageGroups,
  hasDraftChanges = false,
}: {
  config: ConfigSnapshot | null
  liveGroups: readonly ProxyGroupSummaryDto[]
  changes: readonly SecretChangeDto[]
  disabled: boolean
  latencies: Readonly<Record<string, number | 'error'>>
  onLatenciesChange: (next: Record<string, number | 'error'>) => void
  onRefreshLive: () => void
  onManageGroups?: () => void
  hasDraftChanges?: boolean
}) {
  const { api, session, connection } = useSession()
  const [tab, setTab] = useState<RailTab>('groups')
  const [yamlMode, setYamlMode] = useState<'effective' | 'user'>('effective')
  const [yamlCopied, setYamlCopied] = useState(false)
  const [expandedLive, setExpandedLive] = useState<Record<string, boolean>>({})
  const [switchingKey, setSwitchingKey] = useState<string | null>(null)
  const [switchStatus, setSwitchStatus] = useState<string | null>(null)
  const [switchError, setSwitchError] = useState<ApiFailure | null>(null)
  const [pinging, setPinging] = useState(false)
  const copyTimerRef = useRef<number | null>(null)

  useEffect(() => () => {
    if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current)
  }, [])

  const canSelect = hasCapability(session, 'network.routing.select')
  const canDelay = hasCapability(session, 'network.routing.delay')
  const locked = disabled || connection !== 'live'

  const allGroupNames = useMemo(() => new Set(liveGroups.map(g => g.name)), [liveGroups])
  const exitsByName = useMemo(() => new Map((config?.exits ?? []).map(x => [x.name, x])), [config])
  const uniqueExitNames = useMemo(() => {
    const names = new Set<string>()
    for (const g of liveGroups) {
      for (const c of g.candidates) {
        if (!allGroupNames.has(c) && c.toUpperCase() !== 'DIRECT' && c.toUpperCase() !== 'REJECT') names.add(c)
      }
    }
    return Array.from(names)
  }, [liveGroups, allGroupNames])

  const yamlLines = useMemo(() => config ? renderReadableYaml(config, changes, yamlMode) : [], [config, changes, yamlMode])

  function isLiveGroupOpen(group: ProxyGroupSummaryDto) {
    const override = expandedLive[group.id]
    if (override !== undefined) return override
    return group.kind === 'Select'
  }

  async function selectLiveMember(group: ProxyGroupSummaryDto, member: string) {
    if (locked || !canSelect || group.kind !== 'Select' || member === group.selectedProxy || switchingKey) return
    setSwitchingKey(group.id + ':' + member)
    setSwitchError(null)
    setSwitchStatus(null)
    const response = await api.selectProxy(group.name, member)
    setSwitchingKey(null)
    if (response.ok) {
      setSwitchStatus(`${group.name} → ${response.data.selectedProxy}`)
      onRefreshLive()
    } else {
      setSwitchError(response.error)
    }
  }

  async function pingAllExits() {
    if (locked || !canDelay || pinging || !uniqueExitNames.length) return
    setPinging(true)
    const results: (readonly [string, number | 'error'])[] = []
    let cursor = 0
    const workerCount = Math.min(4, uniqueExitNames.length)
    await Promise.all(Array.from({ length: workerCount }, async () => {
      while (cursor < uniqueExitNames.length) {
        const index = cursor++
        const name = uniqueExitNames[index]
        if (!name) continue
        const res = await api.testExitDelay(name, DEFAULT_PROBE_URL, 5000)
        results.push([name, res.ok ? res.data : 'error'] as const)
      }
    }))
    const next: Record<string, number | 'error'> = { ...latencies }
    for (const [name, value] of results) next[name] = value
    onLatenciesChange(next)
    setPinging(false)
  }

  function renderMemberButton(group: ProxyGroupSummaryDto, name: string, subtitle: string, exit: ExitFields | null) {
    const selected = group.selectedProxy === name
    const selectable = group.kind === 'Select' && canSelect && !locked
    const busy = switchingKey === group.id + ':' + name
    const upper = name.toUpperCase()
    const ms = exit || (!allGroupNames.has(name) && upper !== 'DIRECT' && upper !== 'REJECT') ? latencies[name] : undefined
    return <button key={name} type="button" data-list-item
      className={'exit-tile' + (selected ? ' exit-tile-active' : '')}
      disabled={!selectable || !!switchingKey}
      aria-pressed={selected}
      onClick={() => { void selectLiveMember(group, name) }}>
      <span className="min-w-0 text-left">
        <span className="block truncate text-xs font-semibold text-ink">{selected ? '● ' : ''}{name}</span>
        <span className="block truncate font-mono text-[11px] text-secondary">{subtitle}</span>
      </span>
      {busy ? <Badge>…</Badge>
        : ms !== undefined ? <span className={'lat-pill ' + latencyTone(ms)}>{ms === 'error' ? 'timeout' : `${String(ms)} ms`}</span>
          : <span className="text-[11px] text-secondary">{selected ? 'Active' : selectable ? 'Use' : ''}</span>}
    </button>
  }

  return <aside
    className={'card min-w-0 space-y-3' + (tab === 'groups' ? ' card-live' : hasDraftChanges ? ' card-dirty' : '')}
    aria-label="Proxy groups and policy rail">
    <div className="seg w-full" role="tablist" aria-label="Side rail views">
      <button type="button" role="tab" className="flex-1" aria-selected={tab === 'groups'} onClick={() => { setTab('groups') }}>
        Proxy Groups
      </button>
      <button type="button" role="tab" className="flex-1" aria-selected={tab === 'yaml'} onClick={() => { setTab('yaml') }}>
        Policy YAML
      </button>
    </div>

    {tab === 'groups' && <div className="space-y-3">
      <div className="space-y-1.5">
        <div className="between">
          <strong className="text-sm">Proxy Groups</strong>
          <span className="scope-tag scope-tag-live">Applies immediately</span>
        </div>
        <div className="between">
          <small>Switch active exit</small>
          <div className="actions">
            {canDelay && uniqueExitNames.length > 0 && <Button variant="secondary" disabled={locked} busy={pinging}
              onClick={() => { void pingAllExits() }}>Ping</Button>}
            {onManageGroups && <Button variant="ghost" onClick={onManageGroups}>Edit</Button>}
          </div>
        </div>
      </div>

      {switchStatus && <div role="status" className="notice tone-ok text-xs">
        <span>Live switched · {switchStatus}</span>
        <Button variant="ghost" onClick={() => { setSwitchStatus(null) }}>×</Button>
      </div>}
      {switchError && <RefusalBanner action="Switch live exit" error={switchError} />}

      {!liveGroups.length ? <p className="text-xs">No live proxy groups reported. Start the engine to switch exits live.</p>
        : <div className="space-y-2.5">
          {liveGroups.map(group => {
            const open = isLiveGroupOpen(group)
            const activeExit = group.resolvedExit ?? group.selectedProxy
            const activeMs = activeExit ? latencies[activeExit] : undefined
            const grouped = groupCandidatesForLiveGroup(group.candidates, allGroupNames, exitsByName)
            return <section key={group.id} className="exit-group-card">
              <button type="button" className="exit-group-head" aria-expanded={open}
                onClick={() => { setExpandedLive(prev => ({ ...prev, [group.id]: !open })) }}>
                <span className="flex min-w-0 items-center gap-2">
                  <span className="text-xs text-secondary">{open ? '▾' : '▸'}</span>
                  <strong className="truncate text-sm text-ink">{group.name}</strong>
                  <Badge>{group.kind}</Badge>
                </span>
                <span className="flex shrink-0 items-center gap-1.5">
                  <span className="max-w-28 truncate font-mono text-xs text-ok">{activeExit || 'Unresolved'}</span>
                  {activeMs !== undefined && <span className={'lat-pill ' + latencyTone(activeMs)}>
                    {activeMs === 'error' ? 'err' : `${String(activeMs)}ms`}
                  </span>}
                </span>
              </button>

              {open && <div className="space-y-2.5 border-t border-line p-2.5">
                {grouped.nestedGroups.length > 0 && <div className="space-y-1">
                  <small className="block text-[11px] uppercase tracking-wide">Groups ({grouped.nestedGroups.length})</small>
                  <div className="space-y-1">
                    {grouped.nestedGroups.map(name => {
                      const sub = liveGroups.find(g => g.name === name)
                      return renderMemberButton(group, name, sub ? `${sub.kind} → ${sub.resolvedExit ?? sub.selectedProxy}` : 'Proxy group', null)
                    })}
                  </div>
                </div>}

                {grouped.exitBuckets.map(bucket => <div key={bucket.label} className="space-y-1">
                  <small className="block text-[11px] uppercase tracking-wide">{bucket.label} ({bucket.members.length})</small>
                  <div className="space-y-1">
                    {bucket.members.map(({ name, exit }) => renderMemberButton(
                      group,
                      name,
                      exit ? `${exit.server}:${String(exit.port)}` : 'Provider exit',
                      exit,
                    ))}
                  </div>
                </div>)}

                {grouped.builtIns.length > 0 && <div className="space-y-1">
                  <small className="block text-[11px] uppercase tracking-wide">Built-in</small>
                  <div className="grid grid-cols-2 gap-1.5">
                    {grouped.builtIns.map(name => renderMemberButton(
                      group, name, name.toUpperCase() === 'DIRECT' ? 'Direct Mac' : 'Drop', null,
                    ))}
                  </div>
                </div>}
              </div>}
            </section>
          })}
        </div>}
    </div>}

    {tab === 'yaml' && <div className="space-y-2.5">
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
      </div> : <p className="text-xs">Configuration detail requires Administer.</p>}
    </div>}
  </aside>
}
