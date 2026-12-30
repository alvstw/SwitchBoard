import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  canonicalEnums as e, type ApiResult, type ConfigSnapshot, type MatcherFields, type ProxyGroupSummaryDto,
  type RouteTraceResultDto, type RuleFields,
} from '../api.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { hasCapability } from '../lib/permissions.ts'
import { tip, tips } from '../lib/tooltips.ts'
import { Badge } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import { enumLabel } from './configEditorModel.ts'
import { limits } from './configEditorSchema.ts'
import {
  buildOverrideRuleForInput, formatRuleLine, formatRulesBulk, friendlyRuleKind, insertRuleAboveFallback,
  parseRuleLine, parseRulesBulk, parseSmartRuleInput, reorderOrderedRule, replaceFallbackTarget,
  resolveLiveTarget, splitFallbackRule,
} from './configPresentation.ts'
import { RoutingMap } from './RoutingMap.tsx'
import { draftPaths } from './routingMapModel.ts'

type RulesSubView = 'visual' | 'flow' | 'bulk'

const COMPOSER_KINDS: { kind: MatcherFields['kind']; label: string; placeholder: string; supportsNoResolve?: boolean }[] = [
  { kind: e.RuleKind.DomainSuffix, label: 'Domain & subdomains', placeholder: 'claude.ai' },
  { kind: e.RuleKind.Domain, label: 'Exact domain', placeholder: 'api.example.com' },
  { kind: e.RuleKind.DomainKeyword, label: 'Domain keyword', placeholder: 'telemetry' },
  { kind: e.RuleKind.IpCidr, label: 'IPv4 subnet (CIDR)', placeholder: '10.0.0.0/8', supportsNoResolve: true },
  { kind: e.RuleKind.IpCidr6, label: 'IPv6 subnet (CIDR6)', placeholder: 'fc00::/7', supportsNoResolve: true },
  { kind: e.RuleKind.GeoIp, label: 'Country / GeoIP', placeholder: 'CN', supportsNoResolve: true },
  { kind: e.RuleKind.GeoSite, label: 'GeoSite category', placeholder: 'apple' },
  { kind: e.RuleKind.RuleSet, label: 'Rule set', placeholder: 'ad-block' },
  { kind: e.RuleKind.ProcessName, label: 'App / Process', placeholder: 'curl' },
  { kind: e.RuleKind.DstPort, label: 'Destination port', placeholder: '443' },
  { kind: e.RuleKind.Network, label: 'Transport (tcp/udp)', placeholder: 'udp' },
]

const PRESETS: { label: string; rule: RuleFields }[] = [
  { label: '+ Bypass 10.0.0.0/8', rule: { target: 'DIRECT', matcher: { kind: e.RuleKind.IpCidr, value: '10.0.0.0/8', noResolve: true, conditions: null } } },
  { label: '+ Bypass 192.168.0.0/16', rule: { target: 'DIRECT', matcher: { kind: e.RuleKind.IpCidr, value: '192.168.0.0/16', noResolve: true, conditions: null } } },
  { label: '+ Bypass *.local', rule: { target: 'DIRECT', matcher: { kind: e.RuleKind.DomainSuffix, value: 'local', noResolve: false, conditions: null } } },
]

function matcherWireKind(matcher: MatcherFields): string {
  switch (matcher.kind) {
    case e.RuleKind.Domain: return 'DOMAIN'
    case e.RuleKind.DomainSuffix: return 'DOMAIN-SUFFIX'
    case e.RuleKind.DomainKeyword: return 'DOMAIN-KEYWORD'
    case e.RuleKind.IpCidr: return 'IP-CIDR'
    case e.RuleKind.IpCidr6: return 'IP-CIDR6'
    case e.RuleKind.GeoIp: return 'GEOIP'
    case e.RuleKind.GeoSite: return 'GEOSITE'
    case e.RuleKind.RuleSet: return 'RULE-SET'
    case e.RuleKind.ProcessName: return 'PROCESS-NAME'
    case e.RuleKind.Network: return 'NETWORK'
    case e.RuleKind.DstPort: return 'DST-PORT'
    case e.RuleKind.Match: return 'MATCH'
    case e.RuleKind.And: return 'AND'
    case e.RuleKind.Or: return 'OR'
    case e.RuleKind.Not: return 'NOT'
  }
}

export function GroupedTargetSelect({
  value, config, liveGroups, ariaLabel, disabled = false, onChange,
}: {
  value: string
  config: ConfigSnapshot
  liveGroups: readonly ProxyGroupSummaryDto[]
  ariaLabel: string
  disabled?: boolean
  onChange: (next: string) => void
}) {
  const groupNames = config.proxyGroups.map(g => g.name).filter(Boolean)
  const exitNames = config.exits.map(x => x.name).filter(Boolean)
  const known = new Set(['DIRECT', 'REJECT', ...groupNames, ...exitNames])
  const info = resolveLiveTarget(value, liveGroups, config.proxyGroups)
  return <select aria-label={ariaLabel} value={value} disabled={disabled} className={'target-select target-' + info.tone}
    onChange={ev => { onChange(ev.target.value) }}>
    {!known.has(value) && <option value={value}>Missing · {value}</option>}
    {groupNames.length > 0 && <optgroup label="Proxy Groups">
      {groupNames.map(name => <option key={'g:' + name} value={name}>{name}</option>)}
    </optgroup>}
    <optgroup label="Built-in Actions">
      <option value="DIRECT">DIRECT</option>
      <option value="REJECT">REJECT</option>
    </optgroup>
    {exitNames.length > 0 && <optgroup label="Proxies">
      {exitNames.map(name => <option key={'x:' + name} value={name}>{name}</option>)}
    </optgroup>}
  </select>
}

export function RuleRoutingWorkspace({
  config, revision, liveGroups, latencies, disabled, onChangeRules, renderPredicateEditor, onOpenRuleProviders,
}: {
  config: ConfigSnapshot
  revision: number
  liveGroups: readonly ProxyGroupSummaryDto[]
  latencies: Readonly<Record<string, number | 'error'>>
  disabled: boolean
  onChangeRules: (next: RuleFields[]) => void
  renderPredicateEditor: (rule: RuleFields, onChangeMatcher: (matcher: MatcherFields) => void) => ReactNode
  onOpenRuleProviders?: () => void
}) {
  const { api, session } = useSession()
  const [view, setView] = useState<RulesSubView>('visual')
  const [filterText, setFilterText] = useState('')
  const [filterTarget, setFilterTarget] = useState('ALL')
  const [editingIndex, setEditingIndex] = useState<number | null>(null)
  const [dragIndex, setDragIndex] = useState<number | null>(null)
  const [dragOverIndex, setDragOverIndex] = useState<number | null>(null)

  // Simple quick-add & progressive composer state
  const [quickInput, setQuickInput] = useState('')
  const [quickTarget, setQuickTarget] = useState(() => config.proxyGroups[0]?.name || 'DIRECT')
  const [quickError, setQuickError] = useState('')
  const [optionsOpen, setOptionsOpen] = useState(false)
  const [composerKind, setComposerKind] = useState<MatcherFields['kind']>(e.RuleKind.DomainSuffix)
  const [composerNoResolve, setComposerNoResolve] = useState(false)

  // Bulk editor state
  const [bulkText, setBulkText] = useState('')
  const [bulkError, setBulkError] = useState('')

  // On-demand Route Simulator state (collapsed by default)
  const [simOpen, setSimOpen] = useState(false)
  const [simHost, setSimHost] = useState('')
  const [simProcess, setSimProcess] = useState('')
  const [simBusy, setSimBusy] = useState(false)
  const [simResult, setSimResult] = useState<ApiResult<RouteTraceResultDto> | null>(null)
  const mountedRef = useRef(true)
  const traceSeqRef = useRef(0)

  useEffect(() => {
    mountedRef.current = true
    return () => { mountedRef.current = false }
  }, [])

  const canTrace = hasCapability(session, 'network.routing.trace')
  const { ordered, fallback } = useMemo(() => splitFallbackRule(config.rules), [config.rules])
  const paths = useMemo(() => view === 'flow' && config.basic.mode === e.RoutingMode.Rule
    ? draftPaths(config, revision) : null, [config, revision, view])

  const defaultProxyTarget = config.proxyGroups[0]?.name || 'DIRECT'
  const effectiveTarget = (['DIRECT', 'REJECT', ...config.proxyGroups.map(g => g.name), ...config.exits.map(x => x.name)]
    .includes(quickTarget) ? quickTarget : defaultProxyTarget)

  const filterTargets = useMemo(() => {
    const counts = new Map<string, number>()
    for (const r of ordered) counts.set(r.target, (counts.get(r.target) ?? 0) + 1)
    const primary = [defaultProxyTarget, 'DIRECT', 'REJECT'].filter((t, i, arr) => t && arr.indexOf(t) === i)
    return primary.map(target => ({ target, count: counts.get(target) ?? 0 }))
  }, [ordered, defaultProxyTarget])

  const visibleOrdered = useMemo(() => ordered
    .map((rule, index) => ({ rule, index, line: formatRuleLine(rule) }))
    .filter(row => {
      if (filterTarget !== 'ALL' && row.rule.target !== filterTarget) return false
      if (!filterText.trim()) return true
      return row.line.toLowerCase().includes(filterText.toLowerCase())
    }), [ordered, filterTarget, filterText])

  const matchedRuleIndex = simResult?.ok ? simResult.data.winningRuleIndex : null
  const matchedFallback = fallback !== null && matchedRuleIndex === ordered.length

  async function runTrace() {
    const input = simHost.trim()
    if (!input || simBusy || !canTrace) return
    const seq = ++traceSeqRef.current
    setSimBusy(true)
    const response = await api.traceRoute({
      input,
      processName: simProcess.trim() || null,
      baseRevision: revision,
      draftCanonicalSnapshotJson: JSON.stringify(config),
    })
    if (!mountedRef.current || seq !== traceSeqRef.current) return
    setSimResult(response)
    setSimBusy(false)
  }

  function addOverride(target: string) {
    const rule = buildOverrideRuleForInput(simHost, target)
    if (!rule || config.rules.length >= limits.rules) return
    onChangeRules(insertRuleAboveFallback(config.rules, rule, true))
    setEditingIndex(cur => cur === null ? null : cur + 1)
    setSimResult(null)
  }

  function submitQuick(atTop = false) {
    const raw = quickInput.trim()
    if (!raw || config.rules.length >= limits.rules) return
    const parsed = parseSmartRuleInput(raw, effectiveTarget)
    if (!parsed.ok) {
      setQuickError(parsed.error)
      return
    }
    if (parsed.rule.matcher.kind === e.RuleKind.Match) {
      onChangeRules(replaceFallbackTarget(config.rules, parsed.rule.target))
      setQuickInput('')
      setQuickError('')
      return
    }
    setQuickError('')
    onChangeRules(insertRuleAboveFallback(config.rules, parsed.rule, atTop))
    if (atTop) setEditingIndex(cur => cur === null ? null : cur + 1)
    setQuickInput('')
  }

  function submitGuided(atTop: boolean) {
    const raw = quickInput.trim()
    if (!raw || config.rules.length >= limits.rules) return
    if (raw.includes(',')) {
      const parsed = parseRuleLine(raw)
      if (!parsed.ok) {
        setQuickError(parsed.error)
        return
      }
      if (parsed.rule.matcher.kind === e.RuleKind.Match) {
        onChangeRules(replaceFallbackTarget(config.rules, parsed.rule.target))
        setQuickInput('')
        setQuickError('')
        return
      }
      setQuickError('')
      onChangeRules(insertRuleAboveFallback(config.rules, parsed.rule, atTop))
      if (atTop) setEditingIndex(cur => cur === null ? null : cur + 1)
      setQuickInput('')
      return
    }
    const kindMeta = COMPOSER_KINDS.find(k => k.kind === composerKind)
    const rule: RuleFields = {
      target: effectiveTarget,
      matcher: {
        kind: composerKind,
        value: raw,
        noResolve: Boolean(kindMeta?.supportsNoResolve && composerNoResolve),
        conditions: null,
      },
    }
    setQuickError('')
    onChangeRules(insertRuleAboveFallback(config.rules, rule, atTop))
    if (atTop) setEditingIndex(cur => cur === null ? null : cur + 1)
    setQuickInput('')
  }

  function addPreset(rule: RuleFields) {
    if (config.rules.length >= limits.rules) return
    const key = formatRuleLine(rule)
    if (config.rules.some(existing => formatRuleLine(existing) === key)) return
    onChangeRules(insertRuleAboveFallback(config.rules, rule, true))
    setEditingIndex(cur => cur === null ? null : cur + 1)
  }

  function applyBulk() {
    const parsed = parseRulesBulk(bulkText)
    if (!parsed.ok) {
      setBulkError(`Line ${String(parsed.line)}: ${parsed.error}`)
      return
    }
    const trailing = parsed.rules.at(-1)?.matcher.kind === e.RuleKind.Match
    const combined = trailing || !fallback ? parsed.rules : [...parsed.rules, fallback]
    if (combined.length > limits.rules) {
      setBulkError(`At most ${String(limits.rules)} rules are allowed.`)
      return
    }
    setBulkError('')
    setEditingIndex(null)
    onChangeRules(combined)
    setView('visual')
  }

  function resolvedHint(target: string): string | null {
    const info = resolveLiveTarget(target, liveGroups, config.proxyGroups)
    if (!info.resolvedExit) {
      const ms = info.tone === 'exit' ? latencies[target] : undefined
      return typeof ms === 'number' ? `${String(ms)} ms` : null
    }
    const ms = latencies[info.resolvedExit]
    return `→ ${info.resolvedExit}${typeof ms === 'number' ? ` · ${String(ms)} ms` : ''}`
  }

  const activeKindMeta = COMPOSER_KINDS.find(k => k.kind === composerKind) ?? COMPOSER_KINDS[0]

  return <div className="space-y-3">
    {config.basic.mode !== e.RoutingMode.Rule && <div className="notice tone-warn text-xs">
      <span>
        Ordered rules are paused while Routing Mode is <strong>{enumLabel(e.RoutingMode, config.basic.mode)}</strong>
        {config.basic.mode === e.RoutingMode.Global && config.basic.globalTarget
          ? <> (all traffic routes via <strong>{config.basic.globalTarget}</strong>)</>
          : null}. Switch Mode to Rule above to evaluate these rules.
      </span>
    </div>}

    {/* Single clean toolbar row */}
    <div className="between">
      <div className="actions">
        <div className="seg" role="group" aria-label="Filter rules by destination">
          <button type="button" aria-pressed={filterTarget === 'ALL'} {...tip(tips.rules.filterTarget, 'top', 'start')} onClick={() => { setFilterTarget('ALL') }}>
            All ({ordered.length})
          </button>
          {filterTargets.map(item => <button key={item.target} type="button" aria-pressed={filterTarget === item.target}
            {...tip(tips.rules.filterTarget)}
            onClick={() => { setFilterTarget(item.target) }}>
            {item.target} ({item.count})
          </button>)}
        </div>
        {view === 'visual' && <input type="search" data-filter aria-label="Filter rules" className="w-40 text-xs"
          placeholder="Search rules…" value={filterText} onChange={ev => { setFilterText(ev.target.value) }} />}
      </div>

      <div className="actions">
        {config.ruleProviders.length > 0 && onOpenRuleProviders && <Button variant="ghost" tooltip={tips.rules.ruleSets} onClick={onOpenRuleProviders}>
          Rule sets ({config.ruleProviders.length})
        </Button>}
        {canTrace && <Button variant={simOpen ? 'secondary' : 'ghost'} tooltip={tips.rules.testSite} aria-expanded={simOpen}
          onClick={() => { setSimOpen(open => !open) }}>
          Test a site
        </Button>}
        <div className="seg" role="tablist" aria-label="Rule routing views">
          <button type="button" role="tab" aria-selected={view === 'visual'} {...tip(tips.rules.viewList)} onClick={() => { setView('visual') }}>List</button>
          <button type="button" role="tab" aria-selected={view === 'flow'} {...tip(tips.rules.viewFlow)} onClick={() => { setView('flow') }}>Flow</button>
          <button type="button" role="tab" aria-selected={view === 'bulk'} {...tip(tips.rules.viewBulk, 'top', 'end')} onClick={() => {
            setBulkText(formatRulesBulk(ordered))
            setBulkError('')
            setView('bulk')
          }}>Bulk</button>
        </div>
      </div>
    </div>

    {/* On-demand Route Simulator */}
    {canTrace && simOpen && <div className="sim-bar">
      <form className="actions" onSubmit={ev => { ev.preventDefault(); void runTrace() }}>
        <span className="text-xs font-semibold text-blue">Test a site</span>
        <input className="min-w-44 grow font-mono text-xs" aria-label="Simulate host or IP"
          placeholder="Domain, host, or IP (e.g. api.openai.com)" value={simHost}
          onChange={ev => { traceSeqRef.current += 1; setSimBusy(false); setSimHost(ev.target.value); setSimResult(null) }} />
        <input className="w-32 font-mono text-xs" aria-label="Simulate process"
          placeholder="App (optional)" value={simProcess}
          onChange={ev => { traceSeqRef.current += 1; setSimBusy(false); setSimProcess(ev.target.value); setSimResult(null) }} />
        <Button type="submit" variant="primary" busy={simBusy} disabled={!simHost.trim()}>Test route</Button>
      </form>

      {simResult && !simResult.ok && <RefusalBanner action="Test route" error={simResult.error} />}
      {simResult?.ok && <div className="sim-result">
        <div className="actions">
          <Badge tone={simResult.data.outcome === 'Matched' ? 'ok' : 'warn'}>
            {simResult.data.winningRuleIndex !== null
              ? (simResult.data.winningRuleIndex === ordered.length && fallback ? 'Everything else' : `Rule #${String(simResult.data.winningRuleIndex + 1)}`)
              : simResult.data.outcome}
          </Badge>
          <strong className="font-mono text-xs">
            {[...simResult.data.groupChain, simResult.data.resolvedDestination].filter(Boolean).join(' → ') || simResult.data.destinationStatus}
          </strong>
          {simResult.data.resolvedDestination && typeof latencies[simResult.data.resolvedDestination] === 'number' &&
            <span className="font-mono text-xs text-ok">({latencies[simResult.data.resolvedDestination]} ms)</span>}
        </div>
        {!disabled && simHost.trim() && <div className="actions">
          <small>Override #1:</small>
          {defaultProxyTarget !== 'DIRECT' && <Button variant="secondary" onClick={() => { addOverride(defaultProxyTarget) }}>→ {defaultProxyTarget}</Button>}
          <Button variant="secondary" onClick={() => { addOverride('DIRECT') }}>→ DIRECT</Button>
          <Button variant="danger" onClick={() => { addOverride('REJECT') }}>→ REJECT</Button>
        </div>}
      </div>}
    </div>}

    {view === 'visual' && <>
      {/* Simple-first Quick-Add Bar with progressive Options drawer */}
      <form className="space-y-2 rounded-xl border border-line bg-raised p-2.5"
        onSubmit={ev => {
          ev.preventDefault()
          if (optionsOpen) submitGuided(false)
          else submitQuick(false)
        }}>
        <div className="quick-add-row">
          <input className="min-w-0 grow text-xs" aria-label="Add domain, IP, URL, or keyword" disabled={disabled}
            placeholder={optionsOpen ? (activeKindMeta?.placeholder ?? 'example.com') : 'Domain, IP, URL, or keyword…'}
            value={quickInput} onChange={ev => { setQuickInput(ev.target.value); setQuickError('') }} />
          <GroupedTargetSelect value={effectiveTarget} config={config} liveGroups={liveGroups}
            ariaLabel="New rule destination" disabled={disabled} onChange={setQuickTarget} />
          <Button type="submit" variant="primary" disabled={disabled || !quickInput.trim() || config.rules.length >= limits.rules}>
            + Add
          </Button>
          <Button type="button" variant="ghost" aria-expanded={optionsOpen}
            onClick={() => { setOptionsOpen(open => !open); setQuickError('') }}>
            {optionsOpen ? 'Options ▴' : 'Options ▾'}
          </Button>
        </div>

        {optionsOpen && <div className="space-y-2.5 border-t border-line pt-2.5">
          <div className="actions">
            <label className="actions text-xs text-secondary">
              Match type
              <select aria-label="Rule match type" disabled={disabled} value={composerKind}
                onChange={ev => { setComposerKind(Number(ev.target.value) as MatcherFields['kind']); setQuickError('') }}>
                {COMPOSER_KINDS.map(k => <option key={k.kind} value={k.kind}>{k.label}</option>)}
              </select>
            </label>
            {activeKindMeta?.supportsNoResolve && <label className="actions text-xs text-secondary">
              <input type="checkbox" checked={composerNoResolve} disabled={disabled}
                onChange={ev => { setComposerNoResolve(ev.target.checked) }} />
              Skip DNS lookup (no-resolve)
            </label>}
            <Button type="button" variant="secondary" disabled={disabled || !quickInput.trim() || config.rules.length >= limits.rules}
              onClick={() => { submitGuided(true) }}>+ Add at top (#1)</Button>
          </div>
          <div className="actions">
            <small>Presets:</small>
            {PRESETS.map(p => <button key={p.label} type="button" className="preset-chip" disabled={disabled}
              onClick={() => { addPreset(p.rule) }}>{p.label}</button>)}
            {config.ruleProviders.map(rp => rp.name && <button key={rp.id} type="button" className="preset-chip" disabled={disabled}
              onClick={() => {
                setComposerKind(e.RuleKind.RuleSet)
                setQuickInput(rp.name)
              }}>+ Rule set: {rp.name}</button>)}
          </div>
        </div>}

        {quickError && <p className="text-xs text-alert">{quickError}</p>}
      </form>

      {/* Calm Rule Rows */}
      <div className="max-h-[50vh] space-y-1.5 overflow-auto pr-1">
        {!visibleOrdered.length && <p className="rounded-lg border border-line bg-raised p-3 text-xs">No matching rules.</p>}
        {visibleOrdered.map(({ rule, index }) => {
          const isMatched = matchedRuleIndex === index
          const hint = resolvedHint(rule.target)
          const wireKind = matcherWireKind(rule.matcher)
          const patternText = rule.matcher.conditions
            ? formatRuleLine(rule).replace(new RegExp(`,${rule.target.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}$`), '')
            : (rule.matcher.value ?? '')
          return <div key={index}
            draggable={!disabled}
            onDragStart={() => { if (!disabled) setDragIndex(index) }}
            onDragOver={ev => { if (disabled) return; ev.preventDefault(); setDragOverIndex(index) }}
            onDragLeave={() => { setDragOverIndex(cur => cur === index ? null : cur) }}
            onDrop={ev => {
              ev.preventDefault()
              if (disabled) return
              if (dragIndex !== null && dragIndex !== index) {
                onChangeRules(reorderOrderedRule(config.rules, dragIndex, index))
                setEditingIndex(null)
              }
              setDragIndex(null)
              setDragOverIndex(null)
            }}
            onDragEnd={() => { setDragIndex(null); setDragOverIndex(null) }}
            className={'rule-item' + (isMatched ? ' rule-item-matched' : '') + (dragOverIndex === index ? ' rule-item-drop' : '')}>
            <div className="rule-row-grid">
              <span className="drag-handle" aria-hidden="true" {...tip(tips.rules.dragHandle, 'top', 'start')}>⋮⋮</span>
              <span className="font-mono text-xs text-secondary">#{index + 1}</span>
              <span className="kind-pill" title={wireKind}>{friendlyRuleKind(rule.matcher.kind)}</span>
              <div className="flex min-w-0 items-center gap-1.5">
                <code className="min-w-0 truncate text-xs text-ink" title={patternText}>{patternText || '—'}</code>
                {rule.matcher.noResolve && <span className="nr-tag" {...tip(tips.rules.noResolve)}>no-resolve</span>}
                {isMatched && <Badge tone="ok">Matched</Badge>}
              </div>
              <div className="flex items-center gap-1.5">
                <GroupedTargetSelect value={rule.target} config={config} liveGroups={liveGroups}
                  ariaLabel={`Route destination for rule ${String(index + 1)}`} disabled={disabled}
                  onChange={nextTarget => { onChangeRules(config.rules.with(index, { ...rule, target: nextTarget })) }} />
                {hint && <span className="hidden font-mono text-[11px] text-secondary lg:inline">{hint}</span>}
              </div>
              <div className="flex items-center gap-0.5">
                <Button variant="ghost" className="rule-act" aria-label="Move up" tooltip={tips.rules.moveUp} disabled={disabled || index === 0}
                  onClick={() => { onChangeRules(reorderOrderedRule(config.rules, index, index - 1)); setEditingIndex(null) }}>↑</Button>
                <Button variant="ghost" className="rule-act" aria-label="Move down" tooltip={tips.rules.moveDown} disabled={disabled || index === ordered.length - 1}
                  onClick={() => { onChangeRules(reorderOrderedRule(config.rules, index, index + 1)); setEditingIndex(null) }}>↓</Button>
                <Button variant="ghost" className="rule-act" tooltip={tips.rules.editRule} disabled={disabled} onClick={() => { setEditingIndex(editingIndex === index ? null : index) }}>
                  {editingIndex === index ? 'Done' : 'Edit'}
                </Button>
                <Button variant="ghost" className="rule-act" aria-label="Remove rule" tooltip={tips.rules.removeRule} tooltipAlign="end" disabled={disabled} onClick={() => {
                  onChangeRules(config.rules.toSpliced(index, 1))
                  setEditingIndex(cur => cur === null ? null : cur === index ? null : index < cur ? cur - 1 : cur)
                }}>×</Button>
              </div>
            </div>
            {editingIndex === index && <div className="mt-2.5 space-y-2.5 border-t border-line pt-2.5">
              <div className="between">
                <small className="font-mono">{wireKind}</small>
                <Button variant="secondary" disabled={disabled || index === 0}
                  onClick={() => { onChangeRules(reorderOrderedRule(config.rules, index, 0)); setEditingIndex(null) }}>
                  Move to top (#1)
                </Button>
              </div>
              <fieldset disabled={disabled} className="min-w-0 border-0 p-0">
                {renderPredicateEditor(rule, matcher => { onChangeRules(config.rules.with(index, { ...rule, matcher })) })}
              </fieldset>
            </div>}
          </div>
        })}
      </div>

      {/* Pinned Default Fallback */}
      <div className={'fallback-card' + (matchedFallback ? ' rule-item-matched' : '')}>
        <div className="actions">
          <Badge tooltip={tips.rules.fallback} tooltipAlign="start">Everything else</Badge>
          <span className="text-xs text-secondary">
            {fallback ? 'Unmatched traffic routes via' : 'No default fallback rule configured yet.'}
          </span>
          {matchedFallback && <Badge tone="ok">Matched</Badge>}
        </div>
        <div className="actions">
          {fallback ? <>
            <GroupedTargetSelect value={fallback.target} config={config} liveGroups={liveGroups}
              ariaLabel="Everything else destination" disabled={disabled}
              onChange={target => { onChangeRules(replaceFallbackTarget(config.rules, target)) }} />
            {resolvedHint(fallback.target) && <span className="font-mono text-xs text-secondary">{resolvedHint(fallback.target)}</span>}
          </> : <Button disabled={disabled} onClick={() => { onChangeRules(replaceFallbackTarget(config.rules, defaultProxyTarget)) }}>
            + Add fallback ({defaultProxyTarget})
          </Button>}
        </div>
      </div>
    </>}

    {view === 'flow' && (paths
      ? <RoutingMap key={JSON.stringify(config.rules)} snapshot={paths} draft={JSON.stringify(config)} allowList={false} disabled={false} refresh={() => undefined} />
      : <p className="rounded-lg border border-line bg-raised p-3 text-xs text-warn">
        {config.basic.mode === e.RoutingMode.Rule
          ? 'Resolve missing targets or duplicate proxy/group names to preview the draft routing flow.'
          : `Flow graph shows ordered rules in Rule mode (currently ${enumLabel(e.RoutingMode, config.basic.mode)}).`}
      </p>)}

    {view === 'bulk' && <div className="space-y-2.5">
      <p className="text-xs">Edit ordered rules in standard CSV syntax (one per line). Your default fallback ({fallback ? `Everything else → ${fallback.target}` : 'none'}) is kept automatically.</p>
      <textarea className="w-full font-mono text-xs" rows={14} aria-label="Bulk rules text" spellCheck={false}
        disabled={disabled} value={bulkText} onChange={ev => { setBulkText(ev.target.value); setBulkError('') }} />
      {bulkError && <p className="text-xs text-alert">{bulkError}</p>}
      <div className="actions">
        <Button variant="primary" disabled={disabled} onClick={applyBulk}>Apply text to draft</Button>
        <Button variant="ghost" onClick={() => { setView('visual') }}>Cancel</Button>
      </div>
    </div>}
  </div>
}
