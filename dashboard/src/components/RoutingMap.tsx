import { useEffect, useMemo, useState, type KeyboardEvent } from 'react'
import type {
  ApiFailure, ApiResult, ProxyGroupSummaryDto, RouteTraceResultDto, RoutingGroupMapEntryDto,
  RoutingMapSnapshotDto, SelectProxyResultDto,
} from '../api.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { protocolLabels } from '../lib/address.ts'
import { hasCapability } from '../lib/permissions.ts'
import { connectedPath, routingLayout, ruleId } from '../lib/routingLayout.ts'
import { tip, tips } from '../lib/tooltips.ts'
import { Badge, ScopeTag } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { Card } from '../ui/Card.tsx'
import { CliHint } from '../ui/CliHint.tsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.tsx'
import { Kv } from '../ui/Kv.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import { Table } from '../ui/Table.tsx'
import { Timestamp } from '../ui/Timestamp.tsx'
import { formatSelectProxyCommand } from './configPresentation.ts'
import { appendPage, routingIndex } from './routingMapModel.ts'

// Each resource refreshes independently. Session teardown aborts transport. Superseded reads
// lose their right to publish even if the older request returns after its replacement.
export function useReading<T>(read: () => Promise<ApiResult<T>>, tick: number | string, action: string, enabled = true) {
  const [retry, setRetry] = useState(0)
  const [state, setState] = useState<{ data?: T; error?: ApiFailure; token: string }>()
  const token = String(tick) + '/' + String(retry)
  useEffect(() => {
    if (!enabled) return
    let current = true
    void read().then(result => {
      if (!current) return
      setState(last => result.ok ? { data: result.data, token } :
        { ...(last?.data !== undefined && result.error.kind !== 'forbidden' ? { data: last.data } : {}), error: result.error, token })
    })
    return () => { current = false }
  }, [enabled, read, token])
  const refresh = () => { setRetry(i => i + 1) }
  const fresh = enabled && state?.token === token && !state.error
  const notice = !enabled ? null : state?.error ? <>
    <RefusalBanner action={action} error={state.error} onRetry={refresh} />
    {state.data !== undefined && <p>Showing the last reading for {action}.</p>}
  </> : !state ? <p role="status">Loading {action}…</p> : !fresh ? <small>Refreshing {action}…</small> : null
  return { data: enabled ? state?.data : undefined, notice, fresh, refresh }
}

const priority = (i: number) => String(i + 1).padStart(2, '0')
const shorten = (label: string, max: number) => label.length > max ? label.slice(0, max - 1) + '…' : label

export function SelectMember({ name, candidates, selected, refresh, disabled }: {
  name: string; candidates: string[]; selected: string | null; refresh: () => void; disabled: boolean
}) {
  const { api, session, connection } = useSession()
  const [pick, setPick] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<ApiResult<SelectProxyResultDto>>()
  const allowed = hasCapability(session, 'network.routing.select')
  if (!allowed) return null
  const locked = disabled || connection !== 'live' || busy
  const valid = pick && pick !== selected && candidates.includes(pick)
  async function submit() {
    if (locked || !valid || !hasCapability(session, 'network.routing.select')) return
    setConfirm(false)
    setBusy(true)
    setResult(undefined)
    const response = await api.selectProxy(name, pick)
    setResult(response)
    setBusy(false)
    setPick('')
    refresh()
  }
  return <div className="space-y-2">
    <div className="actions">
      <select aria-label={'Member of ' + name} value={pick} disabled={locked} onChange={event => { setPick(event.target.value) }}>
        <option value="">Choose member</option>
        {candidates.map(c => <option key={c} value={c} disabled={c === selected}>{c}</option>)}
      </select>
      <Button variant="secondary" immediate disabled={locked || !valid} busy={busy} onClick={() => { setConfirm(true) }}>Switch proxy</Button>
      <ScopeTag kind="live">Applies immediately</ScopeTag>
    </div>
    <ConfirmDialog open={confirm && !!valid && !locked} immediate title="Switch active proxy?" confirmLabel="Switch proxy"
      onClose={() => { setConfirm(false) }} onConfirm={() => { void submit() }}>
      <div className="space-y-2.5">
        <p>{name} · {selected || 'Unresolved'} → {pick}. This changes live routing and pauses automatic recovery for 120 s.</p>
        <CliHint command={formatSelectProxyCommand(name, pick)} />
      </div>
    </ConfirmDialog>
    {result && (result.ok ? <p role="status">{result.data.selectionSource} · {result.data.selectedProxy} · version {result.data.selectionVersion}
      {result.data.manualOverridePauseUntilUtc && <> · Recovery paused until <Timestamp value={result.data.manualOverridePauseUntilUtc} /></>}</p>
      : <RefusalBanner action="Switch proxy" error={result.error} />)}
  </div>
}

function QuickSelect({ group, index, refresh, disabled }: {
  group: RoutingGroupMapEntryDto; index: ReturnType<typeof routingIndex>; refresh: () => void; disabled: boolean
}) {
  const { api, session, routingTick } = useSession()
  const detailed = hasCapability(session, 'network.routing.read_detail')
  const live = useReading(api.listProxyGroups, routingTick, 'live groups', !detailed)
  const [id, setId] = useState('')
  // Restricted map IDs are positional aliases. Never guess a control address from an alias or row order.
  const selected = live.data?.find(g => g.id === id)
  if (detailed) return <SelectMember name={group.label} candidates={group.memberRefs.map(index.label)}
    selected={group.selectedRef ? index.label(group.selectedRef) : null} refresh={refresh} disabled={disabled} />
  return <>
    {live.notice}
    <label>Map names are hidden. Choose the live group by name.
      <select value={id} onChange={event => { setId(event.target.value) }}>
        <option value="">Live group</option>
        {live.data?.filter(g => g.kind === 'Select').map(g => <option key={g.id} value={g.id}>{g.name}</option>)}
      </select>
    </label>
    {selected && <LiveSelection key={selected.id} group={selected} disabled={disabled || !live.fresh}
      refresh={() => { live.refresh(); refresh() }} />}
  </>
}

export function LiveSelection({ group, disabled, refresh }: {
  group: ProxyGroupSummaryDto; disabled: boolean; refresh: () => void
}) {
  return <SelectMember name={group.name} candidates={group.candidates} selected={group.selectedProxy} disabled={disabled} refresh={refresh} />
}

function TraceResult({ trace }: { trace: RouteTraceResultDto }) {
  return <div className="space-y-2">
    <div role="status" className="actions">
      <Badge tone={trace.outcome === 'Matched' ? 'ok' : 'warn'}>{trace.outcome}</Badge>
      {trace.routingMode === 'Global' && trace.outcome === 'Matched' && trace.winningRuleIndex === null
        ? <Badge tone="ok">Global</Badge>
        : trace.winningRuleIndex !== null && <>Rule {priority(trace.winningRuleIndex)}</>}
      <strong>{[...trace.groupChain, trace.resolvedDestination].filter(Boolean).join(' → ')}</strong>
      {trace.routingMode === 'Global' && trace.missingEvidence.includes('LiveGlobalSelection') && <small>(configured default)</small>}
      {trace.destinationStatus} · {trace.routingMode} · Revision {trace.sourceRevision ?? '—'}
    </div>
    {trace.localAddressBypass && <p>Local address bypasses the ordered rules.</p>}
    {trace.missingEvidence.length > 0 && <p>Missing evidence · {trace.missingEvidence.join(', ')}</p>}
    {trace.unsupportedPredicates.length > 0 && <p>Unsupported · {trace.unsupportedPredicates.join(', ')}</p>}
    {trace.skippedMatchingRuleIndices.length > 0 && <p>Also matched but skipped · {trace.skippedMatchingRuleIndices.map(priority).join(', ')}</p>}
    <details><summary>Predicate trace · {trace.evaluatedSteps.length}</summary>
      <div className="max-h-72 overflow-auto">
        <Table caption="Predicate trace" headers={['Priority', 'Condition', 'Result', 'Reason', 'Target']}>
          {trace.evaluatedSteps.map((step, i) => <tr key={i}><td>{priority(step.ruleIndex)}</td><td>{step.kind}</td>
            <td>{step.evaluation}</td><td>{step.reasonCode}</td><td>{step.target}</td></tr>)}
        </Table>
      </div>
    </details>
  </div>
}

export function TestRoute({ revision, onMatch, draft }: {
  revision: number | null; onMatch?: (index: number | null) => void; draft?: string
}) {
  const { api, session } = useSession()
  const [results, setResults] = useState<ApiResult<RouteTraceResultDto>[]>([])
  const [busy, setBusy] = useState(false)
  const [query, setQuery] = useState('')
  if (!hasCapability(session, 'network.routing.trace')) return null
  async function test(form: HTMLFormElement) {
    if (busy || !hasCapability(session, 'network.routing.trace')) return
    const fields = new FormData(form)
    function field(name: string) {
      const value = fields.get(name)
      return typeof value === 'string' ? value.trim() : ''
    }
    const request = { input: field('input'), network: field('network') || null, processName: field('process') || null,
      dstPort: Number(field('port')) || null, baseRevision: revision }
    setBusy(true)
    setResults([])
    const answers = await Promise.all([api.traceRoute(request),
      ...(draft ? [api.traceRoute({ ...request, draftCanonicalSnapshotJson: draft })] : [])])
    setBusy(false)
    setQuery([request.input, request.network, request.dstPort, request.processName].filter(Boolean).join(' · '))
    setResults(answers)
    const last = answers.at(-1)
    onMatch?.(last?.ok ? last.data.winningRuleIndex : null)
  }
  return <div className="space-y-3">
    <form className="actions" onSubmit={event => { event.preventDefault(); void test(event.currentTarget) }}>
      <input className="min-w-0 grow" data-filter name="input" aria-label="Host, domain or destination IP" required maxLength={253}
        autoComplete="off" placeholder="Host, domain or destination IP" spellCheck={false} />
      <input className="w-25" name="port" aria-label="Destination port" type="number" min={1} max={65535} placeholder="Port" />
      <select name="network" aria-label="Network"><option value="">Network</option><option>tcp</option><option>udp</option></select>
      <input className="w-40" name="process" aria-label="Process name" placeholder="Process name" autoComplete="off" />
      <Button type="submit" variant="primary" busy={busy} tooltip={tips.routing.testRoute} tooltipAlign="end">Test route</Button>
    </form>
    {results.length > 0 && <p>{query}</p>}
    <div className="card-grid">{results.map((result, i) => <div key={i} className="min-w-0">
      {draft && <h3>{i ? 'Draft' : 'Active'}</h3>}
      {result.ok ? <TraceResult trace={result.data} /> : <RefusalBanner action="Test route" error={result.error} />}
    </div>)}</div>
  </div>
}

type Props = {
  snapshot: RoutingMapSnapshotDto
  refresh: () => void
  disabled: boolean
  draft?: string
  allowList?: boolean
  initialView?: 'map' | 'list'
  readOnly?: boolean
  onOpenConfig?: () => void
}

export function RoutingMap({
  snapshot, refresh, disabled, draft, allowList = true, initialView = 'map', readOnly = false, onOpenConfig,
}: Props) {
  const { api, session } = useSession()
  const [extra, setExtra] = useState<RoutingMapSnapshotDto>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiFailure>()
  const [list, setList] = useState(initialView === 'list')
  const [revealedMode, setRevealedMode] = useState<string | null>(null)
  const [selected, setSelected] = useState<string | null>(null)
  const [filter, setFilter] = useState('')
  const [target, setTarget] = useState('')
  const data = useMemo(() => extra?.snapshotId === snapshot.snapshotId
    ? { ...snapshot, rules: extra.rules, truncated: extra.truncated, nextCursor: extra.nextCursor } : snapshot, [extra, snapshot])
  const layout = useMemo(() => routingLayout(data), [data])
  const index = useMemo(() => routingIndex(data), [data])
  const rules = useMemo(() => new Map(data.rules.map(rule => [ruleId(rule.ruleIndex), rule])), [data])
  const { groups, destinations, label, path } = index
  const connected = selected ? connectedPath(layout, selected) : new Set<string>()
  const group = selected ? groups.get(selected) : undefined
  const destination = selected ? destinations.get(selected) : undefined
  const rule = selected ? rules.get(selected) : undefined
  const detail = hasCapability(session, 'network.routing.read_detail')
  const toggle = (id: string) => { setSelected(old => old === id ? null : id) }
  function activate(event: KeyboardEvent, id: string) {
    if (event.key === 'Enter' || event.key === ' ') {
      event.preventDefault()
      toggle(id)
    }
  }
  async function more() {
    if (busy || !data.nextCursor) return
    setBusy(true)
    const result = await api.getRoutingMap(data.nextCursor)
    setBusy(false)
    const merged = result.ok ? appendPage(data, result.data) : null
    setError(result.ok ? undefined : result.error)
    if (merged) setExtra(merged)
    else if (result.ok || result.error.status === 409) {
      setExtra(undefined)
      setSelected(null)
      refresh()
    }
  }
  const count = layout.counts
  const paused = !draft && data.routingMode !== 'Rule'
  const rulesCollapsed = paused && revealedMode !== data.routingMode
  const showList = allowList && list
  const visible = showList && !rulesCollapsed ? data.rules.filter(row => {
    const { chain, destination: end } = path(row.targetRef)
    return (!target || chain.has(target) || end?.id === target) &&
      [priority(row.ruleIndex), row.matcherSummary, row.matchValue, ...Array.from(chain, label), end?.label, end?.protocol,
        end?.serverHost, end?.port].join(' ').toLowerCase().includes(filter.toLowerCase())
  }) : []
  const highlight = (id: string) => !connected.size ? '' : connected.has(id) ? ' active' : ' dim'
  const cardActions = (allowList || onOpenConfig || paused) ? <div className="actions">
    {allowList && !rulesCollapsed && <div className="actions" role="group" aria-label="Routing view">
      {['Map', 'List'].map((view, i) => <Button key={view} aria-pressed={list === !!i}
        tooltip={i === 0 ? tips.routing.mapView : tips.routing.listView} tooltipAlign="end"
        variant={list === !!i ? 'primary' : 'ghost'} onClick={() => { setList(!!i) }}>{view}</Button>)}
    </div>}
    {paused && <Button variant={rulesCollapsed ? 'secondary' : 'ghost'} aria-expanded={!rulesCollapsed}
      onClick={() => { setRevealedMode(rulesCollapsed ? data.routingMode : null) }}>
      {rulesCollapsed ? 'Show paused rules' : 'Hide rules'}
    </Button>}
    {((allowList && !rulesCollapsed) || paused) && onOpenConfig && <span className="action-divider" aria-hidden="true" />}
    {onOpenConfig && <Button variant="ghost" tooltip={tips.routing.editInConfig} tooltipAlign="end" onClick={onOpenConfig}>Edit in Routing →</Button>}
  </div> : undefined
  return <Card className={paused ? 'border-dashed border-line/80' : ''}
    title={draft ? 'Draft routing'
      : paused ? <span className="inline-flex items-center gap-2"><span>Ordered rules</span><Badge tone="warn">Paused in {data.routingMode}</Badge></span>
      : showList ? 'Active rules' : 'Routing paths'}
    {...(cardActions ? { actions: cardActions } : {})}>
    <div className="between"><p>{count.shown} of {count.rules} rules · {count.groups} {count.groups === 1 ? 'group' : 'groups'} · {count.exits} {count.exits === 1 ? 'proxy' : 'proxies'} · {count.direct} direct · {count.reject} rejected</p>
      <Badge tone={data.freshness === 'Live' ? 'ok' : 'warn'} tooltip={tips.routing.freshness} tooltipAlign="end">{data.freshness} · {data.routingMode}</Badge></div>
    {data.routingMode !== 'Rule' && <div className="notice tone-warn">
      <span>
        {data.routingMode === 'Global' && data.globalRouting
          ? <>Global mode active — all traffic routes via <strong>
              {[
                ...(data.globalRouting.groupChain.length ? data.globalRouting.groupChain : (data.globalRouting.selectedTarget ?? data.globalRouting.configuredTarget) ? [data.globalRouting.selectedTarget ?? data.globalRouting.configuredTarget] : []),
                ...(data.globalRouting.resolvedExit ? [data.globalRouting.resolvedExit] : []),
              ].filter((part, idx, arr) => Boolean(part) && arr.indexOf(part) === idx).join(' → ') || 'Unresolved'}
            </strong>. Ordered rules below are paused.</>
          : <>Ordered rules are inactive in {data.routingMode} mode.</>}
      </span>
    </div>}
    {!detail && <p>Names, rule conditions and server details are hidden at this permission level.</p>}
    <TestRoute {...(draft ? { draft } : {})} key={data.snapshotId} revision={data.activeRevision} onMatch={i => {
      setFilter(''); setTarget(''); setSelected(i === null ? null : ruleId(i))
    }} />
    {rulesCollapsed ? <p className="text-xs">
      {count.rules} saved {count.rules === 1 ? 'rule is' : 'rules are'} paused while Routing Mode is {data.routingMode}. Expand above to inspect them, or use Test route to verify how traffic routes.
    </p> : <div className={paused ? 'space-y-3 opacity-75 hover:opacity-100 focus-within:opacity-100 transition-opacity' : 'space-y-3'}>
    {showList ? <>
      <div className="actions">
        <input type="search" value={filter} placeholder="Find rule, group, protocol or port" aria-label="Filter rules" className="grow"
          onChange={event => { setFilter(event.target.value) }} />
        <select aria-label="Filter by group or destination" value={target} onChange={event => { setTarget(event.target.value) }}>
          <option value="">All paths</option>
          {[...data.groups, ...data.destinations].map(d => <option key={d.id} value={d.id}>{d.label}</option>)}
        </select>
        <small>{visible.length} matches</small>
      </div>
      <div className="max-h-[60vh] overflow-auto">
        <Table caption="Ordered traffic rules" headers={[
          { label: 'Priority', tooltip: tips.routing.colPriority },
          { label: 'Matcher', tooltip: tips.routing.colMatcher },
          { label: 'Groups', tooltip: tips.routing.colGroups },
          { label: 'Destination', tooltip: tips.routing.colDestination },
          { label: 'Connection', tooltip: tips.routing.colConnection, align: 'end' },
        ]}>
          {visible.map(row => {
            const id = ruleId(row.ruleIndex)
            const route = path(row.targetRef)
            const end = route.destination
            return <tr key={id} className={connected.size && !connected.has(id) ? 'opacity-50' : ''}>
              <td><Button data-list-item aria-pressed={id === selected} variant={id === selected ? 'primary' : 'secondary'}
                onClick={() => { toggle(id) }}>{priority(row.ruleIndex)}</Button></td>
              <td className="min-w-36">
                <span className="inline-flex flex-wrap items-center gap-1.5">
                  <span className="kind-pill">{row.matcherSummary}</span>
                  {!draft && row.matchValue && <code className="text-xs text-ink">{row.matchValue}</code>}
                  {!draft && row.noResolve && <span className="nr-tag" {...tip(tips.rules.noResolve)}>no-resolve</span>}
                </span>
              </td>
              <td>{Array.from(route.chain, ref => <Button key={ref} variant="ghost" onClick={() => { toggle(ref) }}>{label(ref)}</Button>)}</td>
              <td>{end ? <Button variant="ghost" onClick={() => { toggle(end.id) }}>{end.label}</Button> : 'Unresolved'}</td>
              <td>{[end?.protocol ? protocolLabels[end.protocol] : null, end?.serverHost, end?.port].filter(Boolean).join(' · ') || '—'}</td>
            </tr>
          })}
        </Table>
      </div>
    </> : <div className="flow-board max-h-[60vh] rounded-xl border border-line">
      <svg viewBox={['0 -34', layout.width, layout.height + 34].join(' ')} role="group" aria-label="Configured routing paths">
        <g fill="#ababaf" fontSize="13" fontWeight="600">
          <text x="12" y="-10">Traffic rules · first match</text><text x="412" y="-10">Proxy groups</text>
          <text x="760" y="-10">Proxies &amp; destinations</text>
        </g>
        {layout.ribbons.map(ribbon => <path key={ribbon.from} d={ribbon.d} data-tone={ribbon.tone}
          className={'flow-ribbon' + highlight(ribbon.from)} onClick={() => { toggle(ribbon.from) }}>
          <title>{label(ribbon.from)} → {label(ribbon.to)}</title></path>)}
        {layout.nodes.map(node => {
          const { id, x, y, width, height } = node
          const r = rules.get(id), g = groups.get(id), d = destinations.get(id)
          const sub = r ? (r.kind ?? r.matcherSummary) + (r.noResolve ? ' · NoResolve' : '') : g ? g.kind + ' · ' + g.selectionSource
            : d?.protocol ? protocolLabels[d.protocol] + ' · ' + String(d.port ?? '—') : d?.kind ?? ''
          const title = (r ? priority(r.ruleIndex) + '   ' : '') + node.label
          return <g className={'flow-node' + highlight(id)} key={id} data-tone={node.tone}
            role="button" aria-pressed={selected === id} aria-label={title + ' · ' + sub} tabIndex={0} data-list-item
            onClick={() => { toggle(id) }} onKeyDown={event => { activate(event, id) }}>
            <title>{title} · {sub}</title>
            <rect x={x} y={y} rx={9} width={width} height={height} />
            <circle cx={x + 14} cy={y + 23} r={selected === id ? 6 : 4} fill="currentColor" />
            <text x={x + 28} y={y + 19} fontWeight="600">{shorten(title, Math.floor((width - 38) / 8))}</text>
            <text x={x + 28} y={y + 36} opacity=".68">{sub}</text>
          </g>
        })}
      </svg>
    </div>}
    {error && <RefusalBanner action="Load more rules" error={error} />}
    <div className="between"><small>Configured paths · No traffic measured</small>
      {data.truncated && <Badge tone="warn">Partial · {data.rules.length} loaded</Badge>}
      {data.nextCursor && <Button disabled={disabled} busy={busy} tooltip={tips.routing.loadMore} tooltipAlign="end" onClick={() => { void more() }}>Load more rules</Button>}
    </div>
    {selected && <div className="space-y-3 rounded-xl border border-line bg-raised p-4">
      <div className="between"><h3>{rule ? 'Rule ' + priority(rule.ruleIndex) : label(selected)}</h3>
        <Button data-clear-selection variant="ghost" onClick={() => { setSelected(null) }}>Clear selection · Esc</Button></div>
      {rule && <Kv rows={[[ 'Matcher', [rule.matcherSummary, !draft && rule.matchValue, !draft && rule.noResolve && 'NoResolve'].filter(Boolean).join(' · ')],
        ['Target', rule.targetKind + ' · ' + label(rule.targetRef)], ['Path', path(rule.targetRef).text]]} />}
      {group && <>
        <Kv rows={[[ 'Selection', <Badge tone={group.selectionSource === 'Observed' ? 'ok' : 'warn'}>{group.selectionSource}</Badge>],
          ['Kind', group.kind], ['Observed', <Timestamp value={group.selectedObservedAtUtc} />], ['Members', group.memberRefs.map(label).join(', ')],
          ['Path', path(group.id).text], ['Resolution', group.resolutionStatus]]} />
        {!readOnly && !draft && group.kind === 'Select' && hasCapability(session, 'network.routing.select') &&
          <QuickSelect key={group.id} group={group} index={index} disabled={disabled} refresh={refresh} />}
      </>}
      {destination && <Kv rows={[[ 'Destination', destination.kind], ['Protocol', destination.protocol],
        ['Server', destination.serverHost], ['Port', destination.port], ['Referring rules', destination.referringRuleCount],
        ['Member of', data.groups.filter(g => g.memberRefs.includes(destination.id)).map(g => g.label).join(', ') || '—']]} />}
      {!destination && !group && !rule && <p>Load more rules to inspect this match.</p>}
    </div>}
    </div>}
    {draft ? <small>Preview only · Live group selections are excluded.</small> : <small className="block">Configuration <Timestamp value={data.configUpdatedAtUtc} /> · Selections <Timestamp value={data.selectionObservedAtUtc} />
      {' · '}Active {data.activeRevision ?? '—'} · Effective {data.effectiveRevision ?? '—'}</small>}
  </Card>
}
