import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  canonicalEnums as e, type ApiResult, type ApplyConfigRequest, type ConfigSnapshot, type ExitFields,
  type GroupFields, type MatcherFields, type MaterializedAssetDto, type NetworkConfigSummaryDto,
  type ProxyGroupSummaryDto, type SecretChangeDto, type ValidationResponse,
} from '../api.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { hasCapability } from '../lib/permissions.ts'
import type { StagedSetupDraft } from '../pages/types.ts'
import { Badge } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { Card } from '../ui/Card.tsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.tsx'
import { Dialog } from '../ui/Dialog.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import {
  addCondition, changeFor, cloneSnapshot, computeConfigDiff, createClientRequestKey, createItemId, createMatcher,
  enumLabel, move, retainChanges, sectionKeys, sections, setSecretChange, updateMatcher,
  updateSection, validSecretChangesForConfig, type Difference,
} from './configEditorModel.ts'
import { limits, maxDepth, parseSnapshot, withProtocol } from './configEditorSchema.ts'
import {
  Choice, EditExit, ExitCredential, Fields, formBoxClass as box, formFieldClass as field, Ordered,
  ProviderCredential,
} from './configFormFields.tsx'
import {
  groupExitsByProtocol, groupExitsByProxyGroup, proxyGroupKindHint, reconcileImportedSnapshot,
  requiresRestartHint, summarizeDifferences,
} from './configPresentation.ts'
import { FirstConfigSetup } from './FirstConfigSetup.tsx'
import { LiveExitsMatrix, LiveExitsRibbon, PolicyYamlView, useLiveRoutingControls } from './LiveExitsPanel.tsx'
import { RuleRoutingWorkspace } from './RuleRoutingWorkspace.tsx'

const emptyChanges: SecretChangeDto[] = []
const emptyAssets: MaterializedAssetDto[] = []
const listenerFields = ['proxyPort', 'httpPort', 'socksPort', 'allowLan', 'bindAddress', 'interfaceName']
const fakeFields = ['syntheticIpPool', 'syntheticIpBypassPatterns']

function Predicate({ root, node, path, change }: {
  root: MatcherFields; node: MatcherFields; path: number[]; change: (matcher: MatcherFields) => void
}) {
  const set = (m: MatcherFields | null) => { change(updateMatcher(root, path, m)) }
  const k = e.RuleKind
  const children = node.conditions
  const noResolve = node.kind === k.IpCidr || node.kind === k.IpCidr6 || node.kind === k.GeoIp
  return <div className="space-y-2 border-l border-edge pl-3">
    <div className="actions">
      <Choice values={k} value={node.kind} label="Condition" change={kind => { set(createMatcher(kind)) }}
        exclude={[k.Match, ...(path.length >= maxDepth ? [k.And, k.Or, k.Not] : [])]} />
      {!children && node.kind !== k.Match && <label className={field}>Value
        <input value={node.value ?? ''} onChange={ev => { set({ ...node, value: ev.target.value }) }} /></label>}
      {noResolve && <label className="actions"><input type="checkbox" checked={node.noResolve}
        onChange={ev => { set({ ...node, noResolve: ev.target.checked }) }} />NoResolve</label>}
    </div>
    {children?.map((child, i) => <div className="space-y-2" key={i}>
      <Predicate root={root} node={child} path={[...path, i]} change={change} />
      {children.length > 2 && <Button variant="ghost" onClick={() => { change(updateMatcher(root, [...path, i], null)) }}>Remove condition</Button>}
    </div>)}
    {children && node.kind !== k.Not && <Button onClick={() => { set(addCondition(node)) }}>Add condition</Button>}
  </div>
}

function Collection<T>({ rows, limit, noun, describe, create, change, children }: {
  rows: T[]; limit: number; noun: string; describe: (row: T) => string; create: () => T; change: (rows: T[]) => void
  children: (item: T, change: (item: T) => void) => ReactNode
}) {
  const [index, select] = useState(0)
  const [query, filter] = useState('')
  const safeIndex = Math.min(index, Math.max(0, rows.length - 1))
  const selected = rows[safeIndex]
  const matches = rows.map((item, i) => ({ i, name: describe(item) }))
    .filter(row => row.name.toLowerCase().includes(query.toLowerCase()))

  return <div className="space-y-3">
    <div className="between">
      <input type="search" aria-label={'Find ' + noun} value={query} placeholder={'Find ' + noun}
        onChange={ev => { filter(ev.target.value) }} />
      <small>{matches.length} shown · {rows.length} of {limit}</small>
      <Button disabled={rows.length >= limit} onClick={() => { change([...rows, create()]); filter(''); select(rows.length) }}>+ Add {noun}</Button>
    </div>
    <div className="grid min-w-0 gap-3 lg:grid-cols-[minmax(13rem,1fr)_minmax(0,2.5fr)]">
      <div className="max-h-56 space-y-1 overflow-auto lg:max-h-[60vh]">
        {matches.map(({ i, name }) => <Button key={i} data-list-item className="w-full min-w-0 justify-start text-left"
          variant={safeIndex === i ? 'primary' : 'ghost'} aria-pressed={safeIndex === i} onClick={() => { select(i) }}>
          <span className="min-w-0 truncate">{i + 1} · {name || 'Untitled'}</span>
        </Button>)}
      </div>
      {selected !== undefined && <div className={box}>
        <div className="between">
          <h3 className="capitalize">{noun} {safeIndex + 1}</h3>
          <Button variant="danger" onClick={() => { change(rows.toSpliced(safeIndex, 1)); select(Math.max(0, safeIndex - 1)) }}>Remove {noun}</Button>
        </div>
        {children(selected, next => { change(rows.with(safeIndex, next)) })}
      </div>}
    </div>
  </div>
}

function ProxyGroupsEditor({ config, onChangeGroups }: {
  config: ConfigSnapshot
  onChangeGroups: (next: GroupFields[]) => void
}) {
  const [selectedIndex, setSelectedIndex] = useState(0)
  const safeIndex = Math.min(selectedIndex, Math.max(0, config.proxyGroups.length - 1))
  const selected = config.proxyGroups[safeIndex]

  function addGroup() {
    const nextGroup: GroupFields = {
      id: createItemId(),
      name: '',
      kind: e.ProxyGroupKind.Select,
      proxies: [],
      useProviders: [],
      healthCheckUrl: null,
      healthCheckIntervalSeconds: null,
      healthCheckTimeoutMs: null,
      lazy: false,
      loadBalanceStrategy: null,
    }
    onChangeGroups([...config.proxyGroups, nextGroup])
    setSelectedIndex(config.proxyGroups.length)
  }

  function updateSelected(next: GroupFields) {
    onChangeGroups(config.proxyGroups.with(safeIndex, next))
  }

  const availableGroups = selected
    ? config.proxyGroups.map(g => g.name).filter(name => Boolean(name) && name !== selected.name && !selected.proxies.includes(name))
    : []
  const availableExitBuckets = selected
    ? groupExitsByProtocol(config.exits.filter(x => Boolean(x.name) && !selected.proxies.includes(x.name)))
    : []
  const availableBuiltIns = selected
    ? ['DIRECT', 'REJECT'].filter(name => !selected.proxies.includes(name))
    : []

  return <div className="space-y-3">
    <div className="between">
      <small>{config.proxyGroups.length} of {limits.proxyGroups} groups · combine exits into manual, fastest, or failover groups</small>
      <Button disabled={config.proxyGroups.length >= limits.proxyGroups} onClick={addGroup}>+ New group</Button>
    </div>

    <div className="grid min-w-0 gap-3 lg:grid-cols-[minmax(13rem,1fr)_minmax(0,2.4fr)]">
      <div className="max-h-60 space-y-1 overflow-auto lg:max-h-[60vh]">
        {!config.proxyGroups.length && <p className="text-xs">No proxy groups yet.</p>}
        {config.proxyGroups.map((group, idx) => {
          const hint = proxyGroupKindHint(group.kind)
          return <Button key={group.id} data-list-item className="w-full min-w-0 justify-between text-left"
            variant={safeIndex === idx ? 'primary' : 'ghost'} aria-pressed={safeIndex === idx}
            onClick={() => { setSelectedIndex(idx) }}>
            <span className="min-w-0 truncate">{group.name || 'Untitled'}</span>
            <span className="shrink-0 text-[11px] opacity-75">{hint.label}</span>
          </Button>
        })}
      </div>

      {selected !== undefined && <div className={box}>
        <div className="between">
          <h3>{selected.name || `Group ${String(safeIndex + 1)}`}</h3>
          <Button variant="danger" onClick={() => {
            onChangeGroups(config.proxyGroups.toSpliced(safeIndex, 1))
            setSelectedIndex(Math.max(0, safeIndex - 1))
          }}>Remove group</Button>
        </div>

        <Dependencies name={selected.name} config={config} />

        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <label className={field}>Group name
            <input value={selected.name} placeholder="Required" autoComplete="off"
              onChange={ev => { updateSelected({ ...selected, name: ev.target.value }) }} />
          </label>
          <div className="space-y-1">
            <Choice label="Strategy" values={e.ProxyGroupKind} value={selected.kind}
              formatOption={(_, n) => proxyGroupKindHint(n).label}
              change={kind => { updateSelected({ ...selected, kind }) }} />
            <small className="block">{proxyGroupKindHint(selected.kind).hint}</small>
          </div>
        </div>

        <div className="space-y-2 border-t border-line pt-3">
          <div className="between">
            <strong className="text-sm">Included members · {selected.proxies.length}</strong>
            <small>Order sets failover &amp; display order</small>
          </div>
          {!selected.proxies.length ? <p className="text-xs">No members yet. Pick exits or groups below.</p>
            : <div className="space-y-1.5">
              {selected.proxies.map((member, i) => <div key={member + ':' + String(i)} className="member-chip">
                <span className="flex min-w-0 items-center gap-2">
                  <small className="font-mono">#{i + 1}</small>
                  <strong className="truncate text-xs">{member}</strong>
                </span>
                <span className="flex items-center gap-0.5">
                  <Button variant="ghost" className="rule-act" aria-label={`Move ${member} up`} disabled={i === 0}
                    onClick={() => { updateSelected({ ...selected, proxies: move(selected.proxies, i, i - 1) }) }}>↑</Button>
                  <Button variant="ghost" className="rule-act" aria-label={`Move ${member} down`} disabled={i === selected.proxies.length - 1}
                    onClick={() => { updateSelected({ ...selected, proxies: move(selected.proxies, i, i + 1) }) }}>↓</Button>
                  <Button variant="ghost" className="rule-act" aria-label={`Remove ${member}`}
                    onClick={() => { updateSelected({ ...selected, proxies: selected.proxies.toSpliced(i, 1) }) }}>×</Button>
                </span>
              </div>)}
            </div>}

          {(availableGroups.length > 0 || availableExitBuckets.length > 0 || availableBuiltIns.length > 0) &&
            <div className="space-y-2 pt-1">
              <small className="block font-semibold uppercase tracking-wide">Add member</small>
              {availableGroups.length > 0 && <div className="actions">
                <small>Groups:</small>
                {availableGroups.map(name => <button key={name} type="button" className="add-member-chip"
                  onClick={() => { updateSelected({ ...selected, proxies: [...selected.proxies, name] }) }}>+ {name}</button>)}
              </div>}
              {availableExitBuckets.map(bucket => <div key={bucket.id} className="actions">
                <small>{bucket.label}:</small>
                {bucket.items.map(({ exit }) => <button key={exit.id} type="button" className="add-member-chip"
                  onClick={() => { updateSelected({ ...selected, proxies: [...selected.proxies, exit.name] }) }}>+ {exit.name}</button>)}
              </div>)}
              {availableBuiltIns.length > 0 && <div className="actions">
                <small>Built-in:</small>
                {availableBuiltIns.map(name => <button key={name} type="button" className="add-member-chip"
                  onClick={() => { updateSelected({ ...selected, proxies: [...selected.proxies, name] }) }}>+ {name}</button>)}
              </div>}
            </div>}
        </div>

        <details className="fold-section">
          <summary>Health check, providers &amp; advanced options</summary>
          <div className="space-y-3 pt-3">
            <Fields value={selected}
              only={['healthCheckUrl', 'healthCheckIntervalSeconds', 'healthCheckTimeoutMs', 'lazy', 'loadBalanceStrategy']}
              change={updateSelected} />
            <Ordered label="Proxy providers" rows={selected.useProviders}
              choices={config.proxyProviders.map(p => p.name)}
              change={useProviders => { updateSelected({ ...selected, useProviders }) }} />
          </div>
        </details>
      </div>}
    </div>
  </div>
}

function GroupedExitsEditor({ config, changes, draftEpoch, onChangeExits, onChangeChanges }: {
  config: ConfigSnapshot
  changes: SecretChangeDto[]
  draftEpoch: number
  onChangeExits: (next: ExitFields[], nextChanges?: SecretChangeDto[]) => void
  onChangeChanges: (next: SecretChangeDto[]) => void
}) {
  const [groupBy, setGroupBy] = useState<'group' | 'protocol'>('group')
  const [selectedIndex, setSelectedIndex] = useState(0)
  const [query, setQuery] = useState('')
  const [collapsed, setCollapsed] = useState<Record<string, boolean>>({})

  const safeIndex = Math.min(selectedIndex, Math.max(0, config.exits.length - 1))
  const selected = config.exits[safeIndex]

  const buckets = useMemo(() => {
    const raw = groupBy === 'group'
      ? groupExitsByProxyGroup(config.exits, config.proxyGroups)
      : groupExitsByProtocol(config.exits)
    if (!query.trim()) return raw
    const q = query.toLowerCase()
    return raw
      .map(bucket => ({
        ...bucket,
        items: bucket.items.filter(({ exit }) =>
          `${exit.name} ${exit.server} ${enumLabel(e.ExitProtocol, exit.protocol)}`.toLowerCase().includes(q)),
      }))
      .filter(bucket => bucket.items.length > 0)
  }, [config.exits, config.proxyGroups, groupBy, query])

  function addExit() {
    const nextExit = withProtocol({
      id: createItemId(), name: '', server: '', port: 443, udp: true,
      excludeFromAutoProbe: false, hasSecret: false,
    }, e.ExitProtocol.Shadowsocks)
    onChangeExits([...config.exits, nextExit])
    setQuery('')
    setSelectedIndex(config.exits.length)
  }

  return <div className="space-y-3">
    <div className="between">
      <div className="actions">
        <div className="seg" role="group" aria-label="Group exits by">
          <button type="button" aria-pressed={groupBy === 'group'} onClick={() => { setGroupBy('group') }}>By Proxy Group</button>
          <button type="button" aria-pressed={groupBy === 'protocol'} onClick={() => { setGroupBy('protocol') }}>By Protocol</button>
        </div>
        <input type="search" aria-label="Find exit" className="w-44 text-xs" placeholder="Find exit…" value={query}
          onChange={ev => { setQuery(ev.target.value) }} />
      </div>
      <Button disabled={config.exits.length >= limits.exits} onClick={addExit}>+ Add exit</Button>
    </div>

    <div className="grid min-w-0 gap-3 lg:grid-cols-[minmax(14rem,1fr)_minmax(0,2.4fr)]">
      <div className="max-h-64 space-y-2 overflow-auto lg:max-h-[60vh]">
        {!buckets.length && <p className="text-xs">No exits match.</p>}
        {buckets.map((bucket, bIdx) => {
          const isOpen = collapsed[bucket.id] ?? (bIdx === 0 || !!query.trim())
          return <section key={bucket.id} className="exit-group-card">
            <button type="button" className="exit-group-head" aria-expanded={isOpen}
              onClick={() => { setCollapsed(prev => ({ ...prev, [bucket.id]: !isOpen })) }}>
              <span className="flex min-w-0 items-center gap-1.5">
                <span className="text-xs text-secondary">{isOpen ? '▾' : '▸'}</span>
                <strong className="truncate text-xs text-ink" title={bucket.label}>{bucket.label}</strong>
                {bucket.sublabel && <span className={'kind-tag' + (bucket.sublabel === 'Select' ? ' kind-tag-select' : '')}>{bucket.sublabel}</span>}
              </span>
              <small>{bucket.items.length}</small>
            </button>
            {isOpen && <div className="space-y-1 border-t border-line p-1.5">
              {bucket.items.map(({ exit, index }) => <Button key={exit.id + ':' + bucket.id} data-list-item
                className="w-full min-w-0 justify-between text-left"
                variant={safeIndex === index ? 'primary' : 'ghost'} aria-pressed={safeIndex === index}
                onClick={() => { setSelectedIndex(index) }}>
                <span className="min-w-0 truncate">{exit.name || 'Untitled'}</span>
                <span className="shrink-0 font-mono text-[11px] opacity-75">{enumLabel(e.ExitProtocol, exit.protocol)}</span>
              </Button>)}
            </div>}
          </section>
        })}
      </div>

      {selected !== undefined && <div className={box}>
        <div className="between">
          <h3>{selected.name || `Exit ${String(safeIndex + 1)}`}</h3>
          <Button variant="danger" onClick={() => {
            onChangeExits(config.exits.toSpliced(safeIndex, 1))
            setSelectedIndex(Math.max(0, safeIndex - 1))
          }}>Remove exit</Button>
        </div>
        <Dependencies name={selected.name} config={config} />
        <EditExit exit={selected} change={next => {
          if (next.protocol !== selected.protocol) {
            const sanitized: ExitFields = { ...next, hasSecret: false }
            const cleared = setSecretChange(changes, { ownerId: selected.id, ownerKind: 'Exit', action: 'Keep' })
            onChangeExits(config.exits.with(safeIndex, sanitized), cleared)
          } else {
            onChangeExits(config.exits.with(safeIndex, next))
          }
        }}
          credential={<ExitCredential key={`${selected.id}:${String(selected.protocol)}:${String(draftEpoch)}`} exit={selected} changes={changes} change={onChangeChanges} />} />
      </div>}
    </div>
  </div>
}

function Dependencies({ config, name }: { config: ConfigSnapshot; name: string }) {
  if (!name) return null
  const refs = [
    ...config.rules.flatMap((r, i) => r.target === name ? ['Rule ' + String(i + 1)] : []),
    ...config.proxyGroups.filter(g => g.proxies.includes(name)).map(g => g.name),
    ...[...config.dns.nameservers, ...config.dns.fallback].filter(resolver => resolver.endsWith('#' + name)),
  ]
  return refs.length ? <p className="text-warn">Referenced by · {refs.join(', ')}</p> : null
}

function Warnings({ config }: { config: ConfigSnapshot }) {
  const match = config.rules.findIndex(r => r.matcher.kind === e.RuleKind.Match)
  const guard = config.traffic.guardMode === e.GuardMode.GuardTunnel
  const items: string[] = []
  if (match >= 0 && match + 1 < config.rules.length) {
    items.push(`Rules after #${String(match + 1)} (MATCH) are unreachable.`)
  }
  if (config.tunnel.autoRedirect) items.push('Automatic redirect has no effect on macOS.')
  if (config.basic.interfaceName && config.tunnel.autoDetectInterface) items.push('Interface pinning overrides automatic detection.')
  if (guard && config.tunnel.routeExcludeAddresses.length > 0) items.push('Verify private subnet exclusions against Guard coverage.')
  if (!items.length) return null
  return <div className="space-y-1">{items.map((text, i) => <p key={i} className="text-xs text-warn">{text}</p>)}</div>
}

function Changes({ differences }: { differences: Difference[] }) {
  return <div className="max-h-72 space-y-2 overflow-auto">
    {sectionKeys.map(key => {
      const entries = differences.filter(d => d.section === key)
      return entries.length > 0 && <section key={key} className="space-y-1">
        <strong className="text-xs uppercase tracking-wide text-secondary">{sections[key]} · {entries.length}</strong>
        {entries.map((d, i) => <p key={i} className="text-xs"><strong>{d.action}</strong> {d.description}</p>)}
      </section>
    })}
  </div>
}

interface Draft {
  revision: number
  base: ConfigSnapshot | null
  config: ConfigSnapshot
  changes: SecretChangeDto[]
}

type LeftWorkspace = 'rules' | 'live' | 'groups' | 'exits' | 'yaml' | 'settings'
type SettingsSub = 'traffic' | 'dns' | 'listeners' | 'providers' | 'sniffer'

export function ConfigEditor({
  summary, liveGroups, disabled, submit, imported, clearImport, onOpenImport, onExport, exporting = false,
  operationBanner, operationLocked = false, engineHeader, onRefreshLive,
  stagedSetupDraft, consumeStagedSetupDraft,
  installedGeodata = emptyAssets, installedProxyProviders = emptyAssets, installedRuleProviders = emptyAssets,
  onOpenAssets,
}: {
  summary: NetworkConfigSummaryDto
  liveGroups: readonly ProxyGroupSummaryDto[]
  disabled: boolean
  submit: (input: ApplyConfigRequest) => void
  imported: ConfigSnapshot | null
  clearImport: () => void
  onOpenImport?: () => void
  onExport?: () => void
  exporting?: boolean
  operationBanner?: ReactNode
  operationLocked?: boolean
  engineHeader?: ReactNode
  onRefreshLive: () => void
  stagedSetupDraft?: StagedSetupDraft | null
  consumeStagedSetupDraft?: () => void
  installedGeodata?: readonly MaterializedAssetDto[]
  installedProxyProviders?: readonly MaterializedAssetDto[]
  installedRuleProviders?: readonly MaterializedAssetDto[]
  onOpenAssets?: () => void
}) {
  const { api, session } = useSession()
  const allowed = hasCapability(session, 'network.config.read_detail')
  const current = summary.activeRevision ?? 0
  const active = useMemo(() => allowed ? parseSnapshot(summary.canonicalSnapshotJson) : null, [allowed, summary.canonicalSnapshotJson])
  const [draft, setDraft] = useState<Draft | undefined>(() => {
    if (!stagedSetupDraft || !allowed || current > 0) return undefined
    return {
      revision: current,
      base: active,
      config: cloneSnapshot(stagedSetupDraft.config),
      changes: retainChanges(stagedSetupDraft.config, stagedSetupDraft.changes),
    }
  })
  const [draftEpoch, setDraftEpoch] = useState(0)
  const [workspace, setWorkspace] = useState<LeftWorkspace>(() => (stagedSetupDraft && current === 0 ? stagedSetupDraft.initialTab : undefined) ?? 'rules')
  const [settingsSub, setSettingsSub] = useState<SettingsSub>('traffic')
  const [latencies, setLatencies] = useState<Record<string, number | 'error'>>({})
  const liveControls = useLiveRoutingControls({
    liveGroups,
    latencies,
    onLatenciesChange: setLatencies,
    onRefreshLive,
    disabled,
  })
  const [modal, setModal] = useState<'restart' | 'discard' | 'rebase' | 'diff' | null>(null)
  const [customSummary, setCustomSummary] = useState('')
  const [checking, setChecking] = useState(false)
  const [validation, setValidation] = useState<ApiResult<ValidationResponse>>()
  const [importNotice, setImportNotice] = useState<string[]>(() => (stagedSetupDraft && current === 0 ? stagedSetupDraft.notice : undefined) ?? [])
  const mountedRef = useRef(true)
  const actionEpochRef = useRef(0)

  useEffect(() => {
    mountedRef.current = true
    return () => { mountedRef.current = false }
  }, [])

  useEffect(() => {
    if (stagedSetupDraft && consumeStagedSetupDraft) consumeStagedSetupDraft()
  }, [stagedSetupDraft, consumeStagedSetupDraft])

  const revision = draft?.revision ?? current
  const config = draft?.config ?? active
  const changes = draft?.changes ?? emptyChanges
  const stale = current !== revision
  const showLiveChrome = current > 0 || liveGroups.length > 0

  const diffs = useMemo<Difference[]>(() => {
    if (!draft) return []
    if (draft.base) return computeConfigDiff(draft.base, draft.config, draft.changes)
    return [{ section: 'general', action: 'Added', description: 'Initial configuration' },
      ...computeConfigDiff({ ...draft.config, exits: [], proxyProviders: [], ruleProviders: [], rules: [], proxyGroups: [] },
        draft.config, draft.changes)]
  }, [draft])

  const likelyRestart = useMemo(() => draft ? requiresRestartHint(draft.base, draft.config) : false, [draft])

  const autoSummary = useMemo(() => summarizeDifferences(diffs), [diffs])
  const effectiveSummary = customSummary.trim() || autoSummary || 'Update network configuration'
  const canWrite = hasCapability(session, 'network.config.write')
  const dirty = diffs.length > 0
  const blocked = disabled || checking || stale
  const latestGuardRef = useRef({ disabled, stale, canWrite })
  useEffect(() => {
    latestGuardRef.current = { disabled, stale, canWrite }
  }, [disabled, stale, canWrite])
  const reconciledPreview = useMemo(() => imported ? reconcileImportedSnapshot(imported, active) : null, [imported, active])

  function reset() {
    actionEpochRef.current += 1
    setDraft(undefined)
    setDraftEpoch(n => n + 1)
    setCustomSummary('')
    setValidation(undefined)
    setImportNotice([])
    setModal(null)
  }

  function edit(next: ConfigSnapshot, payloads = changes) {
    actionEpochRef.current += 1
    setDraft({ revision, base: draft ? draft.base : active, config: next, changes: retainChanges(next, payloads) })
    setValidation(undefined)
  }

  function dispatchApply() {
    const guard = latestGuardRef.current
    if (!config || !dirty || blocked || guard.disabled || guard.stale || !guard.canWrite || !validSecretChangesForConfig(config, changes)) return
    actionEpochRef.current += 1
    submit({
      canonicalSnapshotJson: JSON.stringify(config),
      summary: effectiveSummary,
      expectedActiveRevision: revision,
      clientRequestKey: createClientRequestKey(),
      secretChanges: changes,
    })
    setDraft({ revision, base: draft ? draft.base : active, config, changes: [] })
    setDraftEpoch(n => n + 1)
    setModal(null)
    setValidation(undefined)
    setCustomSummary('')
    setImportNotice([])
  }

  async function handleOneStepApply() {
    if (!config || !dirty || blocked || !canWrite || !validSecretChangesForConfig(config, changes)) return
    const epoch = ++actionEpochRef.current
    setChecking(true)
    setValidation(undefined)
    const response = await api.validateNetworkConfig(JSON.stringify(config), undefined, changes)
    if (!mountedRef.current || epoch !== actionEpochRef.current) return
    setChecking(false)
    setValidation(response)
    if (!response.ok || !response.data.valid) return
    const guard = latestGuardRef.current
    if (guard.disabled || guard.stale || !guard.canWrite) return
    if (response.data.requiresRestart && current > 0) {
      setModal('restart')
      return
    }
    dispatchApply()
  }

  function handleOpenSetupDraft(next: StagedSetupDraft) {
    actionEpochRef.current += 1
    setDraft({
      revision: current,
      base: active,
      config: cloneSnapshot(next.config),
      changes: retainChanges(next.config, next.changes),
    })
    setDraftEpoch(n => n + 1)
    setWorkspace(next.initialTab ?? 'rules')
    setImportNotice(next.notice ?? [])
    setValidation(undefined)
  }

  const newProvider = () => ({
    id: createItemId(), name: '', sourceKind: e.ProviderSourceKind.LocalFile,
    localFilePath: null, refreshIntervalSeconds: null, hasSecret: false,
  })
  const health = { healthCheckUrl: null, healthCheckIntervalSeconds: null }

  const modeDirty = !!draft?.base && draft.base.basic.mode !== draft.config.basic.mode
  const trafficDirty = !!draft?.base && draft.base.traffic.mode !== draft.config.traffic.mode
  const guardDirty = !!draft?.base && draft.base.traffic.guardMode !== draft.config.traffic.guardMode

  const dockSticky = dirty || operationLocked || !!validation

  const modeHint = config?.basic.mode === e.RoutingMode.Global
    ? 'Send all traffic through your active proxy group.'
    : config?.basic.mode === e.RoutingMode.Direct
      ? 'Bypass proxy for all connections.'
      : 'Match traffic using the ordered rules below.'
  const trafficHint = config?.traffic.mode === e.TrafficMode.SystemProxy
    ? 'Route only apps using macOS proxy settings.'
    : 'Capture all traffic leaving this Mac.'
  const guardHint = config?.traffic.mode === e.TrafficMode.SystemProxy
    ? 'Requires Tunnel capture to protect all Mac traffic.'
    : config?.traffic.guardMode === e.GuardMode.GuardTunnel
      ? 'Block traffic leaks if the engine stops unexpectedly.'
      : 'Traffic falls back to direct if the engine stops.'

  return <div className="space-y-5">
    {/* LAYER 1: ENGINE STATUS & MACHINE-WIDE POLICY */}
    <section className="engine-scope-card" aria-label="Engine status and machine-wide policy">
      <div className="engine-scope-runtime">
        {engineHeader ?? <div className="between w-full">
          <div className="actions">
            <h2 className="text-base font-semibold tracking-tight">Engine</h2>
            <Badge>Rev {summary.activeRevision ?? '—'}</Badge>
          </div>
        </div>}
      </div>

      {allowed && config && <div className="engine-scope-policy">
        <div className="policy-band-head">
          <span className="text-xs font-semibold uppercase tracking-wide text-secondary">Machine-wide policy</span>
          {(modeDirty || trafficDirty || guardDirty)
            ? <span className="scope-tag scope-tag-staged">Unsaved · Apply below</span>
            : <span className="scope-tag scope-tag-draft">Saves on Apply</span>}
        </div>
        <div className="policy-grid">
          <div className={'policy-tile' + (modeDirty ? ' policy-tile-dirty' : '')}>
            <div className="between">
              <strong className="text-xs uppercase tracking-wide text-secondary">Routing Mode</strong>
              {modeDirty ? <Badge tone="warn">Unsaved</Badge> : <small>Hot-reload</small>}
            </div>
            <div className="seg" role="group" aria-label="Routing mode">
              {([
                [e.RoutingMode.Rule, 'Rule'],
                [e.RoutingMode.Global, 'Global'],
                [e.RoutingMode.Direct, 'Direct'],
              ] as const).map(([modeVal, label]) => <button key={label} type="button" disabled={blocked || !canWrite}
                aria-pressed={config.basic.mode === modeVal}
                onClick={() => { edit(updateSection(config, 'basic', { ...config.basic, mode: modeVal })) }}>{label}</button>)}
            </div>
            <small className="text-xs">{modeHint}</small>
          </div>

          <div className={'policy-tile' + (trafficDirty ? ' policy-tile-dirty' : '')}>
            <div className="between">
              <strong className="text-xs uppercase tracking-wide text-secondary">Traffic Capture</strong>
              {trafficDirty ? <Badge tone="warn">Unsaved</Badge> : <small>Restart</small>}
            </div>
            <div className="seg" role="group" aria-label="Traffic mode">
              <button type="button" disabled={blocked || !canWrite} aria-pressed={config.traffic.mode === e.TrafficMode.Tun}
                onClick={() => {
                  edit({
                    ...config,
                    traffic: { ...config.traffic, mode: e.TrafficMode.Tun },
                    tunnel: { ...config.tunnel, enable: true },
                  })
                }}>Tunnel</button>
              <button type="button" disabled={blocked || !canWrite} aria-pressed={config.traffic.mode === e.TrafficMode.SystemProxy}
                onClick={() => { edit(updateSection(config, 'traffic', { ...config.traffic, mode: e.TrafficMode.SystemProxy, guardMode: e.GuardMode.Off })) }}>System proxy</button>
            </div>
            <small className="text-xs">{trafficHint}</small>
          </div>

          <div className={'policy-tile' + (guardDirty ? ' policy-tile-dirty' : '')}>
            <div className="between">
              <strong className="text-xs uppercase tracking-wide text-secondary">Leak Guard</strong>
              {guardDirty ? <Badge tone="warn">Unsaved</Badge> : <small>Restart</small>}
            </div>
            <div className="seg" role="group" aria-label="Guard mode">
              <button type="button" disabled={blocked || !canWrite || config.traffic.mode !== e.TrafficMode.Tun}
                aria-pressed={config.traffic.guardMode === e.GuardMode.GuardTunnel}
                onClick={() => { edit(updateSection(config, 'traffic', { ...config.traffic, guardMode: e.GuardMode.GuardTunnel })) }}>Protected</button>
              <button type="button" disabled={blocked || !canWrite}
                aria-pressed={config.traffic.guardMode === e.GuardMode.Off}
                onClick={() => { edit(updateSection(config, 'traffic', { ...config.traffic, guardMode: e.GuardMode.Off })) }}>Off</button>
            </div>
            <small className="text-xs">{guardHint}</small>
          </div>
        </div>
      </div>}
    </section>

    {/* SMART IMPORT RECONCILIATION DIALOG */}
    {reconciledPreview && <ConfirmDialog open title="Load imported configuration into draft?" confirmLabel="Load into draft"
      busy={current > 0 && !active} onClose={clearImport} onConfirm={() => {
        actionEpochRef.current += 1
        setDraft({ revision: current, base: active, config: cloneSnapshot(reconciledPreview.config), changes: [] })
        setDraftEpoch(n => n + 1)
        setValidation(undefined)
        const notes: string[] = []
        if (reconciledPreview.exitsNeedingCredentials.length > 0) {
          notes.push(`Enter credentials for new or modified exit(s): ${reconciledPreview.exitsNeedingCredentials.join(', ')}.`)
        }
        if (reconciledPreview.providersNeedingCredentials.length > 0) {
          notes.push(`Enter remote HTTPS URL for provider(s): ${reconciledPreview.providersNeedingCredentials.join(', ')}.`)
        }
        setImportNotice(notes)
        clearImport()
      }}>
      <p>{reconciledPreview.config.exits.length} exits · {reconciledPreview.config.proxyGroups.length} groups · {reconciledPreview.config.rules.length} rules.</p>
      {reconciledPreview.preservedExitCount > 0 && <p className="text-ok">
        {reconciledPreview.preservedExitCount} unchanged exit(s) matched your active config and will keep their saved credentials automatically.
      </p>}
      {reconciledPreview.exitsNeedingCredentials.length > 0 && <p className="text-warn">
        New or modified exit(s) need credentials entered in plain fields before applying: {reconciledPreview.exitsNeedingCredentials.join(', ')}.
      </p>}
      {current > 0 && !active && <p>Refresh the active configuration before replacing it.</p>}
    </ConfirmDialog>}

    {stale && <div className="notice tone-warn">
      Draft based on revision {revision}. Revision {current} is now active.
      <Button disabled={!active || disabled || checking} onClick={() => { setModal('rebase') }}>Compare revisions</Button>
    </div>}

    {importNotice.length > 0 && <div className="notice tone-warn">
      <div>{importNotice.map((note, i) => <p key={i}>{note}</p>)}</div>
      <Button variant="ghost" onClick={() => { setImportNotice([]) }}>Dismiss</Button>
    </div>}

    {/* LIVE EXITS RIBBON */}
    {showLiveChrome && workspace !== 'live' && <LiveExitsRibbon
      config={config}
      liveGroups={liveGroups}
      controls={liveControls}
      latencies={latencies}
      {...(allowed && config ? {
        onOpenAllLive: () => { setWorkspace('live') },
        onManageGroups: () => { setWorkspace('groups') },
      } : {})}
    />}

    {/* FULL-WIDTH CONFIGURATION WORKSPACE */}
    <Card className={dirty ? 'card-dirty' : ''}>
      {!allowed ? <p>Read only · Administer is required to inspect or modify configuration.</p>
        : !config ? (current > 0
            ? <p>The active snapshot is unavailable. Refresh the page.</p>
            : <FirstConfigSetup
                disabled={disabled}
                operationBanner={operationBanner}
                installedGeodata={installedGeodata}
                installedProxyProviders={installedProxyProviders}
                installedRuleProviders={installedRuleProviders}
                {...(onOpenAssets ? { onOpenAssets } : {})}
                onSubmitConfig={submit}
                onOpenInEditor={handleOpenSetupDraft}
              />)
          : <>
            <div className="workspace-bar">
              <div className="seg" role="tablist" aria-label="Workspace sections">
                <button type="button" role="tab" aria-selected={workspace === 'rules'} onClick={() => { setWorkspace('rules') }}>
                  Rules ({config.rules.length})
                </button>
                {showLiveChrome && <button type="button" role="tab" aria-selected={workspace === 'live'} onClick={() => { setWorkspace('live') }}>
                  All Live Exits ({liveGroups.length})
                </button>}
                <button type="button" role="tab" aria-selected={workspace === 'groups'} onClick={() => { setWorkspace('groups') }}>
                  Group Config ({config.proxyGroups.length})
                </button>
                <button type="button" role="tab" aria-selected={workspace === 'exits'} onClick={() => { setWorkspace('exits') }}>
                  Exits ({config.exits.length})
                </button>
                <button type="button" role="tab" aria-selected={workspace === 'yaml'} onClick={() => { setWorkspace('yaml') }}>
                  Policy YAML
                </button>
                <button type="button" role="tab" aria-selected={workspace === 'settings'} onClick={() => { setWorkspace('settings') }}>
                  Advanced
                </button>
              </div>
              <div className="actions">
                {workspace === 'live'
                  ? <span className="scope-tag scope-tag-live">Applies immediately</span>
                  : <>
                      {current === 0 && <Button variant="ghost" disabled={operationLocked || checking} onClick={reset}>← Back to setup</Button>}
                      {dirty
                        ? <span className="scope-tag scope-tag-staged">{diffs.length} unsaved · Apply below</span>
                        : <span className="scope-tag scope-tag-draft">Saves on Apply · Rev {revision}</span>}
                      {onOpenImport && <Button variant="secondary" disabled={disabled || checking} onClick={onOpenImport}>Import YAML</Button>}
                      {onExport && current > 0 && <Button variant="ghost" busy={exporting} disabled={disabled} onClick={onExport}>Export JSON</Button>}
                    </>}
              </div>
            </div>

            {showLiveChrome && workspace === 'live' && <LiveExitsMatrix
              config={config}
              liveGroups={liveGroups}
              controls={liveControls}
              latencies={latencies}
              onManageGroups={() => { setWorkspace('groups') }}
            />}

            {workspace === 'yaml' && <PolicyYamlView config={config} changes={changes} hasDraftChanges={dirty} hasConfig={current > 0} />}

              {workspace === 'rules' && <RuleRoutingWorkspace
                config={config}
                revision={revision}
                liveGroups={liveGroups}
                latencies={latencies}
                disabled={blocked || !canWrite}
                onChangeRules={rules => { edit(updateSection(config, 'rules', rules)) }}
                onOpenRuleProviders={() => { setWorkspace('settings'); setSettingsSub('providers') }}
                renderPredicateEditor={(rule, onChangeMatcher) =>
                  <Predicate root={rule.matcher} node={rule.matcher} path={[]} change={onChangeMatcher} />}
              />}

              {workspace === 'groups' && <fieldset disabled={blocked || !canWrite} className="min-w-0 space-y-3 border-0 p-0">
                <ProxyGroupsEditor
                  config={config}
                  onChangeGroups={rows => { edit(updateSection(config, 'proxyGroups', rows)) }}
                />
              </fieldset>}

              {workspace === 'exits' && <fieldset disabled={blocked || !canWrite} className="min-w-0 space-y-3 border-0 p-0">
                <GroupedExitsEditor
                  config={config}
                  changes={changes}
                  draftEpoch={draftEpoch}
                  onChangeExits={(rows, nextChanges) => { edit(updateSection(config, 'exits', rows), nextChanges) }}
                  onChangeChanges={next => { edit(config, next) }}
                />
              </fieldset>}

              {workspace === 'settings' && <div className="space-y-4">
                <div className="actions" role="tablist" aria-label="Advanced sections">
                  {([
                    ['traffic', 'Traffic & Tunnel'],
                    ['dns', 'DNS & Synthetic IP'],
                    ['listeners', 'Listeners & General'],
                    ['providers', `Providers (${String(config.proxyProviders.length + config.ruleProviders.length)})`],
                    ['sniffer', 'Sniffer'],
                  ] as const).map(([key, label]) => <Button key={key} role="tab" aria-selected={settingsSub === key}
                    variant={settingsSub === key ? 'primary' : 'ghost'}
                    onClick={() => { setSettingsSub(key) }}>{label}</Button>)}
                </div>

                <fieldset disabled={blocked || !canWrite} className="min-w-0 space-y-4 border-0 p-0">
                  {settingsSub === 'traffic' && <>
                    <Fields value={config.traffic} omit={['mode', 'guardMode']}
                      change={v => { edit(updateSection(config, 'traffic', v)) }}
                      enums={{ guardFaultPolicy: e.GuardFaultPolicy }} />

                    <details className="fold-section" open>
                      <summary>Tunnel options</summary>
                      <div className="pt-3">
                        <Fields value={config.tunnel} change={v => { edit(updateSection(config, 'tunnel', v)) }}
                          enums={{ stack: e.TunnelStack }} />
                      </div>
                    </details>
                  </>}

                  {settingsSub === 'dns' && <>
                    <Fields value={config.dns} omit={['fallbackFilter', ...fakeFields]}
                      change={v => { edit(updateSection(config, 'dns', v)) }}
                      enums={{ resolutionMode: e.DnsResolutionMode }} />
                    <div className="border-t border-line pt-3">
                      <h3 className="mb-2">Synthetic IP</h3>
                      <Fields value={config.dns} only={fakeFields} change={v => { edit(updateSection(config, 'dns', v)) }} />
                    </div>
                    <details className="fold-section">
                      <summary>Fallback filter</summary>
                      <div className="pt-3">
                        <Fields value={config.dns.fallbackFilter}
                          change={fallbackFilter => { edit(updateSection(config, 'dns', { ...config.dns, fallbackFilter })) }} />
                      </div>
                    </details>
                  </>}

                  {settingsSub === 'listeners' && <>
                    <Fields value={config.basic} only={listenerFields} change={v => { edit(updateSection(config, 'basic', v)) }} />
                    <div className="border-t border-line pt-3">
                      <h3 className="mb-2">Engine behavior</h3>
                      <Fields value={config.basic} omit={listenerFields} change={v => { edit(updateSection(config, 'basic', v)) }}
                        enums={{ mode: e.RoutingMode, logLevel: e.EngineLogLevel }} />
                    </div>
                    <div className="border-t border-line pt-3">
                      <h3 className="mb-2">Profile persistence</h3>
                      <Fields value={config.profile} change={v => { edit(updateSection(config, 'profile', v)) }} />
                    </div>
                  </>}

                  {settingsSub === 'providers' && <div className="space-y-5">
                    <section className="space-y-2.5">
                      <h3 className="text-sm font-semibold">Proxy providers ({config.proxyProviders.length})</h3>
                      <Collection rows={config.proxyProviders} limit={limits.proxyProviders} noun="proxy provider"
                        describe={p => p.name} change={rows => { edit(updateSection(config, 'proxyProviders', rows)) }}
                        create={() => ({ ...newProvider(), ...health, healthCheckLazy: false })}>
                        {(item, change) => <>
                          <Fields value={item} enums={{ sourceKind: e.ProviderSourceKind }} change={next => {
                            const stagedAction = changeFor(changes, 'ProxyProvider', next.id)?.action
                            if (next.sourceKind !== item.sourceKind && (
                              (next.sourceKind !== e.ProviderSourceKind.Remote && stagedAction === 'Replace')
                              || (next.sourceKind === e.ProviderSourceKind.Remote && stagedAction === 'Remove')
                            )) {
                              edit(updateSection(config, 'proxyProviders', config.proxyProviders.map(p => p.id === next.id ? next : p)),
                                setSecretChange(changes, { ownerId: next.id, ownerKind: 'ProxyProvider', action: 'Keep' }))
                            } else {
                              change(next)
                            }
                          }} />
                          <ProviderCredential key={`${item.id}:${String(item.sourceKind)}:${String(draftEpoch)}`} kind="ProxyProvider" item={item}
                            optional={item.sourceKind !== e.ProviderSourceKind.Remote} changes={changes}
                            change={next => { edit(config, next) }} />
                        </>}
                      </Collection>
                    </section>
                    <section className="space-y-2.5 border-t border-line pt-4">
                      <h3 className="text-sm font-semibold">Rule providers ({config.ruleProviders.length})</h3>
                      <Collection rows={config.ruleProviders} limit={limits.ruleProviders} noun="rule provider"
                        describe={p => p.name} change={rows => { edit(updateSection(config, 'ruleProviders', rows)) }}
                        create={() => ({ ...newProvider(), behavior: e.RuleSetBehavior.Domain, format: e.RuleSetFormat.Structured })}>
                        {(item, change) => <>
                          <Fields value={item}
                            enums={{ sourceKind: e.ProviderSourceKind, behavior: e.RuleSetBehavior, format: e.RuleSetFormat }}
                            change={next => {
                              const stagedAction = changeFor(changes, 'RuleProvider', next.id)?.action
                              if (next.sourceKind !== item.sourceKind && (
                                (next.sourceKind !== e.ProviderSourceKind.Remote && stagedAction === 'Replace')
                                || (next.sourceKind === e.ProviderSourceKind.Remote && stagedAction === 'Remove')
                              )) {
                                edit(updateSection(config, 'ruleProviders', config.ruleProviders.map(p => p.id === next.id ? next : p)),
                                  setSecretChange(changes, { ownerId: next.id, ownerKind: 'RuleProvider', action: 'Keep' }))
                              } else {
                                change(next)
                              }
                            }} />
                          <ProviderCredential key={`${item.id}:${String(item.sourceKind)}:${String(draftEpoch)}`} kind="RuleProvider" item={item}
                            optional={item.sourceKind !== e.ProviderSourceKind.Remote} changes={changes}
                            change={next => { edit(config, next) }} />
                        </>}
                      </Collection>
                    </section>
                  </div>}

                  {settingsSub === 'sniffer' && <>
                    <Fields value={config.sniffer} omit={['protocols']} change={v => { edit(updateSection(config, 'sniffer', v)) }} />
                    <Collection rows={config.sniffer.protocols} limit={3} noun="protocol"
                      describe={p => enumLabel(e.SniffProtocol, p.protocol)}
                      change={protocols => { edit(updateSection(config, 'sniffer', { ...config.sniffer, protocols })) }}
                      create={() => ({ protocol: e.SniffProtocol.Http, ports: ['80'], overrideDestination: null })}>
                      {(protocol, change) => <>
                        <Choice label="Protocol" values={e.SniffProtocol} value={protocol.protocol} change={p => { change({ ...protocol, protocol: p }) }} />
                        <Ordered label="Ports" rows={protocol.ports} change={ports => { change({ ...protocol, ports }) }} />
                      </>}
                    </Collection>
                  </>}
                </fieldset>
              </div>}

              <Warnings config={config} />
            </>}
      </Card>

    {/* STICKY BOTTOM STAGED CHANGES & LIVE OPERATION DOCK */}
    {(dirty || (!!config && !!operationBanner) || !!validation) && <div className={dockSticky ? 'apply-dock apply-dock-sticky' : 'apply-dock'} role="region" aria-label="Staged changes and apply">
      {!!config && operationBanner}
      {validation && !validation.ok && <RefusalBanner action="Validate configuration" error={validation.error} />}
      {validation?.ok && !validation.data.valid && <div className="space-y-1">
        {validation.data.errors.map((err, i) => <p key={i} className="text-xs text-alert">{err}</p>)}
      </div>}
      {dirty && <div className="between">
        <div className="actions min-w-0 flex-1">
          <Badge tone={current === 0 || !likelyRestart ? 'ok' : 'warn'}>
            {current === 0 ? 'Initial apply · starts engine' : likelyRestart ? 'Brief engine restart' : 'Hot-reload'}
          </Badge>
          <strong className="shrink-0 text-xs">{diffs.length} unsaved change{diffs.length > 1 ? 's' : ''}</strong>
          <input className="min-w-44 grow text-xs" aria-label="Change summary" maxLength={180}
            placeholder={autoSummary || 'Describe this change'} value={customSummary}
            onChange={ev => { setCustomSummary(ev.target.value) }} />
        </div>
        <div className="actions">
          <Button variant="ghost" onClick={() => { setModal('diff') }}>Diff</Button>
          <Button variant="ghost" disabled={checking} onClick={() => { setModal('discard') }}>Discard</Button>
          {canWrite && <Button variant="primary" busy={checking} disabled={blocked || !config || !validSecretChangesForConfig(config, changes)}
            onClick={() => { void handleOneStepApply() }}>
            {checking ? 'Validating…' : current === 0 ? 'Apply & Start Engine' : likelyRestart ? 'Apply & Restart' : 'Apply changes'}
          </Button>}
        </div>
      </div>}
    </div>}

    {/* DIALOGS */}
    {modal === 'diff' && <Dialog open title="Staged configuration changes" onClose={() => { setModal(null) }}>
      <Changes differences={diffs} />
    </Dialog>}

    <ConfirmDialog open={modal === 'restart' && dirty && !blocked} title="Apply changes with brief engine restart?"
      confirmLabel="Apply and restart" danger onClose={() => { setModal(null) }} onConfirm={dispatchApply}>
      <p>This update changes tunnel, guard, or listener settings and requires a brief engine restart. Active connections may reconnect.</p>
      <p>Summary: <strong>{effectiveSummary}</strong></p>
      {validation?.ok && validation.data.warnings.map((w, i) => <p key={i} className="text-warn">{w}</p>)}
      <Changes differences={diffs} />
    </ConfirmDialog>

    <ConfirmDialog open={modal === 'discard'} title="Discard unsaved changes?" confirmLabel="Discard" danger
      onClose={() => { setModal(null) }} onConfirm={reset}>
      <p>Every local edit and staged credential in this browser will be removed.</p>
    </ConfirmDialog>

    {modal === 'rebase' && active && draft && <ConfirmDialog open title="Active revision changed" confirmLabel="Keep draft on new revision"
      onClose={() => { setModal(null) }} onConfirm={() => {
        setDraft({ revision: current, base: active, config: draft.config, changes: retainChanges(draft.config, draft.changes) })
        setValidation(undefined)
        setModal(null)
      }}>
      <p>Revision {current} became active while you were editing revision {revision}. Review the diff against revision {current} before applying.</p>
      <Changes differences={computeConfigDiff(active, draft.config, draft.changes)} />
    </ConfirmDialog>}
  </div>
}
