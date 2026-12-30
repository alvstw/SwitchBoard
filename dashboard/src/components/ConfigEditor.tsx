import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import {
  canonicalEnums as e, type ApiResult, type ApplyConfigRequest, type ConfigSnapshot, type ExitFields,
  type GroupFields, type MatcherFields, type MaterializedAssetDto, type NetworkConfigSummaryDto,
  type ProxyGroupSummaryDto, type SecretChangeDto, type ValidationResponse,
} from '../api.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { hasCapability } from '../lib/permissions.ts'
import { tip, tips } from '../lib/tooltips.ts'
import type { StagedSetupDraft } from '../pages/types.ts'
import { Badge, ScopeTag } from '../ui/Badge.tsx'
import { Button, CodeIcon, SlidersIcon } from '../ui/Button.tsx'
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
  computeActiveRoutingScope, groupExitsByProtocol, groupExitsByProxyGroup, proxyGroupKindHint,
  reconcileImportedSnapshot, requiresRestartHint, summarizeDifferences,
} from './configPresentation.ts'
import { FirstConfigSetup } from './FirstConfigSetup.tsx'
import { ProxyGroupsConfigPanel } from './ProxyGroupsConfigPanel.tsx'
import { PolicyYamlView } from './ProxyGroupsPanel.tsx'
import { ProxyPanel } from './ProxyPanel.tsx'
import { RuleRoutingWorkspace } from './RuleRoutingWorkspace.tsx'

const emptyChanges: SecretChangeDto[] = []
const emptyAssets: MaterializedAssetDto[] = []
const emptyLatencies: Readonly<Record<string, number | 'error'>> = {}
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

function ProxyGroupsEditor({ config, initialGroupName, onChangeGroups }: {
  config: ConfigSnapshot
  initialGroupName?: string
  onChangeGroups: (next: GroupFields[]) => void
}) {
  const [selectedIndex, setSelectedIndex] = useState(() => {
    if (!initialGroupName) return 0
    const idx = config.proxyGroups.findIndex(g => g.name === initialGroupName)
    return idx >= 0 ? idx : 0
  })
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
      <small>{config.proxyGroups.length} of {limits.proxyGroups} groups · combine proxies into manual, fastest, or failover groups</small>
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
            {selected.name.trim().toUpperCase() === 'GLOBAL' && <small className="text-xs text-warn">
              GLOBAL is reserved — SwitchBoard manages it automatically for Global routing mode.
            </small>}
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
          {!selected.proxies.length ? <p className="text-xs">No members yet. Pick proxies or groups below.</p>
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

function GroupedExitsEditor({ config, initialProxyId, changes, draftEpoch, onChangeExits, onChangeChanges }: {
  config: ConfigSnapshot
  initialProxyId?: string
  changes: SecretChangeDto[]
  draftEpoch: number
  onChangeExits: (next: ExitFields[], nextChanges?: SecretChangeDto[]) => void
  onChangeChanges: (next: SecretChangeDto[]) => void
}) {
  const [groupBy, setGroupBy] = useState<'group' | 'protocol'>('group')
  const [selectedIndex, setSelectedIndex] = useState(() => {
    if (!initialProxyId) return 0
    const idx = config.exits.findIndex(x => x.id === initialProxyId)
    return idx >= 0 ? idx : 0
  })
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
        <div className="seg" role="group" aria-label="Group proxies by">
          <button type="button" aria-pressed={groupBy === 'group'} onClick={() => { setGroupBy('group') }}>By Proxy Group</button>
          <button type="button" aria-pressed={groupBy === 'protocol'} onClick={() => { setGroupBy('protocol') }}>By Protocol</button>
        </div>
        <input type="search" aria-label="Find proxy" className="w-44 text-xs" placeholder="Find proxy…" value={query}
          onChange={ev => { setQuery(ev.target.value) }} />
      </div>
      <Button disabled={config.exits.length >= limits.exits} onClick={addExit}>+ Add proxy</Button>
    </div>

    <div className="grid min-w-0 gap-3 lg:grid-cols-[minmax(14rem,1fr)_minmax(0,2.4fr)]">
      <div className="max-h-64 space-y-2 overflow-auto lg:max-h-[60vh]">
        {!buckets.length && <p className="text-xs">No proxies match.</p>}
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
          <h3>{selected.name || `Proxy ${String(safeIndex + 1)}`}</h3>
          <Button variant="danger" onClick={() => {
            onChangeExits(config.exits.toSpliced(safeIndex, 1))
            setSelectedIndex(Math.max(0, safeIndex - 1))
          }}>Remove proxy</Button>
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
    ...(config.basic.globalTarget === name ? ['Global routing target'] : []),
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

type SettingsSub = 'traffic' | 'dns' | 'listeners' | 'providers' | 'sniffer'

export function ConfigEditor({
  summary, liveGroups, disabled, submit, imported, clearImport, onOpenImport, onExport, exporting = false,
  operationBanner, operationLocked = false,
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
  const [settingsSub, setSettingsSub] = useState<SettingsSub>(() => (
    stagedSetupDraft?.openModal === 'settings-providers' && current === 0 ? 'providers' : 'traffic'
  ))
  const [modal, setModal] = useState<'apply' | 'restart' | 'discard' | 'rebase' | 'diff' | 'groups' | 'proxy' | 'yaml' | 'settings' | null>(() => {
    if (current !== 0) return null
    if (stagedSetupDraft?.openModal === 'proxy') return 'proxy'
    if (stagedSetupDraft?.openModal === 'settings-providers') return 'settings'
    return null
  })
  const [editGroupFocus, setEditGroupFocus] = useState<string | undefined>(undefined)
  const [editProxyFocus, setEditProxyFocus] = useState<string | undefined>(undefined)
  const [customSummary, setCustomSummary] = useState('')
  const [checking, setChecking] = useState(false)
  const [validation, setValidation] = useState<ApiResult<ValidationResponse>>()
  const [importNotice, setImportNotice] = useState<string[]>(() => (stagedSetupDraft && current === 0 ? stagedSetupDraft.notice : undefined) ?? [])
  const [rulesRevealedMode, setRulesRevealedMode] = useState<string | null>(null)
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

  const diffs = useMemo<Difference[]>(() => {
    if (!draft) return []
    if (draft.base) return computeConfigDiff(draft.base, draft.config, draft.changes)
    return [{ section: 'general', action: 'Added', description: 'Initial configuration' },
      ...computeConfigDiff({ ...draft.config, exits: [], proxyProviders: [], ruleProviders: [], rules: [], proxyGroups: [] },
        draft.config, draft.changes)]
  }, [draft])

  const likelyRestart = useMemo(() => draft ? requiresRestartHint(draft.base, draft.config) : false, [draft])
  const groupDiffCount = useMemo(() => diffs.filter(d => d.section === 'proxyGroups').length, [diffs])
  const proxyDiffCount = useMemo(() => diffs.filter(d => d.section === 'exits').length, [diffs])
  const rulesDiffCount = useMemo(() => diffs.filter(d => d.section === 'rules').length, [diffs])
  const advancedDiffCount = useMemo(() => diffs.filter(d => {
    if (d.section === 'exits' || d.section === 'proxyGroups' || d.section === 'rules') return false
    if (d.section === 'general' && (
      d.description === 'Initial configuration'
      || d.description.startsWith('basic.mode · ')
      || d.description.startsWith('basic.globalTarget · ')
      || d.description.startsWith('traffic.mode · ')
      || d.description.startsWith('traffic.guardMode · ')
    )) return false
    return true
  }).length, [diffs])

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
    setModal('apply')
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
    setEditProxyFocus(undefined)
    if (next.openModal === 'settings-providers') {
      setSettingsSub('providers')
      setModal('settings')
    } else if (next.openModal === 'proxy') {
      setModal('proxy')
    } else {
      setModal(null)
    }
    setImportNotice(next.notice ?? [])
    setValidation(undefined)
  }

  const newProvider = () => ({
    id: createItemId(), name: '', sourceKind: e.ProviderSourceKind.LocalFile,
    localFilePath: null, refreshIntervalSeconds: null, hasSecret: false,
  })
  const health = { healthCheckUrl: null, healthCheckIntervalSeconds: null }

  const modeDirty = !!draft?.base && (
    draft.base.basic.mode !== draft.config.basic.mode
    || (draft.base.basic.globalTarget ?? null) !== (draft.config.basic.globalTarget ?? null)
  )
  const trafficDirty = !!draft?.base && draft.base.traffic.mode !== draft.config.traffic.mode
  const guardDirty = !!draft?.base && draft.base.traffic.guardMode !== draft.config.traffic.guardMode

  const dockSticky = dirty || operationLocked || !!validation

  const globalGroupNames = config ? config.proxyGroups.map(g => g.name).filter(Boolean) : []
  const globalExitNames = config ? config.exits.map(x => x.name).filter(Boolean) : []
  const currentGlobalTarget = config?.basic.globalTarget ?? null
  const globalTargetValid = !!currentGlobalTarget && (
    globalGroupNames.includes(currentGlobalTarget) || globalExitNames.includes(currentGlobalTarget)
  )
  const hasAnyGlobalCandidate = globalGroupNames.length > 0 || globalExitNames.length > 0
  const routingScope = useMemo(() => {
    const groups = (config?.proxyGroups ?? []).map(g => ({ name: g.name, members: g.proxies }))
    const proxyNames = (config?.exits ?? []).map(x => x.name)
    const rawTarget = config?.basic.mode === e.RoutingMode.Global ? (config.basic.globalTarget ?? null) : null
    const valid = !!rawTarget && (groups.some(g => g.name === rawTarget) || proxyNames.includes(rawTarget))
    return computeActiveRoutingScope({
      mode: config?.basic.mode === e.RoutingMode.Global ? 'Global' : config?.basic.mode === e.RoutingMode.Direct ? 'Direct' : 'Rule',
      target: valid ? rawTarget : null,
      groups,
      proxyNames,
    })
  }, [config])
  const unusedGroupCount = config ? config.proxyGroups.filter(g => g.name && !routingScope.activeGroupNames.has(g.name)).length : 0
  const unusedProxyCount = config ? config.exits.filter(x => x.name && !routingScope.activeProxyNames.has(x.name)).length : 0
  const rulesCollapsed = routingScope.rulesBypassed && rulesDiffCount === 0 && rulesRevealedMode !== routingScope.mode
  const switchToRule = () => {
    if (!config || blocked || !canWrite) return
    edit(updateSection(config, 'basic', { ...config.basic, mode: e.RoutingMode.Rule, globalTarget: null }))
  }
  const plural = (n: number, one: string, many: string) => `${String(n)} ${n === 1 ? one : many}`

  const modeHint = config?.basic.mode === e.RoutingMode.Global
    ? (currentGlobalTarget && globalTargetValid
      ? `All traffic routes via ${currentGlobalTarget}, bypassing ordered rules.`
      : 'Choose a proxy group or proxy to route all traffic through.')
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
    {/* MACHINE-WIDE POLICY */}
    {allowed && config && <section className={'card rail-card space-y-3' + ((modeDirty || trafficDirty || guardDirty) ? ' card-dirty' : '')}
      aria-label="Machine-wide policy">
      <div className="policy-band-head">
        <div className="actions">
          <h2 className="text-sm font-semibold tracking-tight">Machine-wide policy</h2>
          {(modeDirty || trafficDirty || guardDirty)
            ? <ScopeTag kind="staged">Unsaved · Apply below</ScopeTag>
            : <ScopeTag kind="draft">Saves on Apply · Rev {revision}</ScopeTag>}
          {routingScope.mode === 'Global' && <Badge tone="warn">
            Global mode · → {globalTargetValid && currentGlobalTarget ? currentGlobalTarget : 'Choose target'}
          </Badge>}
          {routingScope.mode === 'Direct' && <Badge tone="warn">
            Direct mode · Proxies &amp; rules bypassed
          </Badge>}
        </div>
        <div className="actions">
          {current === 0 && <Button variant="ghost" tooltip={tips.config.backToSetup} disabled={operationLocked || checking} onClick={reset}>← Back to setup</Button>}
          {onOpenImport && <Button variant="ghost" tooltip={tips.config.importYaml} disabled={disabled || checking} onClick={onOpenImport}>Import YAML</Button>}
          {onExport && current > 0 && <Button variant="ghost" tooltip={tips.config.exportJson} busy={exporting} disabled={disabled} onClick={onExport}>Export JSON</Button>}
          {(current === 0 || onOpenImport || (onExport && current > 0)) && <span className="action-divider" aria-hidden="true" />}
          <Button variant="secondary" tooltip={tips.config.policyYaml} tooltipAlign="end" onClick={() => { setModal('yaml') }}>
            <CodeIcon />Policy YAML
          </Button>
          <Button variant="secondary" tooltip={tips.config.advanced} tooltipAlign="end" onClick={() => { setModal('settings') }}>
            <SlidersIcon />
            {advancedDiffCount > 0 ? `Advanced (${String(advancedDiffCount)})` : 'Advanced'}
          </Button>
        </div>
      </div>
      <div className="policy-grid">
        <div className={'policy-tile' + (modeDirty ? ' policy-tile-dirty' : routingScope.mode !== 'Rule' ? ' border-warn/40 bg-warn/5' : '')}>
          <div className="between">
            <strong className="text-xs uppercase tracking-wide text-secondary">Routing Mode</strong>
            {modeDirty ? <Badge tone="warn">Unsaved</Badge> : <small {...tip(tips.config.hotReloadHint, 'top', 'end')}>Hot-reload</small>}
          </div>
          <div className="seg" role="group" aria-label="Routing mode">
            {([
              [e.RoutingMode.Rule, 'Rule', tips.config.routingRule],
              [e.RoutingMode.Global, 'Global', tips.config.routingGlobal],
              [e.RoutingMode.Direct, 'Direct', tips.config.routingDirect],
            ] as const).map(([modeVal, label, tooltip]) => <button key={label} type="button" disabled={blocked || !canWrite}
              {...tip(tooltip, 'top', label === 'Rule' ? 'start' : 'center')}
              aria-pressed={config.basic.mode === modeVal}
              onClick={() => {
                const nextGlobalTarget = modeVal === e.RoutingMode.Global
                  ? (globalTargetValid ? currentGlobalTarget : (globalGroupNames[0] ?? globalExitNames[0] ?? null))
                  : null
                edit(updateSection(config, 'basic', { ...config.basic, mode: modeVal, globalTarget: nextGlobalTarget }))
              }}>{label}</button>)}
          </div>
          {config.basic.mode === e.RoutingMode.Global && <div className="mt-1 space-y-1">
            <label className="flex flex-col gap-1 text-xs text-secondary" {...tip(tips.config.globalTarget, 'top', 'start')}>
              <span>Global target</span>
              <select aria-label="Global routing target" disabled={blocked || !canWrite || !hasAnyGlobalCandidate}
                value={currentGlobalTarget ?? ''}
                onChange={ev => {
                  edit(updateSection(config, 'basic', { ...config.basic, globalTarget: ev.target.value || null }))
                }}>
                <option value="">Choose proxy group or proxy…</option>
                {globalGroupNames.length > 0 && <optgroup label="Proxy groups">
                  {globalGroupNames.map(name => <option key={name} value={name}>{name}</option>)}
                </optgroup>}
                {globalExitNames.length > 0 && <optgroup label="Proxies">
                  {globalExitNames.map(name => <option key={name} value={name}>{name}</option>)}
                </optgroup>}
              </select>
            </label>
            {!hasAnyGlobalCandidate
              ? <small className="block text-xs text-warn">Add at least one proxy or proxy group before applying Global mode.</small>
              : !globalTargetValid
                ? <small className="block text-xs text-warn">Choose a proxy group or proxy before applying Global mode.</small>
                : null}
          </div>}
          <small className="text-xs">{modeHint}</small>
        </div>

        <div className={'policy-tile' + (trafficDirty ? ' policy-tile-dirty' : '')}>
          <div className="between">
            <strong className="text-xs uppercase tracking-wide text-secondary">Traffic Capture</strong>
            {trafficDirty ? <Badge tone="warn">Unsaved</Badge> : <small {...tip(tips.config.restartHint, 'top', 'end')}>Restart</small>}
          </div>
          <div className="seg" role="group" aria-label="Traffic mode">
            <button type="button" disabled={blocked || !canWrite} aria-pressed={config.traffic.mode === e.TrafficMode.Tun}
              {...tip(tips.config.captureTunnel, 'top', 'start')}
              onClick={() => {
                edit({
                  ...config,
                  traffic: { ...config.traffic, mode: e.TrafficMode.Tun },
                  tunnel: { ...config.tunnel, enable: true },
                })
              }}>Tunnel</button>
            <button type="button" disabled={blocked || !canWrite} aria-pressed={config.traffic.mode === e.TrafficMode.SystemProxy}
              {...tip(tips.config.captureSystemProxy)}
              onClick={() => { edit(updateSection(config, 'traffic', { ...config.traffic, mode: e.TrafficMode.SystemProxy, guardMode: e.GuardMode.Off })) }}>System proxy</button>
          </div>
          <small className="text-xs">{trafficHint}</small>
        </div>

        <div className={'policy-tile' + (guardDirty ? ' policy-tile-dirty' : '')}>
          <div className="between">
            <strong className="text-xs uppercase tracking-wide text-secondary">Leak Guard</strong>
            {guardDirty ? <Badge tone="warn">Unsaved</Badge> : <small {...tip(tips.config.restartHint, 'top', 'end')}>Restart</small>}
          </div>
          <div className="seg" role="group" aria-label="Guard mode">
            <button type="button" disabled={blocked || !canWrite || config.traffic.mode !== e.TrafficMode.Tun}
              {...tip(tips.config.guardProtected, 'top', 'start')}
              aria-pressed={config.traffic.guardMode === e.GuardMode.GuardTunnel}
              onClick={() => { edit(updateSection(config, 'traffic', { ...config.traffic, guardMode: e.GuardMode.GuardTunnel })) }}>Protected</button>
            <button type="button" disabled={blocked || !canWrite}
              {...tip(tips.config.guardOff)}
              aria-pressed={config.traffic.guardMode === e.GuardMode.Off}
              onClick={() => { edit(updateSection(config, 'traffic', { ...config.traffic, guardMode: e.GuardMode.Off })) }}>Off</button>
          </div>
          <small className="text-xs">{guardHint}</small>
        </div>
      </div>
      {routingScope.mode !== 'Rule' && <div className="notice tone-warn text-xs">
        <span>
          {routingScope.mode === 'Direct'
            ? <>All traffic bypasses proxies — <strong>{plural(config.proxyGroups.length, 'group', 'groups')}</strong>, <strong>{plural(config.exits.length, 'proxy', 'proxies')}</strong>, and <strong>{plural(config.rules.length, 'rule', 'rules')}</strong> below are bypassed and stay saved and editable.</>
            : globalTargetValid && currentGlobalTarget
              ? <>All traffic routes via <strong>{currentGlobalTarget}</strong> — {unusedGroupCount > 0 ? <><strong>{plural(unusedGroupCount, 'unused group', 'unused groups')}</strong>, </> : null}{unusedProxyCount > 0 ? <><strong>{plural(unusedProxyCount, 'unused proxy', 'unused proxies')}</strong>, and </> : null}<strong>{plural(config.rules.length, 'paused rule', 'paused rules')}</strong> below stay saved and editable.</>
              : <>Global mode is selected — choose a Global target above. <strong>{plural(config.rules.length, 'ordered rule', 'ordered rules')}</strong> below are paused and stay saved and editable.</>}
        </span>
        <Button variant="ghost" disabled={blocked || !canWrite} onClick={switchToRule}>Switch to Rule</Button>
      </div>}
    </section>}

    {/* SMART IMPORT RECONCILIATION DIALOG */}
    {reconciledPreview && <ConfirmDialog open title="Load imported configuration into draft?" confirmLabel="Load into draft"
      busy={current > 0 && !active} onClose={clearImport} onConfirm={() => {
        actionEpochRef.current += 1
        setDraft({ revision: current, base: active, config: cloneSnapshot(reconciledPreview.config), changes: [] })
        setDraftEpoch(n => n + 1)
        setValidation(undefined)
        const notes: string[] = []
        if (reconciledPreview.exitsNeedingCredentials.length > 0) {
          notes.push(`Enter credentials for new or modified proxy/proxies: ${reconciledPreview.exitsNeedingCredentials.join(', ')}.`)
        }
        if (reconciledPreview.providersNeedingCredentials.length > 0) {
          notes.push(`Enter remote HTTPS URL for provider(s): ${reconciledPreview.providersNeedingCredentials.join(', ')}.`)
        }
        setImportNotice(notes)
        clearImport()
      }}>
      <p>{reconciledPreview.config.exits.length} {reconciledPreview.config.exits.length === 1 ? 'proxy' : 'proxies'} · {reconciledPreview.config.proxyGroups.length} groups · {reconciledPreview.config.rules.length} rules.</p>
      {reconciledPreview.preservedExitCount > 0 && <p className="text-ok">
        {reconciledPreview.preservedExitCount} unchanged {reconciledPreview.preservedExitCount === 1 ? 'proxy' : 'proxies'} matched your active config and will keep saved credentials automatically.
      </p>}
      {reconciledPreview.exitsNeedingCredentials.length > 0 && <p className="text-warn">
        New or modified {reconciledPreview.exitsNeedingCredentials.length === 1 ? 'proxy needs' : 'proxies need'} credentials entered in plain fields before applying: {reconciledPreview.exitsNeedingCredentials.join(', ')}.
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

    {/* DEDICATED PROXY GROUPS SECTION (CONFIG-ONLY) */}
    {allowed && config && <ProxyGroupsConfigPanel
      config={config}
      activeConfig={active}
      revision={current}
      groupDiffCount={groupDiffCount}
      routingScope={routingScope}
      onOpenEditGroups={(name?: string) => {
        setEditGroupFocus(name)
        setModal('groups')
      }}
    />}

    {/* DEDICATED PROXY PANEL */}
    {allowed && config && <ProxyPanel
      config={config}
      activeConfig={active}
      revision={current}
      changes={changes}
      latencies={emptyLatencies}
      proxyDiffCount={proxyDiffCount}
      routingScope={routingScope}
      onOpenEditProxy={(id?: string) => {
        setEditProxyFocus(id)
        setModal('proxy')
      }}
    />}

    {/* DEDICATED RULES SECTION */}
    {!allowed ? <Card><p>Read only · Administer is required to inspect or modify configuration.</p></Card>
      : !config ? <Card>{current > 0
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
            />}</Card>
        : <section className={'card rail-card space-y-3'
            + (rulesDiffCount > 0 ? ' card-dirty' : routingScope.rulesBypassed ? ' border-dashed border-line/80' : '')} aria-label="Rules">
            <div className="between">
              <div className="actions">
                <h2 className="text-sm font-semibold tracking-tight">Rules</h2>
                <Badge>{config.rules.length}</Badge>
                {routingScope.rulesBypassed && <Badge tone="warn">Paused in {routingScope.mode}</Badge>}
                {rulesDiffCount > 0
                  ? <ScopeTag kind="staged">{rulesDiffCount} unsaved edit{rulesDiffCount === 1 ? '' : 's'} · Apply below</ScopeTag>
                  : <ScopeTag kind="draft">Saves on Apply</ScopeTag>}
              </div>
              <div className="actions">
                {routingScope.rulesBypassed ? <>
                  <Button variant="ghost" disabled={blocked || !canWrite} onClick={switchToRule}>Switch to Rule</Button>
                  {rulesDiffCount === 0 && <Button variant={rulesCollapsed ? 'secondary' : 'ghost'}
                    aria-expanded={!rulesCollapsed}
                    onClick={() => { setRulesRevealedMode(rulesCollapsed ? routingScope.mode : null) }}>
                    {rulesCollapsed ? 'Show & edit rules' : 'Hide rules'}
                  </Button>}
                </> : <small>Evaluated top to bottom · first match wins</small>}
              </div>
            </div>

            {rulesCollapsed
              ? <p className="text-xs">
                  {plural(config.rules.length, 'saved rule is', 'saved rules are')} paused while Routing Mode is {routingScope.mode}. They remain preserved and editable via Show &amp; edit rules.
                </p>
              : <div className={routingScope.rulesBypassed ? 'space-y-3 opacity-80 hover:opacity-100 focus-within:opacity-100 transition-opacity' : 'space-y-3'}>
                  <RuleRoutingWorkspace
                    config={config}
                    revision={revision}
                    liveGroups={liveGroups}
                    latencies={emptyLatencies}
                    disabled={blocked || !canWrite}
                    onChangeRules={rules => { edit(updateSection(config, 'rules', rules)) }}
                    onOpenRuleProviders={() => { setSettingsSub('providers'); setModal('settings') }}
                    renderPredicateEditor={(rule, onChangeMatcher) =>
                      <Predicate root={rule.matcher} node={rule.matcher} path={[]} change={onChangeMatcher} />}
                  />
                </div>}

            <Warnings config={config} />
          </section>}

    {/* STICKY BOTTOM STAGED CHANGES & LIVE OPERATION DOCK */}
    {(dirty || (!!config && !!operationBanner) || !!validation) && <div className={dockSticky ? 'apply-dock apply-dock-sticky' : 'apply-dock'} role="region" aria-label="Staged changes and apply">
      {!!config && operationBanner}
      {validation && !validation.ok && <RefusalBanner action="Validate configuration" error={validation.error} />}
      {validation?.ok && !validation.data.valid && <div className="space-y-1">
        {validation.data.errors.map((err, i) => <p key={i} className="text-xs text-alert">{err}</p>)}
      </div>}
      {dirty && <div className="between">
        <div className="actions min-w-0 flex-1">
          <Badge tone={current === 0 || !likelyRestart ? 'ok' : 'warn'}
            tooltip={current === 0 ? tips.config.dockInitial : likelyRestart ? tips.config.dockRestart : tips.config.dockHotReload}
            tooltipAlign="start">
            {current === 0 ? 'Initial apply · starts engine' : likelyRestart ? 'Brief engine restart' : 'Hot-reload'}
          </Badge>
          <strong className="shrink-0 text-xs">{diffs.length} unsaved change{diffs.length > 1 ? 's' : ''}</strong>
          <input className="min-w-44 grow text-xs" aria-label="Change summary" maxLength={180}
            placeholder={autoSummary || 'Describe this change'} value={customSummary}
            onChange={ev => { setCustomSummary(ev.target.value) }} />
        </div>
        <div className="actions">
          <Button variant="ghost" tooltip={tips.config.diff} onClick={() => { setModal('diff') }}>Diff</Button>
          <Button variant="ghost" tooltip={tips.config.discard} disabled={checking} onClick={() => { setModal('discard') }}>Discard</Button>
          {canWrite && <>
            <span className="action-divider" aria-hidden="true" />
            <Button variant={likelyRestart && current > 0 ? 'caution' : 'primary'} immediate
              tooltip={tips.config.apply} tooltipAlign="end"
              busy={checking} disabled={blocked || !config || !validSecretChangesForConfig(config, changes)}
              onClick={() => { void handleOneStepApply() }}>
              {checking ? 'Validating…' : current === 0 ? 'Apply & Start Engine' : likelyRestart ? 'Apply & Restart' : 'Apply changes'}
            </Button>
          </>}
        </div>
      </div>}
    </div>}

    {/* DIALOGS */}
    {modal === 'groups' && allowed && config && <Dialog open size="wide" title="Edit proxy groups"
      onClose={() => { setModal(null) }}
      actions={<Button variant="primary" onClick={() => { setModal(null) }}>Done</Button>}>
      <div className="space-y-3">
        <div className="between">
          {groupDiffCount > 0
            ? <ScopeTag kind="staged">{groupDiffCount} unsaved group edit{groupDiffCount === 1 ? '' : 's'} · click Apply below after closing</ScopeTag>
            : <ScopeTag kind="draft">Saves on Apply · Rev {revision}</ScopeTag>}
          {!canWrite && <small>Read only · Administer required to edit</small>}
        </div>
        <fieldset disabled={blocked || !canWrite} className="min-w-0 space-y-3 border-0 p-0">
          <ProxyGroupsEditor key={editGroupFocus ?? '__all__'} config={config}
            {...(editGroupFocus ? { initialGroupName: editGroupFocus } : {})}
            onChangeGroups={rows => { edit(updateSection(config, 'proxyGroups', rows)) }} />
        </fieldset>
      </div>
    </Dialog>}

    {modal === 'proxy' && allowed && config && <Dialog open size="wide" title="Edit proxy"
      onClose={() => { setModal(null) }}
      actions={<Button variant="primary" onClick={() => { setModal(null) }}>Done</Button>}>
      <div className="space-y-3">
        <div className="between">
          {proxyDiffCount > 0
            ? <ScopeTag kind="staged">{proxyDiffCount} unsaved proxy edit{proxyDiffCount === 1 ? '' : 's'} · click Apply below after closing</ScopeTag>
            : <ScopeTag kind="draft">Saves on Apply · Rev {revision}</ScopeTag>}
          {!canWrite && <small>Read only · Administer required to edit</small>}
        </div>
        <fieldset disabled={blocked || !canWrite} className="min-w-0 space-y-3 border-0 p-0">
          <GroupedExitsEditor key={editProxyFocus ?? '__all__'} config={config}
            {...(editProxyFocus ? { initialProxyId: editProxyFocus } : {})}
            changes={changes}
            draftEpoch={draftEpoch}
            onChangeExits={(rows, nextChanges) => { edit(updateSection(config, 'exits', rows), nextChanges) }}
            onChangeChanges={next => { edit(config, next) }} />
        </fieldset>
      </div>
    </Dialog>}

    {modal === 'yaml' && allowed && config && <Dialog open size="wide" title="Policy YAML"
      onClose={() => { setModal(null) }}
      actions={<Button variant="primary" onClick={() => { setModal(null) }}>Done</Button>}>
      <PolicyYamlView config={config} changes={changes} hasDraftChanges={dirty} hasConfig={current > 0} />
    </Dialog>}

    {modal === 'settings' && allowed && config && <Dialog open size="wide" title="Advanced settings"
      onClose={() => { setModal(null) }}
      actions={<Button variant="primary" onClick={() => { setModal(null) }}>Done</Button>}>
      <div className="space-y-4">
        <div className="between">
          {advancedDiffCount > 0
            ? <ScopeTag kind="staged">{advancedDiffCount} unsaved setting edit{advancedDiffCount === 1 ? '' : 's'} · click Apply below after closing</ScopeTag>
            : <ScopeTag kind="draft">Saves on Apply · Rev {revision}</ScopeTag>}
          {!canWrite && <small>Read only · Administer required to edit</small>}
        </div>

        <div className="actions" role="tablist" aria-label="Advanced sections">
          {([
            ['traffic', 'Traffic & Tunnel', tips.config.advTraffic],
            ['dns', 'DNS & Synthetic IP', tips.config.advDns],
            ['listeners', 'Listeners & General', tips.config.advListeners],
            ['providers', `Providers (${String(config.proxyProviders.length + config.ruleProviders.length)})`, tips.config.advProviders],
            ['sniffer', 'Sniffer', tips.config.advSniffer],
          ] as const).map(([key, label, tooltip]) => <Button key={key} role="tab" aria-selected={settingsSub === key}
            tooltip={tooltip} tooltipPos="bottom" tooltipAlign={key === 'traffic' ? 'start' : key === 'sniffer' ? 'end' : 'center'}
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
              <Fields value={config.basic} omit={[...listenerFields, 'globalTarget']} change={v => { edit(updateSection(config, 'basic', v)) }}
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

        <Warnings config={config} />
      </div>
    </Dialog>}

    {modal === 'diff' && <Dialog open size="wide" title="Staged configuration changes" onClose={() => { setModal(null) }}>
      <Changes differences={diffs} />
    </Dialog>}

    <ConfirmDialog open={modal === 'apply' && dirty && !blocked} tone="primary" immediate
      title={current === 0 ? 'Apply Revision 1 and start Engine?' : 'Apply configuration changes?'}
      confirmLabel={current === 0 ? 'Apply & Start Engine' : 'Apply changes'}
      onClose={() => { setModal(null) }} onConfirm={dispatchApply}>
      <p>{current === 0
        ? 'This writes Revision 1 and starts the engine on this Mac.'
        : 'This validates and activates a new configuration revision without restarting the engine process.'}</p>
      <p>Summary: <strong>{effectiveSummary}</strong></p>
      {validation?.ok && validation.data.warnings.map((w, i) => <p key={i} className="text-warn">{w}</p>)}
      <Changes differences={diffs} />
    </ConfirmDialog>

    <ConfirmDialog open={modal === 'restart' && dirty && !blocked} title="Apply changes with brief engine restart?"
      confirmLabel="Apply & Restart" tone="caution" immediate onClose={() => { setModal(null) }} onConfirm={dispatchApply}>
      <p>This update changes tunnel, guard, or listener settings and requires a brief engine restart. Active connections may reconnect.</p>
      <p>Summary: <strong>{effectiveSummary}</strong></p>
      {validation?.ok && validation.data.warnings.map((w, i) => <p key={i} className="text-warn">{w}</p>)}
      <Changes differences={diffs} />
    </ConfirmDialog>

    <ConfirmDialog open={modal === 'discard'} title="Discard unsaved changes?" confirmLabel="Discard" tone="danger"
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
