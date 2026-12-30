import { useMemo, useState } from 'react'
import type { ConfigSnapshot, SecretChangeDto } from '../api.ts'
import { tip, tips } from '../lib/tooltips.ts'
import { Badge, ScopeTag } from '../ui/Badge.tsx'
import { Button, EditIcon } from '../ui/Button.tsx'
import {
  buildProxyPanelEntries, formatLatencyLabel, groupExitsByProtocol, groupExitsByProxyGroup,
  type ActiveRoutingScope, type ProxyCredentialStatus, type ProxyDraftStatus, type ProxyPanelEntry,
} from './configPresentation.ts'

const COMPACT_LIMIT = 8

function latencyTone(ms: number | 'error' | undefined): string {
  if (ms === undefined) return ''
  if (ms === 'error') return 'lat-slow'
  if (ms < 60) return 'lat-fast'
  if (ms < 120) return 'lat-mid'
  return 'lat-slow'
}

function draftStatusBadge(status: ProxyDraftStatus, credential: ProxyCredentialStatus) {
  switch (status) {
    case 'removed': return <Badge tone="alert" tooltip={tips.draftStatus.removed}>Removing</Badge>
    case 'draft-only': return <Badge tone="warn" tooltip={tips.draftStatus.draft}>Draft</Badge>
    case 'modified': return <Badge tone="warn" tooltip={tips.draftStatus.modified}>Edited</Badge>
    case 'clean':
      return credential === 'required' ? <Badge tone="warn" tooltip={tips.credentialStatus.required}>Credential required</Badge> : null
  }
}

function credentialLabel(status: ProxyCredentialStatus): string {
  switch (status) {
    case 'saved': return 'Saved'
    case 'staged': return 'New credential'
    case 'optional': return 'Optional'
    case 'required': return 'Required'
    case 'removing': return 'Removing'
  }
}

function entryMicroHint(entry: ProxyPanelEntry): string {
  if (entry.draftStatus === 'removed') return 'Pending removal · apply below'
  if (entry.draftStatus === 'draft-only') return 'Unsaved · apply below to activate'
  if (entry.groupNames.length > 0) return `Groups: ${entry.groupNames.join(', ')}`
  return 'Not in any group · click to edit'
}

function endpointText(entry: ProxyPanelEntry): string {
  if (!entry.server) return 'Server not set'
  return `${entry.server}:${String(entry.port)}`
}

export function ProxyPanel({
  config, activeConfig, revision, changes, latencies, proxyDiffCount, routingScope, onOpenEditProxy,
}: {
  config: ConfigSnapshot
  activeConfig: ConfigSnapshot | null
  revision: number
  changes: readonly SecretChangeDto[]
  latencies: Readonly<Record<string, number | 'error'>>
  proxyDiffCount: number
  routingScope?: ActiveRoutingScope
  onOpenEditProxy?: (focusProxyId?: string) => void
}) {
  const [expandedAll, setExpandedAll] = useState(false)
  const [groupBy, setGroupBy] = useState<'group' | 'protocol'>('group')
  const [filterQuery, setFilterQuery] = useState('')
  const [revealedKey, setRevealedKey] = useState<string | null>(null)

  const scopeKey = `${routingScope?.mode ?? 'Rule'}:${routingScope?.target ?? ''}`
  const proxiesBypassed = routingScope?.proxiesBypassed ?? false
  const collapsed = proxiesBypassed && proxyDiffCount === 0 && revealedKey !== scopeKey

  const entries = useMemo(() => buildProxyPanelEntries({
    configuredExits: config.exits,
    activeExits: activeConfig?.exits ?? null,
    proxyGroups: config.proxyGroups,
    secretChanges: changes,
    hasActiveRevision: revision > 0,
  }), [config.exits, config.proxyGroups, activeConfig, changes, revision])

  const entryById = useMemo(() => new Map(entries.map(entry => [entry.id, entry])), [entries])
  const visibleCompact = entries.slice(0, COMPACT_LIMIT)

  const filteredQuery = filterQuery.trim().toLowerCase()
  const filteredConfiguredExits = useMemo(() => {
    if (!filteredQuery) return config.exits
    return config.exits.filter(exit => {
      const entry = entryById.get(exit.id)
      const haystack = [
        exit.name,
        exit.server,
        String(exit.port),
        entry?.protocolLabel ?? '',
        ...(entry?.groupNames ?? []),
      ].join(' ').toLowerCase()
      return haystack.includes(filteredQuery)
    })
  }, [config.exits, entryById, filteredQuery])

  const groupedBuckets = useMemo(() => (
    groupBy === 'group'
      ? groupExitsByProxyGroup(filteredConfiguredExits, config.proxyGroups)
      : groupExitsByProtocol(filteredConfiguredExits)
  ), [filteredConfiguredExits, config.proxyGroups, groupBy])

  const removedEntries = useMemo(() => entries.filter(entry => {
    if (entry.draftStatus !== 'removed') return false
    if (!filteredQuery) return true
    return `${entry.name} ${entry.server} ${String(entry.port)} ${entry.protocolLabel}`
      .toLowerCase().includes(filteredQuery)
  }), [entries, filteredQuery])

  function openEntry(entry: ProxyPanelEntry) {
    if (!onOpenEditProxy) return
    if (entry.draftStatus === 'removed') onOpenEditProxy()
    else onOpenEditProxy(entry.id)
  }

  function proxyScopeState(name: string): 'target' | 'path' | 'unused' | 'normal' {
    if (!routingScope || routingScope.mode === 'Rule') return 'normal'
    if (routingScope.mode === 'Global' && !routingScope.target) return 'normal'
    if (routingScope.mode === 'Global' && routingScope.targetKind === 'proxy' && name === routingScope.target) return 'target'
    if (routingScope.mode === 'Global' && routingScope.activeProxyNames.has(name)) return 'path'
    return 'unused'
  }

  function renderProxyCard(entry: ProxyPanelEntry) {
    const ms = entry.name ? latencies[entry.name] : undefined
    const displayName = entry.name || 'Untitled'
    const scopeState = proxyScopeState(entry.name)
    const cardClasses = 'live-ribbon-card'
      + (entry.draftStatus === 'draft-only' ? ' live-ribbon-card-draft' : '')
      + (entry.draftStatus === 'modified' || entry.draftStatus === 'removed' ? ' live-ribbon-card-modified' : '')
      + (scopeState === 'target' ? ' border-ok/45 bg-ok/5' : '')
      + (scopeState === 'path' ? ' border-ok/30' : '')
      + (scopeState === 'unused' ? ' opacity-45 hover:opacity-90 transition-opacity' : '')
    const hint = entry.draftStatus === 'clean' && scopeState === 'unused' && routingScope
      ? `Unused in ${routingScope.mode} · click to edit`
      : scopeState === 'target'
        ? `● Global target · ${entryMicroHint(entry)}`
        : scopeState === 'path'
          ? `● In Global path · ${entryMicroHint(entry)}`
          : entryMicroHint(entry)
    return <button key={entry.id} type="button" className={cardClasses}
      disabled={!onOpenEditProxy}
      onClick={() => { openEntry(entry) }}>
      <span className="live-ribbon-row">
        <strong className="min-w-0 flex-1 truncate text-sm font-semibold text-ink" title={displayName}>
          {displayName}
        </strong>
        <span className="flex shrink-0 items-center gap-1">
          {draftStatusBadge(entry.draftStatus, entry.credentialStatus)}
          <span className="kind-tag">{entry.protocolLabel}</span>
        </span>
      </span>
      <span className="live-ribbon-row">
        <span className="min-w-0 flex-1 truncate font-mono text-xs text-secondary" title={endpointText(entry)}>
          {endpointText(entry)}
        </span>
        {ms !== undefined
          ? <span className={'lat-pill ' + latencyTone(ms)}>{formatLatencyLabel(ms)}</span>
          : <small className={'shrink-0 text-[11px] ' + (entry.credentialStatus === 'required' ? 'text-warn' : 'text-secondary')}
              {...tip(tips.credentialStatus[entry.credentialStatus], 'top', 'end')}>
              {credentialLabel(entry.credentialStatus)}
            </small>}
      </span>
      <span className={'block truncate text-[11px] ' + (scopeState === 'target' || scopeState === 'path' ? 'font-medium text-ok' : 'text-secondary')}>{hint}</span>
    </button>
  }

  function renderProxyTile(entry: ProxyPanelEntry) {
    const ms = entry.name ? latencies[entry.name] : undefined
    const displayName = entry.name || 'Untitled'
    const scopeState = proxyScopeState(entry.name)
    const tileClass = 'exit-tile'
      + (scopeState === 'target' ? ' border-ok/45 bg-ok/5' : '')
      + (scopeState === 'path' ? ' border-ok/30' : '')
      + (scopeState === 'unused' ? ' opacity-45 hover:opacity-90 transition-opacity' : '')
    return <button key={entry.id} type="button" data-list-item className={tileClass}
      disabled={!onOpenEditProxy}
      onClick={() => { openEntry(entry) }}>
      <span className="min-w-0 flex-1 text-left">
        <span className="flex items-center gap-1.5">
          <span className="truncate text-xs font-semibold text-ink" title={displayName}>{displayName}</span>
          {scopeState === 'target' && <Badge tone="ok">Global target</Badge>}
          {scopeState === 'path' && <Badge tone="ok">In Global path</Badge>}
          {draftStatusBadge(entry.draftStatus, entry.credentialStatus)}
        </span>
        <span className="block truncate font-mono text-[11px] text-secondary" title={endpointText(entry)}>
          {endpointText(entry)}
        </span>
      </span>
      <span className="flex shrink-0 items-center gap-1.5">
        {ms !== undefined && <span className={'lat-pill ' + latencyTone(ms)}>{formatLatencyLabel(ms)}</span>}
        <small className={'text-[11px] ' + (entry.credentialStatus === 'required' ? 'text-warn' : 'text-secondary')}
          {...tip(tips.credentialStatus[entry.credentialStatus], 'top', 'end')}>
          {credentialLabel(entry.credentialStatus)}
        </small>
      </span>
    </button>
  }

  return <section className={'card rail-card space-y-3'
    + (proxyDiffCount > 0 ? ' card-dirty' : proxiesBypassed ? ' border-dashed border-line/80' : '')} aria-label="Proxy">
    <div className="between">
      <div className="actions">
        <h2 className="text-sm font-semibold tracking-tight">Proxy</h2>
        <Badge>{config.exits.length}</Badge>
        {proxiesBypassed
          ? <Badge tone="warn">{routingScope?.mode === 'Direct' ? 'Bypassed in Direct' : 'Unused in Global'}</Badge>
          : routingScope?.mode === 'Global' && routingScope.activeProxyNames.size > 0
            ? <Badge tone="ok">{routingScope.targetKind === 'proxy' && routingScope.target
              ? `Active: ${routingScope.target}`
              : `${String(routingScope.activeProxyNames.size)} of ${String(config.exits.length)} in Global path`}</Badge>
            : null}
        {proxyDiffCount > 0
          ? <ScopeTag kind="staged">{proxyDiffCount} unsaved edit{proxyDiffCount === 1 ? '' : 's'} · Apply below</ScopeTag>
          : <ScopeTag kind="draft">Saves on Apply</ScopeTag>}
      </div>
      <div className="actions">
        {proxiesBypassed && proxyDiffCount === 0 && <Button variant={collapsed ? 'secondary' : 'ghost'}
          aria-expanded={!collapsed}
          onClick={() => { setRevealedKey(collapsed ? scopeKey : null) }}>
          {collapsed ? 'Show & edit' : 'Hide'}
        </Button>}
        {!collapsed && entries.length > 0 && <Button variant="ghost" tooltip={tips.groups.toggleExpand} onClick={() => { setExpandedAll(v => !v); setFilterQuery('') }}>
          {expandedAll ? 'Compact view' : 'Expand all'}
        </Button>}
        {onOpenEditProxy && (entries.length > 0 || (proxiesBypassed && proxyDiffCount === 0)) && <span className="action-divider" aria-hidden="true" />}
        {onOpenEditProxy && <Button variant="secondary" tooltip={tips.config.editProxy} tooltipAlign="end" onClick={() => { onOpenEditProxy() }}>
          <EditIcon />
          {proxyDiffCount > 0 ? `Edit proxy (${String(proxyDiffCount)})` : 'Edit proxy'}
        </Button>}
      </div>
    </div>

    {collapsed
      ? <p className="text-xs">
          {routingScope?.mode === 'Direct'
            ? 'All saved proxies are bypassed while Routing Mode is Direct. They remain saved and editable via Show & edit or Edit proxy.'
            : <>No configured proxy carries traffic while Global routes via <strong>{routingScope?.target}</strong>. Saved proxies remain editable via Show &amp; edit or Edit proxy.</>}
        </p>
      : !entries.length
      ? <p className="text-xs">No proxies configured yet. Select Edit proxy to add one.</p>
      : !expandedAll ? <>
        <div className="live-ribbon-grid">
          {visibleCompact.map(renderProxyCard)}
        </div>
        {entries.length > COMPACT_LIMIT && <div className="actions">
          <Button variant="ghost" onClick={() => { setExpandedAll(true); setFilterQuery('') }}>
            Show all ({entries.length})
          </Button>
        </div>}
      </> : <div className="space-y-3">
        <div className="between">
          <div className="actions">
            <input type="search" data-filter className="w-64 text-xs"
              aria-label="Filter proxies"
              placeholder="Filter proxy, server, protocol, or group…"
              value={filterQuery}
              onChange={ev => { setFilterQuery(ev.target.value) }} />
            <div className="seg" role="group" aria-label="Group proxies by">
              <button type="button" aria-pressed={groupBy === 'group'} onClick={() => { setGroupBy('group') }}>By Proxy Group</button>
              <button type="button" aria-pressed={groupBy === 'protocol'} onClick={() => { setGroupBy('protocol') }}>By Protocol</button>
            </div>
          </div>
          <small>{filteredConfiguredExits.length} of {config.exits.length} proxies</small>
        </div>

        {!groupedBuckets.length && !removedEntries.length
          ? <p className="text-xs">No matching proxies.</p>
          : <div className="space-y-3">
            {groupedBuckets.map(bucket => <section key={bucket.id} className="exit-group-card">
              <div className="between px-3 py-2">
                <div className="actions min-w-0">
                  <strong className="text-xs font-semibold text-ink">{bucket.label}</strong>
                  {bucket.sublabel && <span className={'kind-tag' + (bucket.sublabel === 'Select' ? ' kind-tag-select' : '')}>{bucket.sublabel}</span>}
                </div>
                <small>{bucket.items.length}</small>
              </div>
              <div className="exit-grid border-t border-line p-3">
                {bucket.items.map(({ exit }) => {
                  const entry = entryById.get(exit.id)
                  return entry ? renderProxyTile(entry) : null
                })}
              </div>
            </section>)}

            {removedEntries.length > 0 && <section className="exit-group-card">
              <div className="between px-3 py-2">
                <div className="actions">
                  <strong className="text-xs font-semibold text-ink">Pending removal</strong>
                  <Badge tone="alert">Removing</Badge>
                </div>
                <small>{removedEntries.length}</small>
              </div>
              <div className="exit-grid border-t border-line p-3">
                {removedEntries.map(renderProxyTile)}
              </div>
            </section>}
          </div>}
      </div>}
  </section>
}
