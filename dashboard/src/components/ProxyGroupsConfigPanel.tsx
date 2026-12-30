import { useMemo, useState } from 'react'
import type { ConfigSnapshot, ExitFields } from '../api.ts'
import { tip, tips } from '../lib/tooltips.ts'
import { Badge, ScopeTag } from '../ui/Badge.tsx'
import { Button, EditIcon } from '../ui/Button.tsx'
import {
  buildProxyGroupConfigEntries, protocolDisplay, type ActiveRoutingScope,
  type ProxyGroupConfigDraftStatus, type ProxyGroupConfigEntry,
} from './configPresentation.ts'

const COMPACT_LIMIT = 8

function draftStatusBadge(status: ProxyGroupConfigDraftStatus) {
  switch (status) {
    case 'removed': return <Badge tone="alert" tooltip={tips.draftStatus.removed}>Removing</Badge>
    case 'draft-only': return <Badge tone="warn" tooltip={tips.draftStatus.draft}>Draft</Badge>
    case 'modified': return <Badge tone="warn" tooltip={tips.draftStatus.modified}>Edited</Badge>
    case 'clean': return null
  }
}

function memberPreview(entry: ProxyGroupConfigEntry): string {
  if (entry.proxies.length > 0) {
    const head = entry.proxies.slice(0, 3).join(', ')
    const extra = entry.proxies.length - 3
    return extra > 0 ? `${head} +${String(extra)}` : head
  }
  if (entry.useProviders.length > 0) {
    return `${String(entry.useProviders.length)} provider${entry.useProviders.length === 1 ? '' : 's'}`
  }
  return 'No members yet'
}

function entryMicroHint(entry: ProxyGroupConfigEntry): string {
  if (entry.draftStatus === 'removed') return 'Pending removal · apply below'
  if (entry.draftStatus === 'draft-only') return 'Unsaved · apply below to activate'
  return 'Click to edit group'
}

function memberSubtitle(name: string, exitsByName: ReadonlyMap<string, ExitFields>, groupNames: ReadonlySet<string>): string {
  const exit = exitsByName.get(name)
  if (exit) return `${protocolDisplay[exit.protocol]} · ${exit.server}:${String(exit.port)}`
  if (groupNames.has(name)) return 'Proxy group'
  const upper = name.toUpperCase()
  if (upper === 'DIRECT') return 'Direct Mac'
  if (upper === 'REJECT') return 'Drop'
  return 'Provider proxy'
}

export function ProxyGroupsConfigPanel({
  config, activeConfig, revision, groupDiffCount, routingScope, onOpenEditGroups,
}: {
  config: ConfigSnapshot
  activeConfig: ConfigSnapshot | null
  revision: number
  groupDiffCount: number
  routingScope?: ActiveRoutingScope
  onOpenEditGroups?: (focusGroupName?: string) => void
}) {
  const [expandedAll, setExpandedAll] = useState(false)
  const [filterQuery, setFilterQuery] = useState('')
  const [revealedKey, setRevealedKey] = useState<string | null>(null)

  const scopeKey = `${routingScope?.mode ?? 'Rule'}:${routingScope?.target ?? ''}`
  const groupsBypassed = routingScope?.groupsBypassed ?? false
  const collapsed = groupsBypassed && groupDiffCount === 0 && revealedKey !== scopeKey

  const entries = useMemo(() => buildProxyGroupConfigEntries({
    configuredGroups: config.proxyGroups,
    activeGroups: activeConfig?.proxyGroups ?? null,
    hasActiveRevision: revision > 0,
  }), [config.proxyGroups, activeConfig, revision])

  const exitsByName = useMemo(() => new Map(config.exits.filter(x => Boolean(x.name)).map(x => [x.name, x])), [config.exits])
  const groupNames = useMemo(() => new Set(config.proxyGroups.map(g => g.name).filter(Boolean)), [config.proxyGroups])

  const visibleCompact = entries.slice(0, COMPACT_LIMIT)

  const filteredQuery = filterQuery.trim().toLowerCase()
  const filteredEntries = useMemo(() => {
    if (!filteredQuery) return entries
    return entries.filter(entry => {
      const haystack = [
        entry.name,
        entry.kind,
        entry.strategyLabel,
        ...entry.proxies,
        ...entry.useProviders,
      ].join(' ').toLowerCase()
      return haystack.includes(filteredQuery)
    })
  }, [entries, filteredQuery])

  function openEntry(entry: ProxyGroupConfigEntry) {
    if (!onOpenEditGroups) return
    if (entry.draftStatus === 'removed') onOpenEditGroups()
    else onOpenEditGroups(entry.name || undefined)
  }

  function groupScopeState(name: string): 'target' | 'path' | 'unused' | 'normal' {
    if (!routingScope || routingScope.mode === 'Rule') return 'normal'
    if (routingScope.mode === 'Global' && !routingScope.target) return 'normal'
    if (routingScope.mode === 'Global' && name === routingScope.target) return 'target'
    if (routingScope.mode === 'Global' && routingScope.activeGroupNames.has(name)) return 'path'
    return 'unused'
  }

  function renderGroupCard(entry: ProxyGroupConfigEntry) {
    const displayName = entry.name || 'Untitled'
    const scopeState = groupScopeState(entry.name)
    const cardClasses = 'live-ribbon-card'
      + (entry.draftStatus === 'draft-only' ? ' live-ribbon-card-draft' : '')
      + (entry.draftStatus === 'modified' || entry.draftStatus === 'removed' ? ' live-ribbon-card-modified' : '')
      + (scopeState === 'target' ? ' border-ok/45 bg-ok/5' : '')
      + (scopeState === 'path' ? ' border-ok/35' : '')
      + (scopeState === 'unused' ? ' opacity-45 hover:opacity-90 transition-opacity' : '')
    const hint = entry.draftStatus === 'clean' && scopeState === 'unused' && routingScope
      ? `Unused in ${routingScope.mode} · click to edit`
      : scopeState === 'target'
        ? `● Global target · ${entryMicroHint(entry)}`
        : scopeState === 'path'
          ? `● In Global path · ${entryMicroHint(entry)}`
          : entryMicroHint(entry)
    return <button key={entry.id} type="button" className={cardClasses}
      disabled={!onOpenEditGroups}
      onClick={() => { openEntry(entry) }}>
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
        <span className="min-w-0 flex-1 truncate font-mono text-xs text-secondary" title={memberPreview(entry)}>
          {memberPreview(entry)}
        </span>
        <small className="shrink-0 text-[11px] text-secondary">
          {entry.proxies.length} member{entry.proxies.length === 1 ? '' : 's'}
        </small>
      </span>
      <span className={'block truncate text-[11px] ' + (scopeState === 'target' || scopeState === 'path' ? 'font-medium text-ok' : 'text-secondary')}>{hint}</span>
    </button>
  }

  return <section className={'card rail-card space-y-3'
    + (groupDiffCount > 0 ? ' card-dirty' : groupsBypassed ? ' border-dashed border-line/80' : '')} aria-label="Proxy groups">
    <div className="between">
      <div className="actions">
        <h2 className="text-sm font-semibold tracking-tight">Proxy Groups</h2>
        <Badge>{config.proxyGroups.length}</Badge>
        {groupsBypassed
          ? <Badge tone="warn">{routingScope?.mode === 'Direct' ? 'Bypassed in Direct' : 'Unused in Global'}</Badge>
          : routingScope?.mode === 'Global' && routingScope.activeGroupNames.size > 0
            ? <Badge tone="ok">{routingScope.activeGroupNames.size === 1 && routingScope.target
              ? `Active: ${routingScope.target}`
              : `${String(routingScope.activeGroupNames.size)} of ${String(config.proxyGroups.length)} active`}</Badge>
            : null}
        {groupDiffCount > 0
          ? <ScopeTag kind="staged">{groupDiffCount} unsaved edit{groupDiffCount === 1 ? '' : 's'} · Apply below</ScopeTag>
          : <ScopeTag kind="draft">Saves on Apply</ScopeTag>}
      </div>
      <div className="actions">
        {groupsBypassed && groupDiffCount === 0 && <Button variant={collapsed ? 'secondary' : 'ghost'}
          aria-expanded={!collapsed}
          onClick={() => { setRevealedKey(collapsed ? scopeKey : null) }}>
          {collapsed ? 'Show & edit' : 'Hide'}
        </Button>}
        {!collapsed && entries.length > 0 && <Button variant="ghost" tooltip={tips.groups.toggleExpand} onClick={() => { setExpandedAll(v => !v); setFilterQuery('') }}>
          {expandedAll ? 'Compact view' : 'Expand all'}
        </Button>}
        {onOpenEditGroups && (entries.length > 0 || (groupsBypassed && groupDiffCount === 0)) && <span className="action-divider" aria-hidden="true" />}
        {onOpenEditGroups && <Button variant="secondary" tooltip={tips.groups.editGroups} tooltipAlign="end" onClick={() => { onOpenEditGroups() }}>
          <EditIcon />
          {groupDiffCount > 0 ? `Edit groups (${String(groupDiffCount)})` : 'Edit groups'}
        </Button>}
      </div>
    </div>

    {collapsed
      ? <p className="text-xs">
          {routingScope?.mode === 'Direct'
            ? 'All saved proxy groups are bypassed while Routing Mode is Direct. They remain saved and editable via Show & edit or Edit groups.'
            : <>No proxy group carries traffic while Global routes directly via <strong>{routingScope?.target}</strong>. Saved groups remain editable via Show &amp; edit or Edit groups.</>}
        </p>
      : !entries.length
      ? <p className="text-xs">No proxy groups configured yet. Select Edit groups to create one.</p>
      : !expandedAll ? <>
        <div className="live-ribbon-grid">
          {visibleCompact.map(renderGroupCard)}
        </div>
        {entries.length > COMPACT_LIMIT && <div className="actions">
          <Button variant="ghost" onClick={() => { setExpandedAll(true); setFilterQuery('') }}>
            Show all ({entries.length})
          </Button>
        </div>}
      </> : <div className="space-y-3">
        <div className="between">
          <div className="actions">
            <input
              type="search"
              data-filter
              className="w-64 text-xs"
              aria-label="Filter proxy groups or members"
              placeholder="Filter groups or members…"
              value={filterQuery}
              onChange={ev => { setFilterQuery(ev.target.value) }}
            />
            <small>{filteredEntries.length} of {entries.length} groups</small>
          </div>
        </div>

        {!filteredEntries.length ? <p className="text-xs">No matching proxy groups or members.</p>
          : <div className="space-y-3">
            {filteredEntries.map(entry => {
              const scopeState = groupScopeState(entry.name)
              const sectionClass = 'exit-group-card'
                + (scopeState === 'target' ? ' border-ok/45 bg-ok/5' : '')
                + (scopeState === 'path' ? ' border-ok/35' : '')
                + (scopeState === 'unused' ? ' opacity-45 hover:opacity-90 transition-opacity' : '')
              return <section key={entry.id} className={sectionClass}>
              <div className="between px-3 py-2.5">
                <div className="actions min-w-0">
                  <strong className="text-sm font-semibold text-ink">{entry.name || 'Untitled'}</strong>
                  <span className={'kind-tag' + (entry.kind === 'Select' ? ' kind-tag-select' : '')} {...tip(tips.groupKind[entry.kind])}>{entry.kind}</span>
                  {scopeState === 'target' && <Badge tone="ok">Global target</Badge>}
                  {scopeState === 'path' && <Badge tone="ok">In Global path</Badge>}
                  {draftStatusBadge(entry.draftStatus)}
                  <small className="text-xs">
                    {entry.proxies.length} member{entry.proxies.length === 1 ? '' : 's'}
                    {entry.useProviders.length > 0 ? ` · ${String(entry.useProviders.length)} provider${entry.useProviders.length === 1 ? '' : 's'}` : ''}
                    {entry.healthCheckConfigured ? ' · Health check' : ''}
                  </small>
                </div>
                {onOpenEditGroups && entry.draftStatus !== 'removed' && <Button variant="secondary"
                  tooltip={tips.groups.editGroups} tooltipAlign="end"
                  onClick={() => { openEntry(entry) }}>
                  <EditIcon />
                  Edit group
                </Button>}
              </div>
              <div className="border-t border-line p-3">
                {entry.proxies.length > 0 ? <div className="exit-grid">
                  {entry.proxies.map((member, idx) => <div key={member + ':' + String(idx)} className="exit-tile exit-tile-readonly">
                    <span className="min-w-0 flex-1 text-left">
                      <span className="block truncate text-xs font-semibold text-ink" title={member}>
                        #{idx + 1} {member}
                      </span>
                      <span className="block truncate font-mono text-[11px] text-secondary"
                        title={memberSubtitle(member, exitsByName, groupNames)}>
                        {memberSubtitle(member, exitsByName, groupNames)}
                      </span>
                    </span>
                  </div>)}
                </div> : <p className="text-xs">No static members configured.</p>}
              </div>
            </section>
            })}
          </div>}
      </div>}
  </section>
}
