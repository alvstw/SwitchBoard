import { canonicalEnums as e, type ConfigSnapshot, type ExitProtocol, type ProxyGroupKind, type RoutingMapSnapshotDto, type RuleKind } from '../api.ts'
import { describeMatcher, enumLabel } from './configEditorModel.ts'

export function appendPage(current: RoutingMapSnapshotDto, page: RoutingMapSnapshotDto) {
  if (page.snapshotId !== current.snapshotId || page.engineGeneration !== current.engineGeneration ||
    current.totalRuleCount !== page.totalRuleCount || !page.rules.length ||
    !page.rules.every((rule, i) => rule.ruleIndex === current.rules.length + i)) return null
  const rules = [...current.rules, ...page.rules]
  return { ...page, rules, returnedRuleCount: rules.length }
}

export function routingIndex(snapshot: RoutingMapSnapshotDto) {
  const groups = new Map(snapshot.groups.map(g => [g.id, g]))
  const destinations = new Map(snapshot.destinations.map(d => [d.id, d]))
  const label = (id: string) => groups.get(id)?.label ?? destinations.get(id)?.label ?? id
  function path(target: string) {
    const chain = new Set<string>()
    let id: string | null = target
    while (id && groups.has(id) && !chain.has(id)) {
      chain.add(id)
      id = groups.get(id)?.selectedRef ?? null
    }
    const destination = id ? destinations.get(id) : undefined
    const status = groups.get(target)?.resolutionStatus ?? 'Unresolved'
    const names = Array.from(chain, label)
    return { chain, destination, text: [...names, destination?.label ?? status].join(' → ') }
  }
  return { groups, destinations, label, path }
}

// A draft has no live observations. Only a single, statically known member can be inferred.
// Names can collide while editing. Avoid drawing a plausible but incorrect path in that case.
export function draftPaths(config: ConfigSnapshot, revision: number): RoutingMapSnapshotDto | null {
  const byName = new Map([['DIRECT', 'DIRECT'], ['REJECT', 'REJECT']])
  for (const item of [...config.exits, ...config.proxyGroups]) {
    if (!item.name || byName.has(item.name) || ['DIRECT', 'REJECT'].includes(item.name.toUpperCase())) return null
    byName.set(item.name, item.id)
  }
  const id = (name: string) => byName.get(name) ?? (['DIRECT', 'REJECT'].includes(name.toUpperCase()) ? name.toUpperCase() : '')
  if (config.rules.some(r => !id(r.target)) || config.proxyGroups.some(g => g.proxies.some(name => !id(name)))) return null
  const modeName = enumLabel(e.RoutingMode, config.basic.mode) as RoutingMapSnapshotDto['routingMode']
  const snapshot: RoutingMapSnapshotDto = {
    snapshotId: 'draft', engineGeneration: 0, selectionVersion: 0, configUpdatedAtUtc: '', selectionObservedAtUtc: null,
    routingMode: modeName, activeRevision: revision, effectiveRevision: null, freshness: 'Preview',
    totalRuleCount: config.rules.length, returnedRuleCount: config.rules.length, nextCursor: null,
    truncated: false, destinationCounts: {}, streamWatermark: { epoch: '', sequence: 0 },
    rules: config.rules.map((rule, ruleIndex) => {
      const targetRef = id(rule.target)
      return { ruleIndex, targetRef, targetKind: targetRef === 'DIRECT' ? 'Direct' : targetRef === 'REJECT' ? 'Reject'
        : config.proxyGroups.some(g => g.id === targetRef) ? 'Group' : 'Exit',
      matcherSummary: describeMatcher(rule.matcher), matchValue: rule.matcher.value,
      kind: enumLabel(e.RuleKind, rule.matcher.kind) as RuleKind, noResolve: rule.matcher.noResolve }
    }),
    groups: config.proxyGroups.map(group => {
      const memberRefs = group.proxies.map(id)
      const selectedRef = memberRefs.length === 1 && !group.useProviders.length ? memberRefs[0] ?? null : null
      return { id: group.id, label: group.name, kind: enumLabel(e.ProxyGroupKind, group.kind) as ProxyGroupKind,
        memberRefs, selectedRef, selectionSource: selectedRef ? 'Inferred' : 'Unresolved', selectedObservedAtUtc: null,
        resolutionStatus: 'Unresolved', nestedChain: [] }
    }),
    destinations: config.exits.map(exit => ({ id: exit.id, label: exit.name, kind: 'Exit',
      protocol: enumLabel(e.ExitProtocol, exit.protocol) as ExitProtocol, port: exit.port, serverHost: exit.server,
      hasSecret: !!exit.hasSecret, referringRuleCount: 0 })),
  }
  for (const kind of ['Direct', 'Reject'] as const) snapshot.destinations.push({
    id: kind.toUpperCase(), label: kind, kind, protocol: null, port: null, serverHost: null, hasSecret: false, referringRuleCount: 0,
  })
  const index = routingIndex(snapshot)
  for (const group of snapshot.groups) {
    const { chain, destination } = index.path(group.id)
    group.nestedChain = Array.from(chain)
    if (destination) group.resolutionStatus = destination.kind === 'Exit' ? 'Resolved' : destination.kind
  }
  for (const rule of snapshot.rules) {
    const end = index.path(rule.targetRef).destination
    if (end) snapshot.destinationCounts[end.id] = ++end.referringRuleCount
  }
  if (modeName === 'Global') {
    const configuredTarget = config.basic.globalTarget ?? null
    const candidates = Array.from(new Set([
      ...(configuredTarget ? [configuredTarget] : []),
      ...config.proxyGroups.map(g => g.name).filter(Boolean),
      ...config.exits.map(x => x.name).filter(Boolean),
    ]))
    const targetId = configuredTarget ? id(configuredTarget) : ''
    const resolved = targetId ? index.path(targetId) : null
    const resolvedExit = resolved?.destination?.label ?? null
    const resolutionStatus = resolved?.destination
      ? (resolved.destination.kind === 'Exit' ? 'Resolved' : resolved.destination.kind)
      : 'Unresolved'
    snapshot.globalRouting = {
      routingMode: 'Global',
      configuredTarget,
      selectedTarget: configuredTarget,
      selectionSource: configuredTarget ? 'Inferred' : 'Unresolved',
      resolvedExit,
      resolutionStatus,
      groupChain: resolved ? Array.from(resolved.chain, index.label) : [],
      candidates,
      observedAtUtc: null,
    }
  }
  return snapshot
}
