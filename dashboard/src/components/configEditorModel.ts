import {
  canonicalEnums as e, type ConfigSnapshot, type MatcherFields, type RuleFields,
  type SecretChangeDto, type SecretOwnerKind,
} from '../api.ts'

export const sections = {
  general: 'General', dns: 'DNS', fakeIp: 'Synthetic IP', listeners: 'Listeners', exits: 'Proxy',
  proxyGroups: 'Proxy Groups', rules: 'Rules', proxyProviders: 'Proxy Providers', ruleProviders: 'Rule Providers', sniffer: 'Sniffer',
} as const
export type Section = keyof typeof sections
export const sectionKeys = Object.keys(sections) as Section[]

export function createClientRequestKey() {
  return crypto.randomUUID()
}

// Canonical identities are UUIDv7. Keep the 74 random bits and variant from a fresh UUIDv4.
export function createItemId() {
  const random = crypto.randomUUID()
  const stamp = Date.now().toString(16).padStart(12, '0')
  return stamp.slice(0, 8) + '-' + stamp.slice(8) + '-7' + random.slice(15)
}

export function cloneSnapshot(config: ConfigSnapshot) {
  return structuredClone(config)
}

export function updateSection<K extends keyof ConfigSnapshot>(config: ConfigSnapshot, key: K, value: ConfigSnapshot[K]) {
  return { ...config, [key]: value }
}

export function move<T>(items: T[], from: number, to: number) {
  if (!Number.isInteger(to) || to < 0 || to >= items.length || from === to || items[from] === undefined) return items
  return items.toSpliced(from, 1).toSpliced(to, 0, items[from])
}

const kind = e.RuleKind
export function createMatcher(type: MatcherFields['kind'] = kind.Domain): MatcherFields {
  const count = type === kind.Not ? 1 : type === kind.And || type === kind.Or ? 2 : 0
  return { kind: type, value: count || type === kind.Match ? null : '', noResolve: false,
    conditions: count ? Array.from({ length: count }, () => createMatcher()) : null }
}

export function updateMatcher(root: MatcherFields, path: number[], next: MatcherFields | null): MatcherFields {
  const [index, ...tail] = path
  if (index === undefined) return next ?? root
  const children = root.conditions
  const child = children?.[index]
  if (!children || !child) return root
  if (!tail.length && next === null) {
    return children.length <= 2 ? root : { ...root, conditions: children.toSpliced(index, 1) }
  }
  return { ...root, conditions: children.with(index, updateMatcher(child, tail, next)) }
}

export function addCondition(matcher: MatcherFields) {
  return matcher.conditions && matcher.kind !== kind.Not
    ? { ...matcher, conditions: [...matcher.conditions, createMatcher()] } : matcher
}

export function enumLabel(values: Record<string, number>, value: number) {
  return Object.keys(values).find(key => values[key] === value) ?? String(value)
}

export function describeMatcher(m: MatcherFields): string {
  const name = enumLabel(kind, m.kind)
  if (m.conditions) return name + '(' + m.conditions.map(describeMatcher).join(', ') + ')'
  return [name, m.value, m.noResolve ? 'NoResolve' : ''].filter(Boolean).join(' ')
}

const collection = { Exit: 'exits', ProxyProvider: 'proxyProviders', RuleProvider: 'ruleProviders' } as const
export function changeFor(changes: SecretChangeDto[], ownerKind: SecretOwnerKind, ownerId: string) {
  return changes.find(c => c.ownerId === ownerId && c.ownerKind === ownerKind)
}

// Keep is the service default. Changing action drops the previous payload immediately.
export function setSecretChange(changes: SecretChangeDto[], change: SecretChangeDto): SecretChangeDto[] {
  const { ownerId, ownerKind, action } = change
  const rest = changes.filter(c => c.ownerId !== ownerId || c.ownerKind !== ownerKind)
  if (action === 'Keep') return rest
  return [...rest, action === 'Remove' ? { ownerId, ownerKind, action }
    : { ownerId, ownerKind, action, secretPayload: change.secretPayload ?? '' }]
}

export function retainChanges(config: ConfigSnapshot, changes: SecretChangeDto[]) {
  return changes.filter(c => config[collection[c.ownerKind]].some(item => item.id === c.ownerId))
}

export function validPayload(c: SecretChangeDto) {
  if (c.action !== 'Replace') return true
  if (!c.secretPayload || new TextEncoder().encode(c.secretPayload).length > 16384) return false
  try {
    const json: unknown = JSON.parse(c.secretPayload)
    if (typeof json !== 'object' || json === null || Array.isArray(json)) return false
    if (c.ownerKind === 'Exit') {
      return (json as Record<string, unknown>)['schemaVersion'] === 1
    }
    return true
  } catch {
    return false
  }
}

export function validSecretChangesForConfig(config: ConfigSnapshot, changes: readonly SecretChangeDto[]): boolean {
  for (const c of changes) {
    if (!validPayload(c)) return false
    if (c.action !== 'Replace') continue
    let parsed: Record<string, unknown>
    try {
      const value: unknown = JSON.parse(c.secretPayload ?? '')
      if (typeof value !== 'object' || value === null || Array.isArray(value)) return false
      parsed = value as Record<string, unknown>
    } catch {
      return false
    }
    const keys = Object.keys(parsed)
    if (c.ownerKind === 'Exit') {
      const exit = config.exits.find(x => x.id === c.ownerId)
      if (!exit || parsed['schemaVersion'] !== 1) return false
      if (exit.protocol === e.ExitProtocol.VMess || exit.protocol === e.ExitProtocol.VLess || exit.protocol === e.ExitProtocol.Tuic) {
        if (keys.some(k => k !== 'schemaVersion' && k !== 'uuid')) return false
        if (typeof parsed['uuid'] !== 'string' || !parsed['uuid'].trim()) return false
      } else if (exit.protocol === e.ExitProtocol.WireGuard) {
        if (keys.some(k => k !== 'schemaVersion' && k !== 'privateKey' && k !== 'preSharedKey')) return false
        if (typeof parsed['privateKey'] !== 'string' || !parsed['privateKey'].trim()) return false
        if ('preSharedKey' in parsed && (typeof parsed['preSharedKey'] !== 'string' || !parsed['preSharedKey'].trim())) return false
      } else {
        if (keys.some(k => k !== 'schemaVersion' && k !== 'password')) return false
        if (typeof parsed['password'] !== 'string' || !parsed['password'].trim()) return false
      }
    } else {
      const provider = c.ownerKind === 'ProxyProvider'
        ? config.proxyProviders.find(p => p.id === c.ownerId)
        : config.ruleProviders.find(p => p.id === c.ownerId)
      if (!provider || provider.sourceKind !== e.ProviderSourceKind.Remote) return false
      if (keys.some(k => k !== 'url')) return false
      const url = parsed['url']
      if (typeof url !== 'string' || !/^https:\/\/\S+$/.test(url)) return false
    }
  }
  return true
}

export interface Difference {
  section: Section
  action: 'Added' | 'Removed' | 'Changed' | 'Moved'
  description: string
}

const listeners = new Set(['proxyPort', 'httpPort', 'socksPort', 'allowLan', 'bindAddress', 'interfaceName'])
function fieldSection(key: string, field: string): Section {
  if (key === 'dns') return field.startsWith('syntheticIp') ? 'fakeIp' : 'dns'
  if (key === 'basic' && listeners.has(field)) return 'listeners'
  return key === 'sniffer' ? 'sniffer' : 'general'
}

function ruleText(rule: RuleFields) {
  return describeMatcher(rule.matcher) + ' → ' + rule.target
}

// Rules have no identity. Pair equal occurrences in priority order before comparing edits at a position.
function ruleDiff(before: RuleFields[], after: RuleFields[], diff: Difference[]) {
  const indices = new Map<string, number[]>()
  for (let i = before.length - 1; i >= 0; i--) {
    const key = JSON.stringify(before[i])
    const matches = indices.get(key) ?? []
    matches.push(i)
    indices.set(key, matches)
  }
  const used = new Set<number>()
  const edited: number[] = []
  after.forEach((rule, i) => {
    const old = indices.get(JSON.stringify(rule))?.pop()
    if (old === undefined) edited.push(i)
    else {
      used.add(old)
      if (old !== i) diff.push({ section: 'rules', action: 'Moved',
        description: '#' + String(old + 1) + ' → #' + String(i + 1) + ' · ' + ruleText(rule) })
    }
  })
  for (const i of edited) {
    const previous = before[i]
    const current = after[i]
    if (!current) continue
    const changed = previous && !used.has(i)
    if (changed) used.add(i)
    diff.push({ section: 'rules', action: changed ? 'Changed' : 'Added',
      description: '#' + String(i + 1) + ' · ' + (changed ? ruleText(previous) + ' ⇒ ' : '') + ruleText(current) })
  }
  before.forEach((rule, i) => {
    if (!used.has(i)) diff.push({ section: 'rules', action: 'Removed', description: '#' + String(i + 1) + ' · ' + ruleText(rule) })
  })
}

const diffEnums: Record<string, Record<string, number>> = {
  'traffic.mode': e.TrafficMode,
  'traffic.guardMode': e.GuardMode,
  'traffic.guardFaultPolicy': e.GuardFaultPolicy,
  'basic.mode': e.RoutingMode,
  'basic.logLevel': e.EngineLogLevel,
  'tunnel.stack': e.TunnelStack,
  'dns.resolutionMode': e.DnsResolutionMode,
  protocol: e.ExitProtocol,
  kind: e.ProxyGroupKind,
  sourceKind: e.ProviderSourceKind,
  behavior: e.RuleSetBehavior,
  format: e.RuleSetFormat,
}

function formatDiffValue(prefix: string, key: string, value: unknown): string {
  const choices = diffEnums[prefix + '.' + key] ?? diffEnums[key]
  if (choices && typeof value === 'number') {
    const label = enumLabel(choices, value)
    if (label === 'Tun') return 'Tunnel'
    if (label === 'SystemProxy') return 'System proxy'
    if (label === 'GuardTunnel') return 'Guard tunnel'
    return label
  }
  return JSON.stringify(value)
}

export function computeConfigDiff(baseline: ConfigSnapshot, draft: ConfigSnapshot, changes: SecretChangeDto[]): Difference[] {
  const diff: Difference[] = []
  function fields(old: object, current: object, prefix: string, section?: Section) {
    const prior = new Map<string, unknown>(Object.entries(old))
    const nextMap = new Map<string, unknown>(Object.entries(current))
    const keys = new Set([...prior.keys(), ...nextMap.keys()])
    for (const key of keys) {
      const rawBefore = prior.get(key)
      const rawValue = nextMap.get(key)
      const isGlobalTarget = prefix === 'basic' && key === 'globalTarget'
      const before = isGlobalTarget ? (rawBefore ?? null) : rawBefore
      const value = isGlobalTarget ? (rawValue ?? null) : rawValue
      if (key === 'hasSecret' || JSON.stringify(before) === JSON.stringify(value)) continue
      diff.push({ section: section ?? fieldSection(prefix, key), action: 'Changed',
        description: prefix + '.' + key + ' · ' + formatDiffValue(prefix, key, before) + ' → ' + formatDiffValue(prefix, key, value) })
    }
  }
  fields({ configId: baseline.configId }, { configId: draft.configId }, 'configuration')
  for (const key of ['traffic', 'basic', 'profile', 'dns', 'tunnel', 'sniffer'] as const) {
    fields(baseline[key], draft[key], key)
  }
  for (const section of ['exits', 'proxyGroups', 'proxyProviders', 'ruleProviders'] as const) {
    const prior = new Map(baseline[section].map(item => [item.id, item]))
    for (const item of draft[section]) {
      const before = prior.get(item.id)
      if (before) fields(before, item, before.name, section)
      else diff.push({ section, action: 'Added', description: item.name + ' · ' + JSON.stringify(item) })
      prior.delete(item.id)
    }
    for (const removed of prior.values()) diff.push({ section, action: 'Removed', description: removed.name })
  }
  ruleDiff(baseline.rules, draft.rules, diff)
  for (const { ownerId, ownerKind, action } of changes) {
    const section = collection[ownerKind]
    const owner = draft[section].find(item => item.id === ownerId)
    if (owner && action !== 'Keep') diff.push({ section, action: 'Changed', description: owner.name + ' · ' + action + ' credential' })
  }
  return diff
}
