import {
  canonicalEnums as e, type ConfigSnapshot, type ExitFields, type GroupFields, type MatcherFields,
  type NetworkStatusDto, type ProxyGroupKind, type ProxyGroupSummaryDto, type RuleFields, type SecretChangeDto,
} from '../api.ts'
import { engineLabels } from '../lib/address.ts'
import { changeFor, createMatcher, describeMatcher, enumLabel, sections as sectionLabels, type Difference } from './configEditorModel.ts'

export type ExitCredentialKind = 'password' | 'uuid' | 'wireguard'

export function exitCredentialKind(protocol: ExitFields['protocol']): ExitCredentialKind {
  switch (protocol) {
    case e.ExitProtocol.VMess:
    case e.ExitProtocol.VLess:
    case e.ExitProtocol.Tuic:
      return 'uuid'
    case e.ExitProtocol.WireGuard:
      return 'wireguard'
    case e.ExitProtocol.Shadowsocks:
    case e.ExitProtocol.Trojan:
    case e.ExitProtocol.Hysteria2:
    case e.ExitProtocol.Socks5:
    case e.ExitProtocol.Http:
      return 'password'
  }
}

export interface ExitCredentialDraft {
  primary: string
  preSharedKey?: string
}

export function encodeExitSecret(protocol: ExitFields['protocol'], draft: ExitCredentialDraft): string | null {
  const primary = draft.primary.trim()
  if (!primary) return null
  const kind = exitCredentialKind(protocol)
  if (kind === 'password') return JSON.stringify({ schemaVersion: 1, password: primary })
  if (kind === 'uuid') return JSON.stringify({ schemaVersion: 1, uuid: primary })
  const psk = draft.preSharedKey?.trim()
  return JSON.stringify(psk ? { schemaVersion: 1, privateKey: primary, preSharedKey: psk } : { schemaVersion: 1, privateKey: primary })
}

export function decodeExitSecretDraft(protocol: ExitFields['protocol'], payload: string | null | undefined): ExitCredentialDraft {
  if (!payload) return { primary: '' }
  try {
    const parsed: unknown = JSON.parse(payload)
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return { primary: '' }
    const obj = parsed as Record<string, unknown>
    const kind = exitCredentialKind(protocol)
    if (kind === 'password') return { primary: typeof obj['password'] === 'string' ? obj['password'] : '' }
    if (kind === 'uuid') return { primary: typeof obj['uuid'] === 'string' ? obj['uuid'] : '' }
    const preSharedKey = typeof obj['preSharedKey'] === 'string' ? obj['preSharedKey'] : ''
    return { primary: typeof obj['privateKey'] === 'string' ? obj['privateKey'] : '', ...(preSharedKey ? { preSharedKey } : {}) }
  } catch {
    return { primary: '' }
  }
}

export function encodeProviderSecretUrl(url: string): string | null {
  const trimmed = url.trim()
  if (!trimmed || !/^https:\/\/\S+$/.test(trimmed)) return null
  return JSON.stringify({ url: trimmed })
}

export function decodeProviderSecretUrl(payload: string | null | undefined): string {
  if (!payload) return ''
  try {
    const parsed: unknown = JSON.parse(payload)
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) return ''
    const url = (parsed as Record<string, unknown>)['url']
    return typeof url === 'string' ? url : ''
  } catch {
    return ''
  }
}

const ruleKindWire: Record<MatcherFields['kind'], string> = {
  [e.RuleKind.Domain]: 'DOMAIN',
  [e.RuleKind.DomainSuffix]: 'DOMAIN-SUFFIX',
  [e.RuleKind.DomainKeyword]: 'DOMAIN-KEYWORD',
  [e.RuleKind.IpCidr]: 'IP-CIDR',
  [e.RuleKind.IpCidr6]: 'IP-CIDR6',
  [e.RuleKind.GeoIp]: 'GEOIP',
  [e.RuleKind.GeoSite]: 'GEOSITE',
  [e.RuleKind.RuleSet]: 'RULE-SET',
  [e.RuleKind.ProcessName]: 'PROCESS-NAME',
  [e.RuleKind.Network]: 'NETWORK',
  [e.RuleKind.DstPort]: 'DST-PORT',
  [e.RuleKind.Match]: 'MATCH',
  [e.RuleKind.And]: 'AND',
  [e.RuleKind.Or]: 'OR',
  [e.RuleKind.Not]: 'NOT',
}

const wireToRuleKind = new Map<string, MatcherFields['kind']>(
  Object.entries(ruleKindWire).map(([num, wire]) => [wire, Number(num) as MatcherFields['kind']]),
)

export function formatMatcherWire(m: MatcherFields, nested = false): string {
  const name = ruleKindWire[m.kind]
  if (m.conditions) {
    return `${name},(${m.conditions.map(child => `(${formatMatcherWire(child, true)})`).join(',')})`
  }
  if (m.kind === e.RuleKind.Match) return 'MATCH'
  return `${name},${m.value ?? ''}${nested && m.noResolve ? ',no-resolve' : ''}`
}

export function formatRuleLine(rule: RuleFields): string {
  const head = formatMatcherWire(rule.matcher)
  const parts = [head, rule.target]
  if (!rule.matcher.conditions && rule.matcher.noResolve) parts.push('no-resolve')
  return parts.join(',')
}

function splitTopLevelCommas(input: string): string[] {
  const parts: string[] = []
  let depth = 0
  let start = 0
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]
    if (ch === '(') depth++
    else if (ch === ')') depth = Math.max(0, depth - 1)
    else if (ch === ',' && depth === 0) {
      parts.push(input.slice(start, i).trim())
      start = i + 1
    }
  }
  parts.push(input.slice(start).trim())
  return parts
}

function parseCompoundMatcher(kind: MatcherFields['kind'], raw: string, depth: number): { ok: true; matcher: MatcherFields } | { ok: false; error: string } {
  if (depth > 8) return { ok: false, error: 'Rule nesting exceeds maximum depth of 8.' }
  const text = raw.trim()
  if (!text.startsWith('(') || !text.endsWith(')')) return { ok: false, error: 'Compound conditions must be wrapped in parentheses.' }
  const inner = text.slice(1, -1).trim()
  const items = splitTopLevelCommas(inner)
  const conditions: MatcherFields[] = []
  for (const item of items) {
    if (!item.startsWith('(') || !item.endsWith(')')) return { ok: false, error: `Invalid nested condition: ${item}` }
    const body = item.slice(1, -1).trim()
    const parsed = parseInnerMatcher(body, depth + 1)
    if (!parsed.ok) return parsed
    conditions.push(parsed.matcher)
  }
  if (kind === e.RuleKind.Not && conditions.length !== 1) return { ok: false, error: 'NOT requires exactly 1 nested condition.' }
  if ((kind === e.RuleKind.And || kind === e.RuleKind.Or) && conditions.length < 2) return { ok: false, error: `${ruleKindWire[kind]} requires at least 2 conditions.` }
  return { ok: true, matcher: { kind, value: null, noResolve: false, conditions } }
}

function parseInnerMatcher(body: string, depth: number): { ok: true; matcher: MatcherFields } | { ok: false; error: string } {
  const parts = splitTopLevelCommas(body)
  const typeToken = parts[0]?.toUpperCase() ?? ''
  const kind = wireToRuleKind.get(typeToken)
  if (!kind || kind === e.RuleKind.Match) return { ok: false, error: `Unsupported nested rule type '${parts[0] ?? ''}'.` }
  if (kind === e.RuleKind.And || kind === e.RuleKind.Or || kind === e.RuleKind.Not) {
    if (parts.length !== 2 || !parts[1]) return { ok: false, error: `Expected ${typeToken},((...)) syntax.` }
    return parseCompoundMatcher(kind, parts[1], depth)
  }
  if (parts.length < 2 || parts.length > 3 || !parts[1]) return { ok: false, error: `Expected ${typeToken},<value>.` }
  const noResolve = parts[2]?.toLowerCase() === 'no-resolve'
  if (parts.length === 3 && !noResolve) return { ok: false, error: `Unknown rule modifier '${parts[2] ?? ''}'.` }
  if (noResolve && kind !== e.RuleKind.IpCidr && kind !== e.RuleKind.IpCidr6 && kind !== e.RuleKind.GeoIp) {
    return { ok: false, error: `no-resolve is only valid on IP-CIDR, IP-CIDR6, and GEOIP rules.` }
  }
  return { ok: true, matcher: { kind, value: parts[1], noResolve, conditions: null } }
}

export function parseRuleLine(line: string): { ok: true; rule: RuleFields } | { ok: false; error: string } {
  const trimmed = line.trim().replace(/^-\s+/, '').replace(/^['"]|['"]$/g, '').trim()
  if (!trimmed) return { ok: false, error: 'Enter a rule such as DOMAIN-SUFFIX,example.com,Proxy.' }
  const parts = splitTopLevelCommas(trimmed)
  const typeToken = parts[0]?.toUpperCase() ?? ''
  const kind = wireToRuleKind.get(typeToken)
  if (!kind) {
    return { ok: false, error: `Unknown rule type '${parts[0] ?? ''}'. Use DOMAIN-SUFFIX, DOMAIN, IP-CIDR, GEOIP, GEOSITE, RULE-SET, MATCH, etc.` }
  }
  if (kind === e.RuleKind.Match) {
    if (parts.length !== 2 || !parts[1]) return { ok: false, error: 'MATCH syntax: MATCH,<TARGET>' }
    return { ok: true, rule: { target: parts[1], matcher: createMatcher(e.RuleKind.Match) } }
  }
  if (kind === e.RuleKind.And || kind === e.RuleKind.Or || kind === e.RuleKind.Not) {
    if (parts.length !== 3 || !parts[1] || !parts[2]) return { ok: false, error: `${typeToken} syntax: ${typeToken},((...)),<TARGET>` }
    const compound = parseCompoundMatcher(kind, parts[1], 1)
    if (!compound.ok) return compound
    return { ok: true, rule: { target: parts[2], matcher: compound.matcher } }
  }
  if (parts.length < 3 || parts.length > 4 || !parts[1] || !parts[2]) {
    return { ok: false, error: `${typeToken} syntax: ${typeToken},<VALUE>,<TARGET>[,no-resolve]` }
  }
  const noResolve = parts[3]?.toLowerCase() === 'no-resolve'
  if (parts.length === 4 && !noResolve) return { ok: false, error: `Unknown rule modifier '${parts[3] ?? ''}'.` }
  if (noResolve && kind !== e.RuleKind.IpCidr && kind !== e.RuleKind.IpCidr6 && kind !== e.RuleKind.GeoIp) {
    return { ok: false, error: 'no-resolve is only valid on IP-CIDR, IP-CIDR6, and GEOIP rules.' }
  }
  return { ok: true, rule: { target: parts[2], matcher: { kind, value: parts[1], noResolve, conditions: null } } }
}

export function formatRulesBulk(rules: readonly RuleFields[]): string {
  return rules.map(formatRuleLine).join('\n')
}

export function parseRulesBulk(text: string): { ok: true; rules: RuleFields[] } | { ok: false; line: number; error: string } {
  const lines = text.split(/\r?\n/)
  const parsedRows: { line: number; rule: RuleFields }[] = []
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]?.trim() ?? ''
    if (!raw || raw.startsWith('#')) continue
    const parsed = parseRuleLine(raw)
    if (!parsed.ok) return { ok: false, line: i + 1, error: parsed.error }
    parsedRows.push({ line: i + 1, rule: parsed.rule })
  }
  const matchIndices = parsedRows
    .map((row, idx) => row.rule.matcher.kind === e.RuleKind.Match ? idx : -1)
    .filter(idx => idx >= 0)
  if (matchIndices.length > 1) {
    const second = parsedRows[matchIndices[1] ?? 0]
    return { ok: false, line: second?.line ?? 1, error: 'MATCH must appear only once, as the final rule.' }
  }
  if (matchIndices.length === 1 && matchIndices[0] !== parsedRows.length - 1) {
    const misplaced = parsedRows[matchIndices[0] ?? 0]
    return { ok: false, line: misplaced?.line ?? 1, error: 'MATCH must appear only once, as the final rule.' }
  }
  return { ok: true, rules: parsedRows.map(row => row.rule) }
}

function exitBindingSignature(exit: ExitFields): string {
  // Mirrors backend ExitProtocolOptions.HasSameCredentialBinding 1:1 without delimiter collisions.
  const base: unknown[] = [exit.protocol, exit.server, exit.port]
  switch (exit.protocol) {
    case e.ExitProtocol.Shadowsocks:
      return JSON.stringify([...base, exit.options.cipher, exit.options.plugin ?? null, exit.options.pluginMode ?? null, (exit.options.pluginHost ?? '').toLowerCase()])
    case e.ExitProtocol.Trojan:
      return JSON.stringify([...base, (exit.options.sni ?? '').toLowerCase(), exit.options.alpn, exit.options.skipCertVerify, exit.options.network ?? null, exit.options.wsPath ?? null, (exit.options.wsHost ?? '').toLowerCase(), exit.options.grpcServiceName ?? null])
    case e.ExitProtocol.VMess:
      return JSON.stringify([...base, exit.options.cipher, exit.options.alterId, exit.options.tls, (exit.options.serverName ?? '').toLowerCase(), exit.options.skipCertVerify, exit.options.network ?? null, exit.options.wsPath ?? null, (exit.options.wsHost ?? '').toLowerCase(), exit.options.grpcServiceName ?? null])
    case e.ExitProtocol.VLess:
      return JSON.stringify([...base, exit.options.flow ?? null, exit.options.tls, (exit.options.serverName ?? '').toLowerCase(), exit.options.skipCertVerify, exit.options.network ?? null, exit.options.wsPath ?? null, (exit.options.wsHost ?? '').toLowerCase(), exit.options.grpcServiceName ?? null, exit.options.clientFingerprint ?? null, exit.options.realityPublicKey ?? null, exit.options.realityShortId ?? null])
    case e.ExitProtocol.Hysteria2:
      return JSON.stringify([...base, (exit.options.sni ?? '').toLowerCase(), exit.options.alpn, exit.options.skipCertVerify, exit.options.obfs ?? null])
    case e.ExitProtocol.WireGuard:
      return JSON.stringify([...base, exit.options.ip, exit.options.publicKey, exit.options.ipv6 ?? null, exit.options.reserved])
    case e.ExitProtocol.Socks5:
      return JSON.stringify([...base, exit.options.username ?? null, exit.options.tls, exit.options.skipCertVerify])
    case e.ExitProtocol.Http:
      return JSON.stringify([...base, exit.options.username ?? null, exit.options.tls, exit.options.skipCertVerify, (exit.options.sni ?? '').toLowerCase()])
    case e.ExitProtocol.Tuic:
      return JSON.stringify([...base, (exit.options.sni ?? '').toLowerCase(), exit.options.alpn, exit.options.skipCertVerify])
  }
}

export interface ReconciledImport {
  config: ConfigSnapshot
  preservedExitCount: number
  exitsNeedingCredentials: string[]
  providersNeedingCredentials: string[]
}

/**
 * Reuses active exit/provider IDs when an imported YAML item matches an active item's
 * name and credential-binding tuple, preserving saved server-side credentials seamlessly.
 */
export function reconcileImportedSnapshot(imported: ConfigSnapshot, active: ConfigSnapshot | null): ReconciledImport {
  const activeExits = new Map((active?.exits ?? []).map(x => [x.name, x]))
  const activeProxyProviders = new Map((active?.proxyProviders ?? []).map(p => [p.name, p]))
  const activeRuleProviders = new Map((active?.ruleProviders ?? []).map(p => [p.name, p]))

  let preservedExitCount = 0
  const exitsNeedingCredentials: string[] = []
  const providersNeedingCredentials: string[] = []

  const exits = imported.exits.map(exit => {
    const prior = activeExits.get(exit.name)
    if (prior && prior.hasSecret && exitBindingSignature(prior) === exitBindingSignature(exit)) {
      preservedExitCount++
      return { ...exit, id: prior.id, hasSecret: true }
    }
    const optional = exit.protocol === e.ExitProtocol.Http || exit.protocol === e.ExitProtocol.Socks5
    if (!optional) exitsNeedingCredentials.push(exit.name || 'Unnamed proxy')
    return { ...exit, hasSecret: false }
  })

  const proxyProviders = imported.proxyProviders.map(p => {
    const prior = activeProxyProviders.get(p.name)
    if (prior && prior.hasSecret && prior.sourceKind === p.sourceKind) {
      return { ...p, id: prior.id, hasSecret: true }
    }
    if (p.sourceKind === e.ProviderSourceKind.Remote) providersNeedingCredentials.push(p.name || 'Proxy provider')
    return { ...p, hasSecret: false }
  })

  const ruleProviders = imported.ruleProviders.map(p => {
    const prior = activeRuleProviders.get(p.name)
    if (prior && prior.hasSecret && prior.sourceKind === p.sourceKind) {
      return { ...p, id: prior.id, hasSecret: true }
    }
    if (p.sourceKind === e.ProviderSourceKind.Remote) providersNeedingCredentials.push(p.name || 'Rule provider')
    return { ...p, hasSecret: false }
  })

  return {
    config: { ...imported, exits, proxyProviders, ruleProviders },
    preservedExitCount,
    exitsNeedingCredentials,
    providersNeedingCredentials,
  }
}

export interface YamlViewLine {
  text: string
  kind: 'normal' | 'overlay' | 'secret' | 'comment'
}

function yamlScalar(value: string): string {
  if (/^[A-Za-z0-9._/:@#+-]+$/.test(value) && !['true', 'false', 'null', 'yes', 'no'].includes(value.toLowerCase())) {
    return value
  }
  return JSON.stringify(value)
}

function credentialMarker(
  kind: 'Exit' | 'ProxyProvider' | 'RuleProvider',
  item: { id: string; hasSecret?: boolean },
  changes: readonly SecretChangeDto[],
): string {
  const staged = changes.find(c => c.ownerKind === kind && c.ownerId === item.id)
  if (staged?.action === 'Replace') return staged.secretPayload ? '[new credential staged — write-only]' : '[incomplete credential — fix or revert before apply]'
  if (staged?.action === 'Remove') return '[credential will be removed]'
  return item.hasSecret ? '[saved credential — kept on apply]' : '[no credential set]'
}

const protocolWire: Record<ExitFields['protocol'], string> = {
  [e.ExitProtocol.Shadowsocks]: 'ss',
  [e.ExitProtocol.Trojan]: 'trojan',
  [e.ExitProtocol.VMess]: 'vmess',
  [e.ExitProtocol.VLess]: 'vless',
  [e.ExitProtocol.Hysteria2]: 'hysteria2',
  [e.ExitProtocol.WireGuard]: 'wireguard',
  [e.ExitProtocol.Socks5]: 'socks5',
  [e.ExitProtocol.Http]: 'http',
  [e.ExitProtocol.Tuic]: 'tuic',
}

const groupKindWire: Record<ConfigSnapshot['proxyGroups'][number]['kind'], string> = {
  [e.ProxyGroupKind.Select]: 'select',
  [e.ProxyGroupKind.UrlTest]: 'url-test',
  [e.ProxyGroupKind.Fallback]: 'fallback',
  [e.ProxyGroupKind.LoadBalance]: 'load-balance',
}

export function renderReadableYaml(
  config: ConfigSnapshot,
  changes: readonly SecretChangeDto[],
  mode: 'user' | 'effective',
): YamlViewLine[] {
  const lines: YamlViewLine[] = []
  const push = (text: string, kind: YamlViewLine['kind'] = 'normal') => { lines.push({ text, kind }) }
  const guardActive = config.traffic.mode === e.TrafficMode.Tun && config.traffic.guardMode === e.GuardMode.GuardTunnel

  if (mode === 'effective') {
    push('# Effective engine configuration compiled by SwitchBoard', 'comment')
    push('# Highlighted lines are enforced automatically by SwitchBoard policy.', 'comment')
    push('# Controller: local root-only Unix socket (external-controller disabled)', 'overlay')
  } else {
    push('# SwitchBoard Managed Network configuration (readable YAML view)', 'comment')
    push('switchboard:')
    push(`  traffic: ${config.traffic.mode === e.TrafficMode.Tun ? 'tun' : 'system-proxy'}`)
    push(`  guard: ${config.traffic.guardMode === e.GuardMode.GuardTunnel ? 'guard-tunnel' : 'off'}`)
    push(`  fault-policy: ${config.traffic.guardFaultPolicy === e.GuardFaultPolicy.HoldUntilUnseal ? 'hold-until-unseal' : 'release-after-timeout'}`)
    push(`  block-ipv6-when-disabled: ${String(config.traffic.blockIpv6WhenEngineIpv6Disabled)}`)
    if (config.basic.globalTarget) push(`  global-target: ${yamlScalar(config.basic.globalTarget)}`)
  }

  push(`mode: ${enumLabel(e.RoutingMode, config.basic.mode).toLowerCase()}`)
  if (config.basic.proxyPort > 0) push(`mixed-port: ${String(config.basic.proxyPort)}`)
  if (config.basic.httpPort !== null) push(`port: ${String(config.basic.httpPort)}`)
  if (config.basic.socksPort !== null) push(`socks-port: ${String(config.basic.socksPort)}`)
  push(`allow-lan: ${String(config.basic.allowLan)}`)
  push(`bind-address: ${yamlScalar(config.basic.bindAddress)}`)
  if (config.basic.interfaceName) push(`interface-name: ${yamlScalar(config.basic.interfaceName)}`)
  push(`ipv6: ${String(config.basic.ipv6)}`)
  push(`log-level: ${enumLabel(e.EngineLogLevel, config.basic.logLevel).toLowerCase()}`)
  push(`geodata-mode: ${String(config.basic.geodataMode)}`)
  if (mode === 'effective') {
    push('geo-auto-update: false  # SwitchBoard-enforced: engine never downloads as root', 'overlay')
  }

  push('tun:')
  const tunEnabled = config.traffic.mode === e.TrafficMode.Tun && config.tunnel.enable
  push(`  enable: ${String(mode === 'effective' ? tunEnabled : config.tunnel.enable)}`,
    mode === 'effective' && tunEnabled !== config.tunnel.enable ? 'overlay' : 'normal')
  const stackName = config.tunnel.stack === e.TunnelStack.Userspace
    ? 'gvisor'
    : config.tunnel.stack === e.TunnelStack.Hybrid ? 'mixed' : 'system'
  push(`  stack: ${stackName}`)
  if (mode === 'effective' && guardActive) {
    push('  auto-route: false     # SwitchBoard-enforced: GuardTunnel manages 16 split routes', 'overlay')
  } else {
    push(`  auto-route: ${String(config.tunnel.autoRoute)}`)
  }
  push(`  auto-detect-interface: ${String(config.tunnel.autoDetectInterface)}`)
  push(`  mtu: ${String(config.tunnel.mtu)}`)
  if (mode === 'effective') {
    push('  dns-mode: disabled    # SwitchBoard-enforced: ephemeral macOS session DNS only', 'overlay')
  }

  push('dns:')
  push(`  enable: ${String(config.dns.enable)}`)
  push(`  listen: ${yamlScalar(config.dns.listen)}`)
  push(`  enhanced-mode: ${config.dns.resolutionMode === e.DnsResolutionMode.SyntheticIp ? 'fake-ip' : 'redir-host'}`)
  if (config.dns.resolutionMode === e.DnsResolutionMode.SyntheticIp) {
    push(`  fake-ip-range: ${yamlScalar(config.dns.syntheticIpPool)}`)
  }
  if (config.dns.nameservers.length) {
    push('  nameserver:')
    for (const ns of config.dns.nameservers) push(`    - ${yamlScalar(ns)}`)
  }

  push('proxies:')
  if (!config.exits.length) push('  []', 'comment')
  for (const exit of config.exits) {
    push(`  - name: ${yamlScalar(exit.name || 'Untitled')}`)
    push(`    type: ${protocolWire[exit.protocol]}`)
    push(`    server: ${yamlScalar(exit.server)}`)
    push(`    port: ${String(exit.port)}`)
    const credKey = exitCredentialKind(exit.protocol) === 'uuid'
      ? 'uuid' : exitCredentialKind(exit.protocol) === 'wireguard' ? 'private-key' : 'password'
    push(`    ${credKey}: ${credentialMarker('Exit', exit, changes)}`, 'secret')
    if (exit.protocol === e.ExitProtocol.WireGuard) {
      push(`    ip: ${yamlScalar(exit.options.ip)}`)
      push(`    public-key: ${yamlScalar(exit.options.publicKey)}`)
      if (exit.options.persistentKeepalive !== null) push(`    persistent-keepalive: ${String(exit.options.persistentKeepalive)}`)
    }
    push(`    udp: ${String(exit.udp)}`)
  }

  if (config.proxyProviders.length) {
    push('proxy-providers:')
    for (const p of config.proxyProviders) {
      push(`  ${yamlScalar(p.name || 'Untitled')}:`)
      if (mode === 'effective') {
        push('    type: file          # SwitchBoard-enforced: fetched offline by SwitchBoard', 'overlay')
      } else {
        push(`    source: ${p.sourceKind === e.ProviderSourceKind.Remote ? 'remote' : 'local-file'}`)
        if (p.sourceKind === e.ProviderSourceKind.Remote) {
          push(`    url: ${credentialMarker('ProxyProvider', p, changes)}`, 'secret')
        }
      }
    }
  }

  const globalCandidates = mode === 'effective' && config.basic.mode === e.RoutingMode.Global && config.basic.globalTarget
    ? Array.from(new Set([
      config.basic.globalTarget,
      ...config.proxyGroups.map(g => g.name).filter(Boolean),
      ...config.exits.map(x => x.name).filter(Boolean),
    ]))
    : []
  push('proxy-groups:')
  if (!config.proxyGroups.length && !globalCandidates.length) push('  []', 'comment')
  for (const group of config.proxyGroups) {
    push(`  - name: ${yamlScalar(group.name || 'Untitled')}`)
    push(`    type: ${groupKindWire[group.kind]}`)
    if (group.proxies.length) {
      push(`    proxies: [${group.proxies.map(yamlScalar).join(', ')}]`)
    }
    if (group.useProviders.length) {
      push(`    use: [${group.useProviders.map(yamlScalar).join(', ')}]`)
    }
  }
  if (globalCandidates.length) {
    push('  - name: "GLOBAL"  # SwitchBoard-managed Global routing selector', 'overlay')
    push('    type: select', 'overlay')
    push(`    proxies: [${globalCandidates.map(yamlScalar).join(', ')}]`, 'overlay')
    push('    lazy: false', 'overlay')
  }

  push('rules:')
  if (!config.rules.length) push('  []', 'comment')
  const previewLimit = 80
  for (const rule of config.rules.slice(0, previewLimit)) {
    push(`  - ${yamlScalar(formatRuleLine(rule))}`)
  }
  if (config.rules.length > previewLimit) {
    push(`  # … ${String(config.rules.length - previewLimit)} more rule(s)`, 'comment')
  }

  return lines
}

export function summarizeDifferences(diffs: readonly Difference[]): string {
  if (!diffs.length) return ''
  const rulesAdded = diffs.filter(d => d.section === 'rules' && d.action === 'Added').length
  const rulesRemoved = diffs.filter(d => d.section === 'rules' && d.action === 'Removed').length
  const rulesChanged = diffs.filter(d => d.section === 'rules' && (d.action === 'Changed' || d.action === 'Moved')).length
  const parts: string[] = []
  if (rulesAdded) parts.push(`add ${String(rulesAdded)} rule${rulesAdded > 1 ? 's' : ''}`)
  if (rulesRemoved) parts.push(`remove ${String(rulesRemoved)} rule${rulesRemoved > 1 ? 's' : ''}`)
  if (rulesChanged) parts.push(`update ${String(rulesChanged)} rule${rulesChanged > 1 ? 's' : ''}`)

  const other = diffs.filter(d => d.section !== 'rules')
  const sections = Array.from(new Set(other.map(d => d.section)))
  if (other.length === 1 && other[0]) {
    const desc = other[0].description
    const globalPrefix = 'basic.globalTarget · '
    parts.push((desc.startsWith(globalPrefix) ? `Global target: ${desc.slice(globalPrefix.length)}` : desc).slice(0, 80))
  } else if (sections.length) {
    parts.push(`update ${sections.map(s => sectionLabels[s]).join(', ')}`)
  }

  const raw = parts.join('; ') || `Apply ${String(diffs.length)} configuration change${diffs.length > 1 ? 's' : ''}`
  const clean = raw.replace(/[\p{Cc}\p{Cf}]/gu, ' ').trim()
  const capitalized = clean.charAt(0).toUpperCase() + clean.slice(1)
  return capitalized.length > 180 ? capitalized.slice(0, 177) + '...' : capitalized
}

export function describeRuleReadable(rule: RuleFields): string {
  return describeMatcher(rule.matcher) + ' → ' + rule.target
}

export interface SplitRules {
  ordered: RuleFields[]
  fallback: RuleFields | null
}

export function splitFallbackRule(rules: readonly RuleFields[]): SplitRules {
  const last = rules.at(-1)
  if (last?.matcher.kind === e.RuleKind.Match) {
    return { ordered: rules.slice(0, -1), fallback: last }
  }
  return { ordered: [...rules], fallback: null }
}

export function insertRuleAboveFallback(rules: readonly RuleFields[], rule: RuleFields, atTop: boolean): RuleFields[] {
  if (atTop) return [rule, ...rules]
  const firstMatch = rules.findIndex(r => r.matcher.kind === e.RuleKind.Match)
  if (firstMatch >= 0) {
    return [...rules.slice(0, firstMatch), rule, ...rules.slice(firstMatch)]
  }
  return [...rules, rule]
}

export function replaceFallbackTarget(rules: readonly RuleFields[], target: string): RuleFields[] {
  const { ordered } = splitFallbackRule(rules)
  return [...ordered, { target, matcher: createMatcher(e.RuleKind.Match) }]
}

export function reorderOrderedRule(rules: readonly RuleFields[], fromIndex: number, toIndex: number): RuleFields[] {
  const { ordered, fallback } = splitFallbackRule(rules)
  if (fromIndex < 0 || toIndex < 0 || fromIndex >= ordered.length || toIndex >= ordered.length || fromIndex === toIndex) {
    return [...rules]
  }
  const next = [...ordered]
  const [moved] = next.splice(fromIndex, 1)
  if (!moved) return [...rules]
  next.splice(toIndex, 0, moved)
  return fallback ? [...next, fallback] : next
}

function isValidIpv4(text: string): boolean {
  const parts = text.split('.')
  if (parts.length !== 4) return false
  return parts.every(part => /^\d{1,3}$/.test(part) && Number(part) >= 0 && Number(part) <= 255)
}

function isValidIpv4Cidr(text: string): boolean {
  const slash = text.indexOf('/')
  if (slash < 0) return isValidIpv4(text)
  const ip = text.slice(0, slash)
  const prefix = text.slice(slash + 1)
  return !prefix.includes('/') && /^\d{1,2}$/.test(prefix) && Number(prefix) >= 0 && Number(prefix) <= 32 && isValidIpv4(ip)
}

function isValidIpv6Address(text: string): boolean {
  if (!text.includes(':') || !/^[0-9a-fA-F:.]+$/.test(text)) return false
  try {
    const parsed = new URL(`http://[${text}]/`)
    return parsed.hostname.startsWith('[') && parsed.hostname.endsWith(']')
  } catch {
    return false
  }
}

function isValidIpv6Cidr(text: string): boolean {
  const slash = text.indexOf('/')
  if (slash < 0) return isValidIpv6Address(text)
  const addr = text.slice(0, slash)
  const prefix = text.slice(slash + 1)
  return !prefix.includes('/') && /^\d{1,3}$/.test(prefix) && Number(prefix) >= 0 && Number(prefix) <= 128 && isValidIpv6Address(addr)
}

function isValidPort(text: string): boolean {
  if (!/^\d{1,5}$/.test(text)) return false
  const value = Number(text)
  return value >= 1 && value <= 65535
}

function normalizeHostOrNetwork(raw: string): { ok: true; value: string } | { ok: false; error: string } {
  const trimmed = raw.trim()
  if (!trimmed) return { ok: false, error: 'Enter a domain, IP address, URL, port, or keyword.' }

  let cleaned = trimmed
  if (/^https?:\/\//i.test(cleaned)) {
    try {
      const parsed = new URL(cleaned)
      if (parsed.username || parsed.password) {
        return { ok: false, error: 'Remove credentials from the URL before adding a routing rule.' }
      }
      cleaned = parsed.hostname.replace(/^\[|\]$/g, '')
    } catch {
      return { ok: false, error: 'Enter a valid URL, domain, IP address, port, or keyword.' }
    }
    if (!cleaned) return { ok: false, error: 'Enter a domain, IP address, URL, port, or keyword.' }
  } else if (cleaned.startsWith('[')) {
    const bracketed = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(cleaned)
    const inner = bracketed?.[1]
    const portText = bracketed?.[2]
    if (!inner || !isValidIpv6Address(inner) || (portText !== undefined && !isValidPort(portText))) {
      return { ok: false, error: 'Invalid bracketed IPv6 address or port.' }
    }
    cleaned = inner
  } else if (cleaned.includes(':')) {
    if (cleaned.includes('@')) {
      return { ok: false, error: 'Invalid IPv6 address or host:port.' }
    }
    if (!isValidIpv6Cidr(cleaned)) {
      const hostPort = /^([^:\s/]+):(\d{1,5})$/.exec(cleaned)
      const host = hostPort?.[1]
      const portText = hostPort?.[2]
      if (!host || !portText || !isValidPort(portText)) {
        return { ok: false, error: 'Invalid IPv6 address or host:port.' }
      }
      cleaned = host
    }
  }

  if (cleaned.startsWith('*.')) {
    cleaned = cleaned.slice(2)
  }
  cleaned = cleaned.trim()
  if (!cleaned) return { ok: false, error: 'Enter a domain, IP address, URL, port, or keyword.' }
  return { ok: true, value: cleaned }
}

export function buildOverrideRuleForInput(input: string, target: string): RuleFields | null {
  const normalized = normalizeHostOrNetwork(input)
  if (!normalized.ok) return null
  const value = normalized.value.toLowerCase()
  if (isValidIpv4Cidr(value)) {
    return { target, matcher: { kind: e.RuleKind.IpCidr, value: value.includes('/') ? value : `${value}/32`, noResolve: true, conditions: null } }
  }
  if (isValidIpv6Cidr(value)) {
    return { target, matcher: { kind: e.RuleKind.IpCidr6, value: value.includes('/') ? value : `${value}/128`, noResolve: true, conditions: null } }
  }
  if (/\s/.test(value)) return null
  return { target, matcher: { kind: e.RuleKind.DomainSuffix, value, noResolve: false, conditions: null } }
}

export interface LiveExitCandidate {
  name: string
  exit: ExitFields | null
}

export interface GroupedLiveCandidates {
  nestedGroups: string[]
  exitBuckets: { label: string; members: LiveExitCandidate[] }[]
  builtIns: string[]
}

export const protocolDisplay: Record<ExitFields['protocol'], string> = {
  [e.ExitProtocol.Shadowsocks]: 'Shadowsocks',
  [e.ExitProtocol.Trojan]: 'Trojan',
  [e.ExitProtocol.VMess]: 'VMess',
  [e.ExitProtocol.VLess]: 'VLESS',
  [e.ExitProtocol.Hysteria2]: 'Hysteria 2',
  [e.ExitProtocol.WireGuard]: 'WireGuard',
  [e.ExitProtocol.Socks5]: 'SOCKS5',
  [e.ExitProtocol.Http]: 'HTTP',
  [e.ExitProtocol.Tuic]: 'TUIC',
}

export function groupCandidatesForLiveGroup(
  candidates: readonly string[],
  allGroupNames: ReadonlySet<string>,
  exitsByName: ReadonlyMap<string, ExitFields>,
): GroupedLiveCandidates {
  const nestedGroups: string[] = []
  const builtIns: string[] = []
  const byBucket = new Map<string, LiveExitCandidate[]>()

  for (const name of candidates) {
    const upper = name.toUpperCase()
    if (upper === 'DIRECT' || upper === 'REJECT') {
      builtIns.push(name)
      continue
    }
    if (allGroupNames.has(name)) {
      nestedGroups.push(name)
      continue
    }
    const exit = exitsByName.get(name) ?? null
    const bucketLabel = exit ? protocolDisplay[exit.protocol] : 'Provider proxies'
    const list = byBucket.get(bucketLabel) ?? []
    list.push({ name, exit })
    byBucket.set(bucketLabel, list)
  }

  return {
    nestedGroups,
    exitBuckets: Array.from(byBucket.entries(), ([label, members]) => ({ label, members })),
    builtIns,
  }
}

export interface GroupedExitBucket {
  id: string
  label: string
  sublabel: string | null
  items: { exit: ExitFields; index: number }[]
}

export function groupExitsByProxyGroup(
  exits: readonly ExitFields[],
  groups: readonly GroupFields[],
): GroupedExitBucket[] {
  const indexByName = new Map(exits.map((exit, index) => [exit.name, { exit, index }]))
  const assigned = new Set<number>()
  const buckets: GroupedExitBucket[] = []

  for (const group of groups) {
    const items: { exit: ExitFields; index: number }[] = []
    for (const member of group.proxies) {
      const found = indexByName.get(member)
      if (found) {
        items.push(found)
        assigned.add(found.index)
      }
    }
    if (items.length > 0) {
      buckets.push({
        id: 'group:' + group.id,
        label: group.name || 'Unnamed group',
        sublabel: enumLabel(e.ProxyGroupKind, group.kind),
        items,
      })
    }
  }

  const unassigned = exits
    .map((exit, index) => ({ exit, index }))
    .filter(({ index }) => !assigned.has(index))
  if (unassigned.length > 0) {
    buckets.push({
      id: 'unassigned',
      label: 'Unassigned proxies',
      sublabel: null,
      items: unassigned,
    })
  }
  return buckets
}

export function groupExitsByProtocol(exits: readonly ExitFields[]): GroupedExitBucket[] {
  const buckets = new Map<string, { exit: ExitFields; index: number }[]>()
  exits.forEach((exit, index) => {
    const label = protocolDisplay[exit.protocol]
    const list = buckets.get(label) ?? []
    list.push({ exit, index })
    buckets.set(label, list)
  })
  return Array.from(buckets.entries(), ([label, items]) => ({
    id: 'proto:' + label,
    label,
    sublabel: null,
    items,
  }))
}

export interface TargetDisplay {
  tone: 'proxy' | 'direct' | 'reject' | 'exit'
  resolvedExit: string | null
  groupKind: string | null
}

export function resolveLiveTarget(
  target: string,
  liveGroups: readonly ProxyGroupSummaryDto[],
  configGroups: readonly GroupFields[],
): TargetDisplay {
  const upper = target.toUpperCase()
  if (upper === 'DIRECT') return { tone: 'direct', resolvedExit: null, groupKind: null }
  if (upper === 'REJECT') return { tone: 'reject', resolvedExit: null, groupKind: null }
  const live = liveGroups.find(g => g.name === target)
  if (live) {
    const resolved = live.resolvedExit && live.resolvedExit !== target ? live.resolvedExit : live.selectedProxy || null
    return { tone: 'proxy', resolvedExit: resolved !== target ? resolved : null, groupKind: live.kind }
  }
  const cfg = configGroups.find(g => g.name === target)
  if (cfg) {
    return { tone: 'proxy', resolvedExit: null, groupKind: enumLabel(e.ProxyGroupKind, cfg.kind) }
  }
  return { tone: 'exit', resolvedExit: null, groupKind: null }
}

const friendlyRuleKinds: Record<MatcherFields['kind'], string> = {
  [e.RuleKind.Domain]: 'Exact',
  [e.RuleKind.DomainSuffix]: 'Domain',
  [e.RuleKind.DomainKeyword]: 'Keyword',
  [e.RuleKind.IpCidr]: 'IP range',
  [e.RuleKind.IpCidr6]: 'IP range',
  [e.RuleKind.GeoIp]: 'Country',
  [e.RuleKind.GeoSite]: 'Site list',
  [e.RuleKind.RuleSet]: 'Rule set',
  [e.RuleKind.ProcessName]: 'App',
  [e.RuleKind.Network]: 'Protocol',
  [e.RuleKind.DstPort]: 'Port',
  [e.RuleKind.Match]: 'Default',
  [e.RuleKind.And]: 'Compound',
  [e.RuleKind.Or]: 'Compound',
  [e.RuleKind.Not]: 'Compound',
}

export function friendlyRuleKind(kind: MatcherFields['kind']): string {
  return friendlyRuleKinds[kind]
}

export function parseSmartRuleInput(
  input: string,
  defaultTarget: string,
): { ok: true; rule: RuleFields } | { ok: false; error: string } {
  const trimmed = input.trim()
  if (!trimmed) return { ok: false, error: 'Enter a domain, IP address, URL, port, or keyword.' }
  if (trimmed.includes(',')) return parseRuleLine(trimmed)

  const normalized = normalizeHostOrNetwork(trimmed)
  if (!normalized.ok) return normalized
  const cleaned = normalized.value

  if (isValidIpv4Cidr(cleaned)) {
    const value = cleaned.includes('/') ? cleaned : `${cleaned}/32`
    return { ok: true, rule: { target: defaultTarget, matcher: { kind: e.RuleKind.IpCidr, value, noResolve: true, conditions: null } } }
  }
  if (isValidIpv6Cidr(cleaned)) {
    const value = cleaned.includes('/') ? cleaned : `${cleaned}/128`
    return { ok: true, rule: { target: defaultTarget, matcher: { kind: e.RuleKind.IpCidr6, value, noResolve: true, conditions: null } } }
  }
  if (isValidPort(cleaned)) {
    return { ok: true, rule: { target: defaultTarget, matcher: { kind: e.RuleKind.DstPort, value: String(Number(cleaned)), noResolve: false, conditions: null } } }
  }
  if (cleaned.includes('.') && !/\s/.test(cleaned)) {
    return { ok: true, rule: { target: defaultTarget, matcher: { kind: e.RuleKind.DomainSuffix, value: cleaned, noResolve: false, conditions: null } } }
  }
  return { ok: true, rule: { target: defaultTarget, matcher: { kind: e.RuleKind.DomainKeyword, value: cleaned, noResolve: false, conditions: null } } }
}

const essentialExitOptions: Record<ExitFields['protocol'], readonly string[]> = {
  [e.ExitProtocol.Shadowsocks]: ['cipher'],
  [e.ExitProtocol.Trojan]: ['sni'],
  [e.ExitProtocol.VMess]: ['cipher', 'tls', 'serverName'],
  [e.ExitProtocol.VLess]: ['tls', 'serverName', 'flow'],
  [e.ExitProtocol.Hysteria2]: ['sni'],
  [e.ExitProtocol.WireGuard]: ['ip', 'publicKey'],
  [e.ExitProtocol.Socks5]: ['username', 'tls'],
  [e.ExitProtocol.Http]: ['username', 'tls', 'sni'],
  [e.ExitProtocol.Tuic]: ['sni'],
}

export function essentialExitOptionKeys(protocol: ExitFields['protocol']): readonly string[] {
  return essentialExitOptions[protocol]
}

const groupKindHints: Record<GroupFields['kind'], { label: string; hint: string }> = {
  [e.ProxyGroupKind.Select]: { label: 'Manual pick', hint: 'Choose which proxy to use from Proxy Groups.' },
  [e.ProxyGroupKind.UrlTest]: { label: 'Fastest proxy', hint: 'Automatically selects the lowest-latency proxy.' },
  [e.ProxyGroupKind.Fallback]: { label: 'Automatic failover', hint: 'Uses the first healthy proxy in order.' },
  [e.ProxyGroupKind.LoadBalance]: { label: 'Load balance', hint: 'Distributes connections across proxies.' },
}

export function proxyGroupKindHint(kind: GroupFields['kind']): { label: string; hint: string } {
  return groupKindHints[kind]
}

/**
 * Mirrors backend NetworkConfiguration.RequiresProcessRestart so the apply dock preview
 * accurately signals hot-reload vs. brief supervised engine restart before validation runs.
 */
export function requiresRestartHint(previous: ConfigSnapshot | null, next: ConfigSnapshot): boolean {
  if (!previous) return true
  if (previous.traffic.mode !== next.traffic.mode
    || previous.traffic.guardMode !== next.traffic.guardMode
    || previous.traffic.blockIpv6WhenEngineIpv6Disabled !== next.traffic.blockIpv6WhenEngineIpv6Disabled) {
    return true
  }
  if (previous.basic.proxyPort !== next.basic.proxyPort
    || previous.basic.httpPort !== next.basic.httpPort
    || previous.basic.socksPort !== next.basic.socksPort
    || previous.basic.allowLan !== next.basic.allowLan
    || previous.basic.bindAddress !== next.basic.bindAddress
    || previous.basic.interfaceName !== next.basic.interfaceName
    || previous.basic.ipv6 !== next.basic.ipv6) {
    return true
  }
  if (previous.profile.storeSelected !== next.profile.storeSelected
    || previous.profile.storeSyntheticIpMap !== next.profile.storeSyntheticIpMap) {
    return true
  }
  if (JSON.stringify(previous.tunnel) !== JSON.stringify(next.tunnel)) {
    return true
  }
  if (previous.dns.enable !== next.dns.enable
    || previous.dns.ipv6 !== next.dns.ipv6
    || previous.dns.listen !== next.dns.listen
    || previous.dns.resolutionMode !== next.dns.resolutionMode
    || previous.dns.syntheticIpPool !== next.dns.syntheticIpPool) {
    return true
  }
  return false
}

export function collectPingableExitNames(
  candidates: readonly string[],
  allGroupNames: ReadonlySet<string>,
): string[] {
  const names = new Set<string>()
  for (const candidate of candidates) {
    const upper = candidate.toUpperCase()
    if (!allGroupNames.has(candidate) && upper !== 'DIRECT' && upper !== 'REJECT') {
      names.add(candidate)
    }
  }
  return Array.from(names)
}

export interface FilteredLiveGroup {
  group: ProxyGroupSummaryDto
  candidates: readonly string[]
  matchedByMember: boolean
}

export function filterGroupCandidates(
  candidates: readonly string[],
  query: string,
  exitsByName: ReadonlyMap<string, ExitFields>,
): readonly string[] {
  const q = query.trim().toLowerCase()
  if (!q) return candidates
  return candidates.filter(candidate => {
    if (candidate.toLowerCase().includes(q)) return true
    const exit = exitsByName.get(candidate)
    return exit ? `${exit.server}:${String(exit.port)}`.toLowerCase().includes(q) : false
  })
}

export function filterLiveGroups(
  groups: readonly ProxyGroupSummaryDto[],
  query: string,
  exitsByName: ReadonlyMap<string, ExitFields>,
): FilteredLiveGroup[] {
  const q = query.trim().toLowerCase()
  if (!q) {
    return groups.map(group => ({ group, candidates: group.candidates, matchedByMember: false }))
  }

  const results: FilteredLiveGroup[] = []
  for (const group of groups) {
    const activeExit = group.resolvedExit ?? group.selectedProxy
    const headerMatches = group.name.toLowerCase().includes(q)
      || group.kind.toLowerCase().includes(q)
      || activeExit.toLowerCase().includes(q)
    if (headerMatches) {
      results.push({ group, candidates: group.candidates, matchedByMember: false })
      continue
    }

    const matchingCandidates = filterGroupCandidates(group.candidates, q, exitsByName)
    if (matchingCandidates.length > 0) {
      results.push({ group, candidates: matchingCandidates, matchedByMember: true })
    }
  }
  return results
}

export function formatLatencyLabel(ms: number | 'error'): string {
  return ms === 'error' ? 'failed' : `${String(ms)} ms`
}

export function getEngineStartState(
  status: Pick<NetworkStatusDto, 'supervisorReachable' | 'enginePhase' | 'activeRevision'>,
): { canStart: boolean; reason?: string } {
  if (!status.supervisorReachable) return { canStart: false, reason: 'Supervisor is unreachable' }
  if (status.activeRevision <= 0) return { canStart: false, reason: 'Import or build a configuration first' }
  if (status.enginePhase !== 'Stopped') return { canStart: false, reason: 'Engine is ' + engineLabels[status.enginePhase] }
  return { canStart: true }
}

export function getLiveRailEmptyMessages(input: {
  hasConfig: boolean
  canReadDetail: boolean
}): { groups: string; yaml: string } {
  return {
    groups: input.hasConfig
      ? 'No live proxy groups reported. Start the engine to switch proxies live.'
      : 'No configuration applied yet. Build or import Revision 1 to configure proxy groups.',
    yaml: !input.canReadDetail
      ? 'Configuration detail requires Administer.'
      : input.hasConfig
        ? 'The active snapshot is unavailable. Refresh the page.'
        : 'No configuration applied yet. Build or import a configuration to preview policy YAML.',
  }
}

export function getOverviewTrafficLabel(
  traffic: NetworkStatusDto['trafficMode'],
  activeRevision: number | undefined,
): string {
  if (traffic === 'Tun') return 'Tunnel'
  if (traffic === 'SystemProxy') return 'System proxy'
  return activeRevision === 0 ? 'Not configured' : 'Traffic mode unavailable'
}

export function formatShellArg(value: string): string {
  return /^[A-Za-z0-9._:/@-]+$/.test(value) ? value : `'${value.replaceAll("'", "'\\''")}'`
}

export function formatSelectProxyCommand(groupName: string, proxyName: string): string {
  return `switchboard network routing select ${formatShellArg(groupName)} ${formatShellArg(proxyName)}`
}

export function formatSelectGlobalCommand(target: string): string {
  return `switchboard network routing global select ${formatShellArg(target)}`
}

export type ProxyGroupDraftStatus = 'clean' | 'modified' | 'removed' | 'draft-only' | 'stopped'

export type ProxyGroupPanelEntry =
  | {
      source: 'live'
      key: string
      name: string
      kind: ProxyGroupKind
      live: ProxyGroupSummaryDto
      configured: GroupFields | null
      switchable: boolean
      memberCount: number
      draftStatus: ProxyGroupDraftStatus
    }
  | {
      source: 'configured'
      key: string
      name: string
      kind: ProxyGroupKind
      live: null
      configured: GroupFields
      switchable: false
      memberCount: number
      draftStatus: 'draft-only' | 'stopped'
    }

function proxyGroupKindName(kind: GroupFields['kind']): ProxyGroupKind {
  switch (kind) {
    case e.ProxyGroupKind.Select: return 'Select'
    case e.ProxyGroupKind.UrlTest: return 'UrlTest'
    case e.ProxyGroupKind.Fallback: return 'Fallback'
    case e.ProxyGroupKind.LoadBalance: return 'LoadBalance'
  }
}

function sameStringList(a: readonly string[], b: readonly string[]): boolean {
  return a.length === b.length && a.every((item, i) => item === b[i])
}

function proxyGroupsEqual(a: GroupFields, b: GroupFields): boolean {
  return a.kind === b.kind
    && sameStringList(a.proxies, b.proxies)
    && sameStringList(a.useProviders, b.useProviders)
    && a.healthCheckUrl === b.healthCheckUrl
    && a.healthCheckIntervalSeconds === b.healthCheckIntervalSeconds
    && a.healthCheckTimeoutMs === b.healthCheckTimeoutMs
    && a.lazy === b.lazy
    && a.loadBalanceStrategy === b.loadBalanceStrategy
}

export function buildProxyGroupPanelEntries(input: {
  liveGroups: readonly ProxyGroupSummaryDto[]
  configuredGroups: readonly GroupFields[]
  activeGroups?: readonly GroupFields[] | null
  hasActiveRevision: boolean
}): ProxyGroupPanelEntry[] {
  const configuredByName = new Map<string, GroupFields>()
  for (const group of input.configuredGroups) {
    if (group.name && !configuredByName.has(group.name)) configuredByName.set(group.name, group)
  }

  const activeByName = input.activeGroups
    ? new Map(input.activeGroups.filter(g => Boolean(g.name)).map(g => [g.name, g]))
    : null

  const liveNames = new Set<string>()
  const entries: ProxyGroupPanelEntry[] = []

  for (const live of input.liveGroups) {
    liveNames.add(live.name)
    const configured = configuredByName.get(live.name) ?? null
    const active = activeByName?.get(live.name) ?? null
    let draftStatus: ProxyGroupDraftStatus = 'clean'
    if (activeByName !== null) {
      if (configured === null && active !== null) draftStatus = 'removed'
      else if (configured !== null && active !== null && !proxyGroupsEqual(active, configured)) draftStatus = 'modified'
    }
    entries.push({
      source: 'live',
      key: `live:${live.id}`,
      name: live.name,
      kind: live.kind,
      live,
      configured,
      switchable: live.kind === 'Select' && live.candidates.length > 1,
      memberCount: live.candidates.length,
      draftStatus,
    })
  }

  for (const group of input.configuredGroups) {
    if (group.name && liveNames.has(group.name)) continue
    const draftStatus: 'draft-only' | 'stopped' = !input.hasActiveRevision || (activeByName !== null && !activeByName.has(group.name))
      ? 'draft-only'
      : 'stopped'
    entries.push({
      source: 'configured',
      key: `cfg:${group.id}`,
      name: group.name,
      kind: proxyGroupKindName(group.kind),
      live: null,
      configured: group,
      switchable: false,
      memberCount: group.proxies.length,
      draftStatus,
    })
  }

  return entries
}

export type ProxyGroupConfigDraftStatus = 'clean' | 'modified' | 'draft-only' | 'removed'

export interface ProxyGroupConfigEntry {
  id: string
  name: string
  kind: ProxyGroupKind
  strategyLabel: string
  proxies: readonly string[]
  useProviders: readonly string[]
  healthCheckConfigured: boolean
  group: GroupFields
  draftStatus: ProxyGroupConfigDraftStatus
}

export function buildProxyGroupConfigEntries(input: {
  configuredGroups: readonly GroupFields[]
  activeGroups?: readonly GroupFields[] | null
  hasActiveRevision: boolean
}): ProxyGroupConfigEntry[] {
  const activeById = input.activeGroups
    ? new Map(input.activeGroups.map(g => [g.id, g]))
    : null
  const configuredIds = new Set<string>()
  const entries: ProxyGroupConfigEntry[] = []

  for (const group of input.configuredGroups) {
    configuredIds.add(group.id)
    const active = activeById?.get(group.id) ?? null
    let draftStatus: ProxyGroupConfigDraftStatus = 'clean'
    if (!input.hasActiveRevision || (activeById !== null && active === null)) {
      draftStatus = 'draft-only'
    } else if (active !== null && (active.name !== group.name || !proxyGroupsEqual(active, group))) {
      draftStatus = 'modified'
    }
    entries.push({
      id: group.id,
      name: group.name,
      kind: proxyGroupKindName(group.kind),
      strategyLabel: proxyGroupKindHint(group.kind).label,
      proxies: group.proxies,
      useProviders: group.useProviders,
      healthCheckConfigured: Boolean(group.healthCheckUrl),
      group,
      draftStatus,
    })
  }

  for (const active of input.activeGroups ?? []) {
    if (configuredIds.has(active.id)) continue
    entries.push({
      id: active.id,
      name: active.name,
      kind: proxyGroupKindName(active.kind),
      strategyLabel: proxyGroupKindHint(active.kind).label,
      proxies: active.proxies,
      useProviders: active.useProviders,
      healthCheckConfigured: Boolean(active.healthCheckUrl),
      group: active,
      draftStatus: 'removed',
    })
  }

  return entries
}

export type ProxyDraftStatus = 'clean' | 'modified' | 'draft-only' | 'removed'
export type ProxyCredentialStatus = 'saved' | 'staged' | 'optional' | 'required' | 'removing'

export interface ProxyPanelEntry {
  id: string
  name: string
  protocolLabel: string
  server: string
  port: number
  exit: ExitFields
  groupNames: string[]
  credentialStatus: ProxyCredentialStatus
  draftStatus: ProxyDraftStatus
}

function proxyPublicSignature(exit: ExitFields): string {
  return JSON.stringify({ ...exit, hasSecret: false })
}

function proxyCredentialStatus(exit: ExitFields, secretChanges: SecretChangeDto[]): ProxyCredentialStatus {
  const change = changeFor(secretChanges, 'Exit', exit.id)
  if (change?.action === 'Replace') return 'staged'
  if (change?.action === 'Remove') return 'removing'
  if (exit.hasSecret) return 'saved'
  const optional = exit.protocol === e.ExitProtocol.Http || exit.protocol === e.ExitProtocol.Socks5
  return optional ? 'optional' : 'required'
}

export function buildProxyPanelEntries(input: {
  configuredExits: readonly ExitFields[]
  activeExits?: readonly ExitFields[] | null
  proxyGroups: readonly GroupFields[]
  secretChanges: readonly SecretChangeDto[]
  hasActiveRevision: boolean
}): ProxyPanelEntry[] {
  const mutableChanges = [...input.secretChanges]
  const activeById = input.activeExits
    ? new Map(input.activeExits.map(x => [x.id, x]))
    : null
  const configuredIds = new Set<string>()
  const entries: ProxyPanelEntry[] = []

  for (const exit of input.configuredExits) {
    configuredIds.add(exit.id)
    const active = activeById?.get(exit.id) ?? null
    const change = changeFor(mutableChanges, 'Exit', exit.id)
    const hasSecretEdit = change !== undefined && change.action !== 'Keep'
    let draftStatus: ProxyDraftStatus = 'clean'
    if (!input.hasActiveRevision || (activeById !== null && active === null)) {
      draftStatus = 'draft-only'
    } else if (active !== null && (proxyPublicSignature(active) !== proxyPublicSignature(exit) || hasSecretEdit)) {
      draftStatus = 'modified'
    }
    const groupNames = exit.name
      ? input.proxyGroups.filter(g => Boolean(g.name) && g.proxies.includes(exit.name)).map(g => g.name)
      : []
    entries.push({
      id: exit.id,
      name: exit.name,
      protocolLabel: protocolDisplay[exit.protocol],
      server: exit.server,
      port: exit.port,
      exit,
      groupNames,
      credentialStatus: proxyCredentialStatus(exit, mutableChanges),
      draftStatus,
    })
  }

  for (const active of input.activeExits ?? []) {
    if (configuredIds.has(active.id)) continue
    entries.push({
      id: active.id,
      name: active.name,
      protocolLabel: protocolDisplay[active.protocol],
      server: active.server,
      port: active.port,
      exit: active,
      groupNames: [],
      credentialStatus: proxyCredentialStatus(active, []),
      draftStatus: 'removed',
    })
  }

  return entries
}

export type ActiveRoutingScope = {
  mode: 'Rule' | 'Global' | 'Direct'
  target: string | null
  targetKind: 'group' | 'proxy' | 'other' | null
  activeGroupNames: ReadonlySet<string>
  activeProxyNames: ReadonlySet<string>
  groupsBypassed: boolean
  proxiesBypassed: boolean
  rulesBypassed: boolean
}

export function computeActiveRoutingScope(input: {
  mode: 'Rule' | 'Global' | 'Direct'
  target: string | null
  groups: readonly { name: string; members: readonly string[] }[]
  proxyNames: readonly string[]
}): ActiveRoutingScope {
  const groupMap = new Map<string, readonly string[]>()
  for (const group of input.groups) {
    if (group.name) groupMap.set(group.name, group.members)
  }
  const proxySet = new Set(input.proxyNames.filter(Boolean))

  if (input.mode === 'Rule') {
    return {
      mode: 'Rule',
      target: null,
      targetKind: null,
      activeGroupNames: new Set(groupMap.keys()),
      activeProxyNames: proxySet,
      groupsBypassed: false,
      proxiesBypassed: false,
      rulesBypassed: false,
    }
  }

  if (input.mode === 'Direct') {
    return {
      mode: 'Direct',
      target: null,
      targetKind: null,
      activeGroupNames: new Set(),
      activeProxyNames: new Set(),
      groupsBypassed: true,
      proxiesBypassed: true,
      rulesBypassed: true,
    }
  }

  const target = input.target?.trim() || null
  if (!target) {
    return {
      mode: 'Global',
      target: null,
      targetKind: null,
      activeGroupNames: new Set(),
      activeProxyNames: new Set(),
      groupsBypassed: false,
      proxiesBypassed: false,
      rulesBypassed: true,
    }
  }

  if (groupMap.has(target)) {
    const activeGroupNames = new Set<string>()
    const activeProxyNames = new Set<string>()
    const stack = [target]
    while (stack.length > 0) {
      const current = stack.pop()
      if (!current || activeGroupNames.has(current)) continue
      activeGroupNames.add(current)
      const members = groupMap.get(current) ?? []
      for (const member of members) {
        if (groupMap.has(member)) {
          if (!activeGroupNames.has(member)) stack.push(member)
        } else if (proxySet.has(member)) {
          activeProxyNames.add(member)
        }
      }
    }
    return {
      mode: 'Global',
      target,
      targetKind: 'group',
      activeGroupNames,
      activeProxyNames,
      groupsBypassed: false,
      proxiesBypassed: false,
      rulesBypassed: true,
    }
  }

  if (proxySet.has(target)) {
    return {
      mode: 'Global',
      target,
      targetKind: 'proxy',
      activeGroupNames: new Set(),
      activeProxyNames: new Set([target]),
      groupsBypassed: true,
      proxiesBypassed: false,
      rulesBypassed: true,
    }
  }

  return {
    mode: 'Global',
    target,
    targetKind: 'other',
    activeGroupNames: new Set(),
    activeProxyNames: new Set(),
    groupsBypassed: true,
    proxiesBypassed: true,
    rulesBypassed: true,
  }
}
