import { canonicalEnums as e, type ConfigSnapshot, type ExitFields, type MatcherFields } from '../api.ts'

export const limits = { exits: 512, proxyProviders: 64, ruleProviders: 128, proxyGroups: 128, rules: 10000 }
export const maxDepth = 8

const tcp = { network: null, wsPath: null, wsHost: null, grpcServiceName: null }
const tls = { tls: false, skipCertVerify: false }
const secure = { sni: null, alpn: [], skipCertVerify: false }
const protocols = e.ExitProtocol

export function withProtocol(exit: Omit<ExitFields, 'protocol' | 'options'>, protocol: ExitFields['protocol']): ExitFields {
  const udp = exit.udp
  switch (protocol) {
    case protocols.Shadowsocks:
      return { ...exit, protocol, options: { cipher: '', udp, plugin: null, pluginMode: null, pluginHost: null } }
    case protocols.Trojan:
      return { ...exit, protocol, options: { ...secure, udp, ...tcp } }
    case protocols.VMess:
      return { ...exit, protocol, options: { cipher: 'auto', alterId: 0, ...tls, serverName: null, udp, ...tcp } }
    case protocols.VLess:
      return { ...exit, protocol, options: { flow: null, ...tls, serverName: null, udp, ...tcp,
        clientFingerprint: null, realityPublicKey: null, realityShortId: null } }
    case protocols.Hysteria2:
      return { ...exit, protocol, options: { ...secure, obfs: null, up: null, down: null } }
    case protocols.WireGuard:
      return { ...exit, protocol, options: { ip: '', publicKey: '', ipv6: null, mtu: null, reserved: [], udp,
        persistentKeepalive: null, remoteDnsResolve: false, dns: [], allowedIps: [] } }
    case protocols.Socks5:
      return { ...exit, protocol, options: { username: null, ...tls, udp } }
    case protocols.Http:
      return { ...exit, protocol, options: { username: null, ...tls, sni: null } }
    case protocols.Tuic:
      return { ...exit, protocol, options: { ...secure, congestionController: null, udpRelayMode: null, reduceRtt: false } }
  }
}

type Check = (value: unknown) => boolean
const text: Check = v => typeof v === 'string'
const bool: Check = v => typeof v === 'boolean'
const integer: Check = Number.isSafeInteger
const optional = (check: Check): Check => v => v === null || check(v)
const list = (check: Check, max = Infinity): Check => v => Array.isArray(v) && v.length <= max && v.every(check)
const strings = list(text)
const choice = (options: Record<string, number>): Check => v => Object.values(options).some(n => n === v)
function record(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v)
}
function shape(fields: Record<string, Check>): Check {
  const entries = Object.entries(fields)
  return v => record(v) && Object.keys(v).length === entries.length
    && entries.every(([name, check]) => Object.hasOwn(v, name) && check(v[name]))
}

const owner = { id: text, name: text, hasSecret: bool }
const provider = { ...owner, sourceKind: choice(e.ProviderSourceKind), localFilePath: optional(text),
  refreshIntervalSeconds: optional(integer) }
const health = { healthCheckUrl: optional(text), healthCheckIntervalSeconds: optional(integer) }

const exitShape = shape({ ...owner, protocol: choice(protocols), server: text, port: integer, udp: bool,
  excludeFromAutoProbe: bool, options: record })
function validExit(v: unknown): boolean {
  if (!exitShape(v)) return false
  const exit = v as ExitFields
  const fields = Object.entries(withProtocol(exit, exit.protocol).options).map(([key, initial]: [string, unknown]) => {
    const check = key === 'reserved' ? list(integer) : key === 'mtu' || key === 'persistentKeepalive' ? optional(integer)
      : initial === null ? optional(text) : Array.isArray(initial) ? strings
        : typeof initial === 'boolean' ? bool : typeof initial === 'number' ? integer : text
    return [key, check] as const
  })
  return shape(Object.fromEntries(fields))(exit.options)
}
function matcher(depth: number): Check {
  return value => {
    if (depth > maxDepth || !shape({ kind: choice(e.RuleKind), value: optional(text), noResolve: bool,
      conditions: optional(list(matcher(depth + 1))) })(value)) return false
    const m = value as MatcherFields
    if (m.kind === e.RuleKind.Not) return m.conditions?.length === 1
    if (m.kind === e.RuleKind.And || m.kind === e.RuleKind.Or) return (m.conditions?.length ?? 0) >= 2
    return m.conditions === null
  }
}

const basicShape = {
  proxyPort: integer, httpPort: optional(integer), socksPort: optional(integer), allowLan: bool,
  bindAddress: text, interfaceName: optional(text), mode: choice(e.RoutingMode), ipv6: bool, logLevel: choice(e.EngineLogLevel),
  unifiedDelay: bool, tcpConcurrent: bool, keepAliveIntervalSeconds: integer, geodataMode: bool,
}
const basicEntries = Object.entries(basicShape)
function validBasic(v: unknown): boolean {
  if (!record(v)) return false
  const keys = Object.keys(v)
  const hasGlobal = Object.hasOwn(v, 'globalTarget')
  if (keys.length !== basicEntries.length + (hasGlobal ? 1 : 0)) return false
  if (!basicEntries.every(([name, check]) => Object.hasOwn(v, name) && check(v[name]))) return false
  return !hasGlobal || optional(text)(v['globalTarget'])
}

// SECURITY INVARIANT: Only the closed public shape may enter the editor, diff, revision view or download.
// Unexpected fields (including private references or payloads) fail the entire read.
const publicShape = shape({
  configId: text, schemaVersion: v => v === 1,
  traffic: shape({ mode: choice(e.TrafficMode), guardMode: choice(e.GuardMode), guardFaultPolicy: choice(e.GuardFaultPolicy),
    guardFaultReleaseTimeout: text, blockIpv6WhenEngineIpv6Disabled: bool, systemProxyBypassHosts: strings }),
  basic: validBasic,
  profile: shape({ storeSelected: bool, storeSyntheticIpMap: bool }),
  tunnel: shape({ enable: bool, stack: choice(e.TunnelStack), autoRoute: bool, autoRedirect: bool,
    autoDetectInterface: bool, strictRoute: bool, mtu: integer, dnsHijack: strings, routeAddresses: strings,
    routeExcludeAddresses: strings, endpointIndependentNat: bool }),
  dns: shape({ enable: bool, listen: text, ipv6: bool, resolutionMode: choice(e.DnsResolutionMode), syntheticIpPool: text,
    syntheticIpBypassPatterns: strings, defaultNameservers: strings, proxyServerNameservers: strings,
    nameservers: strings, fallback: strings, fallbackFilter: shape({ geoIp: bool, geoIpCode: text, geoSite: strings,
      ipCidr: strings, domain: strings }) }),
  sniffer: shape({ enable: bool, forceDnsMapping: bool, parsePureIp: bool, overrideDestination: bool,
    protocols: list(shape({ protocol: choice(e.SniffProtocol), ports: strings, overrideDestination: optional(bool) })),
    skipDomains: strings, forceDomains: strings }),
  exits: list(validExit, limits.exits),
  proxyProviders: list(shape({ ...provider, ...health, healthCheckLazy: bool }), limits.proxyProviders),
  ruleProviders: list(shape({ ...provider, behavior: choice(e.RuleSetBehavior), format: choice(e.RuleSetFormat) }), limits.ruleProviders),
  proxyGroups: list(shape({ id: text, name: text, kind: choice(e.ProxyGroupKind), proxies: strings,
    useProviders: strings, ...health, healthCheckTimeoutMs: optional(integer), lazy: bool,
    loadBalanceStrategy: optional(text) }), limits.proxyGroups),
  rules: list(shape({ target: text, matcher: matcher(0) }), limits.rules),
} satisfies Record<keyof ConfigSnapshot, Check>)

export function parseSnapshot(json: string | null): ConfigSnapshot | null {
  if (!json) return null
  try {
    const value: unknown = JSON.parse(json)
    return publicShape(value) ? value as ConfigSnapshot : null
  } catch {
    return null
  }
}
