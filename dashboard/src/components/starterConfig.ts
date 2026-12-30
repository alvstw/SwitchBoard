import {
  canonicalEnums as e, type ConfigSnapshot, type ExitFields, type GeodataKind, type GroupFields,
  type MatcherFields, type MaterializedAssetDto, type RuleFields,
} from '../api.ts'
import { createItemId, createMatcher } from './configEditorModel.ts'
import { withProtocol } from './configEditorSchema.ts'

export type StarterPreset = 'proxy-all' | 'direct-default' | 'direct-only'
export type StarterTrafficChoice = 'tun-guard' | 'system-proxy'

export interface StarterConfigInput {
  preset: StarterPreset
  trafficChoice: StarterTrafficChoice
  firstExit?: ExitFields | null
}

export function createDefaultStarterExit(protocol: ExitFields['protocol'] = e.ExitProtocol.Shadowsocks): ExitFields {
  const base = withProtocol({
    id: createItemId(),
    name: 'primary-proxy',
    server: '',
    port: 443,
    udp: true,
    excludeFromAutoProbe: false,
    hasSecret: false,
  }, protocol)
  if (base.protocol === e.ExitProtocol.Shadowsocks) {
    return { ...base, options: { ...base.options, cipher: 'aes-256-gcm' } }
  }
  return base
}

function lanBypassRules(): RuleFields[] {
  return [
    {
      target: 'DIRECT',
      matcher: { kind: e.RuleKind.IpCidr, value: '10.0.0.0/8', noResolve: true, conditions: null },
    },
    {
      target: 'DIRECT',
      matcher: { kind: e.RuleKind.IpCidr, value: '192.168.0.0/16', noResolve: true, conditions: null },
    },
    {
      target: 'DIRECT',
      matcher: { kind: e.RuleKind.DomainSuffix, value: 'local', noResolve: false, conditions: null },
    },
  ]
}

// Mirrors SwitchBoard.Network.Domain.Configuration.NetworkConfiguration.CreateDefault and GuardRoutePolicy.
export function createStarterSnapshot({ preset, trafficChoice, firstExit }: StarterConfigInput): ConfigSnapshot {
  const tun = trafficChoice === 'tun-guard'
  const includeExit = preset !== 'direct-only' && firstExit != null
  const exitName = includeExit ? firstExit.name.trim() : ''
  const exits: ExitFields[] = includeExit ? [{ ...firstExit, name: exitName }] : []
  const proxyGroups: GroupFields[] = includeExit && exitName
    ? [{
        id: createItemId(),
        name: 'Proxy',
        kind: e.ProxyGroupKind.Select,
        proxies: [exitName, 'DIRECT'],
        useProviders: [],
        healthCheckUrl: null,
        healthCheckIntervalSeconds: null,
        healthCheckTimeoutMs: null,
        lazy: false,
        loadBalanceStrategy: null,
      }]
    : []

  const rules: RuleFields[] = preset === 'proxy-all'
    ? [
        ...lanBypassRules(),
        { target: proxyGroups.length > 0 ? 'Proxy' : 'DIRECT', matcher: createMatcher(e.RuleKind.Match) },
      ]
    : [{ target: 'DIRECT', matcher: createMatcher(e.RuleKind.Match) }]

  return {
    configId: createItemId(),
    schemaVersion: 1,
    traffic: {
      mode: tun ? e.TrafficMode.Tun : e.TrafficMode.SystemProxy,
      guardMode: tun ? e.GuardMode.GuardTunnel : e.GuardMode.Off,
      guardFaultPolicy: e.GuardFaultPolicy.HoldUntilUnseal,
      guardFaultReleaseTimeout: '00:00:30',
      blockIpv6WhenEngineIpv6Disabled: true,
      systemProxyBypassHosts: ['127.0.0.1', 'localhost', '*.localhost', '::1', '*.local', '169.254/16'],
    },
    basic: {
      proxyPort: 7890,
      httpPort: null,
      socksPort: null,
      allowLan: false,
      bindAddress: '127.0.0.1',
      interfaceName: null,
      mode: e.RoutingMode.Rule,
      globalTarget: null,
      ipv6: false,
      logLevel: e.EngineLogLevel.Info,
      unifiedDelay: true,
      tcpConcurrent: true,
      keepAliveIntervalSeconds: 30,
      geodataMode: false,
    },
    profile: {
      storeSelected: true,
      storeSyntheticIpMap: true,
    },
    tunnel: {
      enable: tun,
      stack: e.TunnelStack.Userspace,
      autoRoute: true,
      autoRedirect: false,
      autoDetectInterface: true,
      strictRoute: false,
      mtu: 1500,
      dnsHijack: ['any:53', 'tcp://any:53'],
      routeAddresses: [],
      routeExcludeAddresses: [],
      endpointIndependentNat: false,
    },
    dns: {
      enable: true,
      listen: '127.0.0.1:53',
      ipv6: false,
      resolutionMode: e.DnsResolutionMode.SyntheticIp,
      syntheticIpPool: '198.18.0.0/16',
      syntheticIpBypassPatterns: ['localhost', '*.localhost', '*.local', '*.lan'],
      defaultNameservers: ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'],
      proxyServerNameservers: ['https://1.1.1.1/dns-query', 'https://8.8.8.8/dns-query'],
      nameservers: ['https://1.1.1.1/dns-query'],
      fallback: [],
      fallbackFilter: {
        geoIp: false,
        geoIpCode: 'CN',
        geoSite: [],
        ipCidr: [],
        domain: [],
      },
    },
    sniffer: {
      enable: true,
      forceDnsMapping: true,
      parsePureIp: true,
      overrideDestination: false,
      protocols: [
        { protocol: e.SniffProtocol.Http, ports: ['80', '8080-8880'], overrideDestination: true },
        { protocol: e.SniffProtocol.Tls, ports: ['443', '8443'], overrideDestination: false },
        { protocol: e.SniffProtocol.Quic, ports: ['443', '8443'], overrideDestination: false },
      ],
      skipDomains: [],
      forceDomains: [],
    },
    exits,
    proxyProviders: [],
    ruleProviders: [],
    proxyGroups,
    rules,
  }
}

export function starterSummary(preset: StarterPreset, trafficChoice: StarterTrafficChoice, exitName: string): {
  traffic: string
  routing: string
  rules: string
} {
  const name = exitName.trim() || 'primary-proxy'
  const traffic = trafficChoice === 'tun-guard'
    ? 'Tunnel + Guard Protected · DNS 127.0.0.1:53 (Synthetic IP)'
    : 'System proxy (port 7890) · Guard Off'
  if (preset === 'direct-only') {
    return {
      traffic,
      routing: '0 proxies · 0 groups (add proxies anytime in Proxy)',
      rules: 'MATCH → DIRECT',
    }
  }
  if (preset === 'direct-default') {
    return {
      traffic,
      routing: `Group Proxy (Select: ${name}, DIRECT)`,
      rules: 'MATCH → DIRECT (add domain or app rules to route via Proxy)',
    }
  }
  return {
    traffic,
    routing: `Group Proxy (Select: ${name}, DIRECT)`,
    rules: '10.0.0.0/8 → DIRECT, 192.168.0.0/16 → DIRECT, *.local → DIRECT, MATCH → Proxy',
  }
}

function collectMatcherKinds(matcher: MatcherFields, out: Set<MatcherFields['kind']>) {
  out.add(matcher.kind)
  if (matcher.conditions) {
    for (const child of matcher.conditions) collectMatcherKinds(child, out)
  }
}

const geodataFileToKind: Record<string, GeodataKind> = {
  'geoip.dat': 'GeoIp',
  'geosite.dat': 'GeoSite',
  'country.mmdb': 'CountryMmdb',
  'asn.mmdb': 'AsnMmdb',
  geoip: 'GeoIp',
  geosite: 'GeoSite',
  countrymmdb: 'CountryMmdb',
  asnmmdb: 'AsnMmdb',
}

function installedGeodataSet(items: readonly MaterializedAssetDto[]): Set<GeodataKind> {
  const present = new Set<GeodataKind>()
  for (const item of items) {
    if (item.assetKind !== 'Geodata' || item.sizeBytes <= 0) continue
    const mapped = geodataFileToKind[item.name.toLowerCase()]
    if (mapped) present.add(mapped)
  }
  return present
}

export interface MissingAssetsReport {
  missingGeodata: GeodataKind[]
  missingProxyProviders: string[]
  missingRuleProviders: string[]
}

export function detectMissingAssets(input: {
  snapshot: ConfigSnapshot
  installedGeodata: readonly MaterializedAssetDto[]
  installedProxyProviders: readonly MaterializedAssetDto[]
  installedRuleProviders: readonly MaterializedAssetDto[]
}): MissingAssetsReport {
  const { snapshot, installedGeodata, installedProxyProviders, installedRuleProviders } = input
  const kinds = new Set<MatcherFields['kind']>()
  for (const rule of snapshot.rules) collectMatcherKinds(rule.matcher, kinds)

  const requiredGeo = new Set<GeodataKind>()
  const needsGeoIp = kinds.has(e.RuleKind.GeoIp) || snapshot.dns.fallbackFilter.geoIp
  const needsGeoSite = kinds.has(e.RuleKind.GeoSite) || snapshot.dns.fallbackFilter.geoSite.length > 0
  if (needsGeoIp) requiredGeo.add(snapshot.basic.geodataMode ? 'GeoIp' : 'CountryMmdb')
  if (needsGeoSite) requiredGeo.add('GeoSite')

  const haveGeo = installedGeodataSet(installedGeodata)
  const missingGeodata = Array.from(requiredGeo).filter(k => !haveGeo.has(k))

  const haveProxyProviders = new Set(installedProxyProviders.map(p => p.name))
  const missingProxyProviders = snapshot.proxyProviders
    .map(p => p.name)
    .filter(name => Boolean(name) && !haveProxyProviders.has(name))

  const haveRuleProviders = new Set(installedRuleProviders.map(p => p.name))
  const missingRuleProviders = snapshot.ruleProviders
    .map(p => p.name)
    .filter(name => Boolean(name) && !haveRuleProviders.has(name))

  return { missingGeodata, missingProxyProviders, missingRuleProviders }
}

export function safeCliImportFilename(rawName: string | null | undefined): string {
  if (!rawName || /[;&|`$<>()\r\n\t]/.test(rawName)) return 'config.yaml'
  const base = rawName.split(/[/\\]/).at(-1)?.trim() ?? ''
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/.test(base)) return 'config.yaml'
  return base
}
