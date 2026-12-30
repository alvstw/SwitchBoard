import assert from 'node:assert/strict'
import { test } from 'node:test'
import { canonicalEnums as e, type ConfigSnapshot, type ProxyGroupSummaryDto, type SecretChangeDto } from '../api.ts'
import { createItemId, createMatcher, validPayload, validSecretChangesForConfig } from './configEditorModel.ts'
import { withProtocol } from './configEditorSchema.ts'
import {
  buildOverrideRuleForInput, buildProxyGroupConfigEntries, buildProxyGroupPanelEntries, buildProxyPanelEntries, collectPingableExitNames, computeActiveRoutingScope, decodeExitSecretDraft, decodeProviderSecretUrl,
  encodeExitSecret, encodeProviderSecretUrl, essentialExitOptionKeys, exitCredentialKind, filterGroupCandidates,
  filterLiveGroups, formatLatencyLabel, formatRuleLine, formatRulesBulk, formatSelectGlobalCommand, formatSelectProxyCommand, formatShellArg,
  friendlyRuleKind, getEngineStartState, getLiveRailEmptyMessages,
  getOverviewTrafficLabel, groupCandidatesForLiveGroup,
  groupExitsByProtocol, groupExitsByProxyGroup, insertRuleAboveFallback, parseRuleLine, parseRulesBulk,
  parseSmartRuleInput, proxyGroupKindHint, reconcileImportedSnapshot, renderReadableYaml, reorderOrderedRule,
  replaceFallbackTarget, requiresRestartHint, resolveLiveTarget, splitFallbackRule, summarizeDifferences,
} from './configPresentation.ts'

function sampleConfig(): ConfigSnapshot {
  const wg = withProtocol({
    id: 'exit-wg-1', name: 'HK-WG-01', server: '203.0.113.10', port: 51820, udp: true,
    excludeFromAutoProbe: false, hasSecret: true,
  }, e.ExitProtocol.WireGuard)
  const vless = withProtocol({
    id: 'exit-vless-2', name: 'JP-VLESS-02', server: 'jp.example.test', port: 443, udp: true,
    excludeFromAutoProbe: false, hasSecret: true,
  }, e.ExitProtocol.VLess)
  return {
    configId: createItemId(), schemaVersion: 1,
    traffic: {
      mode: e.TrafficMode.Tun, guardMode: e.GuardMode.GuardTunnel,
      guardFaultPolicy: e.GuardFaultPolicy.HoldUntilUnseal, guardFaultReleaseTimeout: '00:01:00',
      blockIpv6WhenEngineIpv6Disabled: true, systemProxyBypassHosts: ['localhost'],
    },
    basic: {
      proxyPort: 7890, httpPort: null, socksPort: null, allowLan: false, bindAddress: '127.0.0.1',
      interfaceName: null, mode: e.RoutingMode.Rule, ipv6: false, logLevel: e.EngineLogLevel.Warning,
      unifiedDelay: true, tcpConcurrent: false, keepAliveIntervalSeconds: 60, geodataMode: true,
    },
    profile: { storeSelected: false, storeSyntheticIpMap: false },
    tunnel: {
      enable: true, stack: e.TunnelStack.System, autoRoute: true, autoRedirect: false,
      autoDetectInterface: true, strictRoute: false, mtu: 1400, dnsHijack: [],
      routeAddresses: [], routeExcludeAddresses: [], endpointIndependentNat: false,
    },
    dns: {
      enable: true, listen: '127.0.0.1:1053', ipv6: false, resolutionMode: e.DnsResolutionMode.SyntheticIp,
      syntheticIpPool: '198.18.0.0/16', syntheticIpBypassPatterns: [], defaultNameservers: ['1.1.1.1'],
      proxyServerNameservers: [], nameservers: ['https://1.1.1.1/dns-query'], fallback: [],
      fallbackFilter: { geoIp: false, geoIpCode: 'US', geoSite: [], ipCidr: [], domain: [] },
    },
    exits: [wg, vless],
    sniffer: {
      enable: false, forceDnsMapping: false, parsePureIp: true, overrideDestination: false,
      protocols: [{ protocol: e.SniffProtocol.Tls, ports: ['443'], overrideDestination: null }],
      skipDomains: [], forceDomains: [],
    },
    proxyGroups: [{
      id: 'grp-1', name: 'Proxy', kind: e.ProxyGroupKind.Select,
      proxies: ['HK-WG-01', 'JP-VLESS-02', 'DIRECT'], useProviders: [],
      healthCheckUrl: null, healthCheckIntervalSeconds: null, healthCheckTimeoutMs: null,
      lazy: false, loadBalanceStrategy: null,
    }],
    proxyProviders: [{
      id: 'prov-1', name: 'SubMain', sourceKind: e.ProviderSourceKind.Remote,
      localFilePath: null, refreshIntervalSeconds: 3600, hasSecret: true,
      healthCheckUrl: null, healthCheckIntervalSeconds: null, healthCheckLazy: false,
    }],
    ruleProviders: [{
      id: 'rprov-1', name: 'Ads', sourceKind: e.ProviderSourceKind.Remote,
      localFilePath: null, refreshIntervalSeconds: 86400, hasSecret: true,
      behavior: e.RuleSetBehavior.Domain, format: e.RuleSetFormat.Structured,
    }],
    rules: [
      { target: 'DIRECT', matcher: { kind: e.RuleKind.DomainSuffix, value: 'local', noResolve: false, conditions: null } },
      { target: 'Proxy', matcher: createMatcher(e.RuleKind.Match) },
    ],
  }
}

void test('plain credential encoders cover all 9 exit protocols and pass schema validation', () => {
  for (const protocol of Object.values(e.ExitProtocol)) {
    const kind = exitCredentialKind(protocol)
    const draft = kind === 'wireguard'
      ? { primary: 'wg-private-key-value', preSharedKey: 'wg-psk-value' }
      : { primary: kind === 'uuid' ? '11111111-2222-3333-4444-555555555555' : 'test-pass-123' }
    const encoded = encodeExitSecret(protocol, draft)
    assert.ok(encoded, `expected encoded payload for protocol ${String(protocol)}`)
    const change: SecretChangeDto = { ownerKind: 'Exit', ownerId: 'id-1', action: 'Replace', secretPayload: encoded }
    assert.ok(validPayload(change), `expected validPayload for protocol ${String(protocol)}`)
    assert.deepEqual(decodeExitSecretDraft(protocol, encoded), draft)
  }

  assert.equal(encodeExitSecret(e.ExitProtocol.Shadowsocks, { primary: '   ' }), null)
  const wgNoPsk = encodeExitSecret(e.ExitProtocol.WireGuard, { primary: 'priv-only' })
  assert.equal(wgNoPsk, '{"schemaVersion":1,"privateKey":"priv-only"}')
  assert.deepEqual(decodeExitSecretDraft(e.ExitProtocol.WireGuard, wgNoPsk), { primary: 'priv-only' })
})

void test('provider credential URL encoder enforces HTTPS and round-trips cleanly', () => {
  const ok = encodeProviderSecretUrl('https://sub.example.test/list?token=abc')
  assert.equal(ok, '{"url":"https://sub.example.test/list?token=abc"}')
  assert.equal(decodeProviderSecretUrl(ok), 'https://sub.example.test/list?token=abc')
  assert.equal(encodeProviderSecretUrl('http://insecure.example.test/list'), null)
  assert.equal(encodeProviderSecretUrl('not a url'), null)
  assert.equal(decodeProviderSecretUrl('invalid json'), '')
})

void test('standard rule parser and formatter handle leaf, no-resolve, MATCH, and recursive compound rules', () => {
  const samples = [
    'DOMAIN-SUFFIX,github.com,Proxy',
    'IP-CIDR,10.0.0.0/8,DIRECT,no-resolve',
    'GEOIP,PRIVATE,DIRECT,no-resolve',
    'AND,((DOMAIN-SUFFIX,example.test),(DST-PORT,443)),Proxy',
    'OR,((NOT,((NETWORK,udp))),(PROCESS-NAME,curl)),DIRECT',
    'MATCH,Proxy',
  ]
  for (const line of samples) {
    const parsed = parseRuleLine(line)
    assert.ok(parsed.ok, `failed to parse: ${line}`)
    assert.equal(formatRuleLine(parsed.rule), line)
  }

  // Accepts YAML list prefix and quotes in pasted rules
  const pasted = parseRuleLine("  - 'DOMAIN,api.example.test,Proxy'")
  assert.ok(pasted.ok)
  assert.equal(formatRuleLine(pasted.rule), 'DOMAIN,api.example.test,Proxy')

  // Rejects invalid modifier on non-IP rule
  const badMod = parseRuleLine('DOMAIN-SUFFIX,example.test,Proxy,no-resolve')
  assert.equal(badMod.ok, false)

  // Bulk round-trip skips blanks and comments, reports exact 1-based line on error
  const bulk = parseRulesBulk('# comment\n\nDOMAIN-SUFFIX,example.test,Proxy\nMATCH,DIRECT\n')
  assert.ok(bulk.ok)
  assert.equal(formatRulesBulk(bulk.rules), 'DOMAIN-SUFFIX,example.test,Proxy\nMATCH,DIRECT')

  const badBulk = parseRulesBulk('DOMAIN-SUFFIX,example.test,Proxy\n# ok\nBAD-KIND,foo,Proxy')
  assert.equal(badBulk.ok, false)
  assert.equal(badBulk.line, 3)
})

void test('reconcileImportedSnapshot preserves unchanged exit and provider IDs and flags modified or new items', () => {
  const active = sampleConfig()
  const imported = sampleConfig()
  // Give imported snapshot fresh IDs and hasSecret: false (as /config/import returns)
  const importedWg = imported.exits[0]
  const importedVless = imported.exits[1]
  assert.ok(importedWg && importedVless)
  importedWg.id = 'fresh-wg-id'
  importedWg.hasSecret = false
  // Change JP-VLESS-02 server -> credential binding changed, must require new credential
  importedVless.id = 'fresh-vless-id'
  importedVless.server = 'jp-new.example.test'
  importedVless.hasSecret = false
  // Add brand new Trojan exit
  const brandNew = withProtocol({
    id: 'fresh-trojan-id', name: 'SG-Trojan-03', server: 'sg.example.test', port: 443, udp: true,
    excludeFromAutoProbe: false, hasSecret: false,
  }, e.ExitProtocol.Trojan)
  imported.exits.push(brandNew)
  const importedProv = imported.proxyProviders[0]
  assert.ok(importedProv)
  importedProv.id = 'fresh-prov-id'
  importedProv.hasSecret = false

  const reconciled = reconcileImportedSnapshot(imported, active)
  assert.equal(reconciled.preservedExitCount, 1)
  assert.equal(reconciled.config.exits[0]?.id, 'exit-wg-1')
  assert.equal(reconciled.config.exits[0].hasSecret, true)
  assert.equal(reconciled.config.exits[1]?.id, 'fresh-vless-id')
  assert.equal(reconciled.config.exits[1].hasSecret, false)
  assert.deepEqual(reconciled.exitsNeedingCredentials, ['JP-VLESS-02', 'SG-Trojan-03'])
  assert.equal(reconciled.config.proxyProviders[0]?.id, 'prov-1')
  assert.equal(reconciled.config.proxyProviders[0].hasSecret, true)
  assert.deepEqual(reconciled.providersNeedingCredentials, [])
})

void test('renderReadableYaml shows SwitchBoard policy overlays in effective mode and never leaks plaintext secrets', () => {
  const config = sampleConfig()
  const changes: SecretChangeDto[] = [{
    ownerKind: 'Exit', ownerId: 'exit-wg-1', action: 'Replace',
    secretPayload: '{"schemaVersion":1,"privateKey":"SUPER-SECRET-KEY-999"}',
  }]

  const effective = renderReadableYaml(config, changes, 'effective')
  const effectiveText = effective.map(l => l.text).join('\n')
  assert.match(effectiveText, /geo-auto-update: false/)
  assert.match(effectiveText, /auto-route: false/)
  assert.match(effectiveText, /dns-mode: disabled/)
  assert.match(effectiveText, /type: file/)
  assert.match(effectiveText, /\[new credential staged — write-only\]/)
  assert.match(effectiveText, /\[saved credential — kept on apply\]/)
  assert.doesNotMatch(effectiveText, /SUPER-SECRET-KEY-999/)
  assert.ok(effective.some(l => l.kind === 'overlay'))
  assert.ok(effective.some(l => l.kind === 'secret'))

  const user = renderReadableYaml(config, [], 'user')
  const userText = user.map(l => l.text).join('\n')
  assert.match(userText, /^switchboard:/m)
  assert.match(userText, /traffic: tun/)
  assert.match(userText, /mode: rule/)
  assert.doesNotMatch(userText, /geo-auto-update: false/)
})

void test('summarizeDifferences produces concise capitalized summary within length limit', () => {
  assert.equal(summarizeDifferences([]), '')
  assert.equal(
    summarizeDifferences([
      { section: 'rules', action: 'Added', description: 'Add rule' },
      { section: 'rules', action: 'Added', description: 'Add rule 2' },
      { section: 'general', action: 'Changed', description: 'Routing mode: Rule → Global' },
    ]),
    'Add 2 rules; Routing mode: Rule → Global',
  )
})

void test('fallback rule helpers keep MATCH pinned at bottom and insert new rules above it', () => {
  const base = sampleConfig().rules
  const split = splitFallbackRule(base)
  assert.equal(split.ordered.length, 1)
  assert.equal(split.fallback?.target, 'Proxy')

  const added = buildOverrideRuleForInput('claude.ai', 'Proxy')
  assert.ok(added)
  assert.equal(formatRuleLine(added), 'DOMAIN-SUFFIX,claude.ai,Proxy')
  const ipRule = buildOverrideRuleForInput('10.0.0.5', 'DIRECT')
  assert.ok(ipRule)
  assert.equal(formatRuleLine(ipRule), 'IP-CIDR,10.0.0.5/32,DIRECT,no-resolve')

  const beforeFallback = insertRuleAboveFallback(base, added, false)
  assert.deepEqual(beforeFallback.map(formatRuleLine), [
    'DOMAIN-SUFFIX,local,DIRECT',
    'DOMAIN-SUFFIX,claude.ai,Proxy',
    'MATCH,Proxy',
  ])

  const atTop = insertRuleAboveFallback(beforeFallback, ipRule, true)
  const firstTop = atTop[0]
  const lastTop = atTop.at(-1)
  assert.ok(firstTop && lastTop)
  assert.equal(formatRuleLine(firstTop), 'IP-CIDR,10.0.0.5/32,DIRECT,no-resolve')
  assert.equal(formatRuleLine(lastTop), 'MATCH,Proxy')

  const moved = reorderOrderedRule(beforeFallback, 1, 0)
  assert.deepEqual(moved.map(formatRuleLine), [
    'DOMAIN-SUFFIX,claude.ai,Proxy',
    'DOMAIN-SUFFIX,local,DIRECT',
    'MATCH,Proxy',
  ])

  const updatedFallback = replaceFallbackTarget(moved, 'DIRECT')
  const updatedLast = updatedFallback.at(-1)
  assert.ok(updatedLast)
  assert.equal(formatRuleLine(updatedLast), 'MATCH,DIRECT')
})

void test('exit grouping helpers organize live candidates, proxy groups, protocols, and resolved display', () => {
  const cfg = sampleConfig()
  const exitsByName = new Map(cfg.exits.map(x => [x.name, x]))
  const grouped = groupCandidatesForLiveGroup(
    ['Auto', 'HK-WG-01', 'JP-VLESS-02', 'ProviderNode-1', 'DIRECT'],
    new Set(['Proxy', 'Auto']),
    exitsByName,
  )
  assert.deepEqual(grouped.nestedGroups, ['Auto'])
  assert.deepEqual(grouped.builtIns, ['DIRECT'])
  assert.deepEqual(grouped.exitBuckets.map(b => b.label), ['WireGuard', 'VLESS', 'Provider proxies'])

  const unassigned = withProtocol({
    id: 'exit-ss-3', name: 'US-SS-03', server: 'us.example.test', port: 8388, udp: true,
    excludeFromAutoProbe: false, hasSecret: true,
  }, e.ExitProtocol.Shadowsocks)
  const byGroup = groupExitsByProxyGroup([...cfg.exits, unassigned], cfg.proxyGroups)
  assert.deepEqual(byGroup.map(b => [b.label, b.items.length]), [['Proxy', 2], ['Unassigned proxies', 1]])

  const byProto = groupExitsByProtocol([...cfg.exits, unassigned])
  assert.deepEqual(byProto.map(b => b.label), ['WireGuard', 'VLESS', 'Shadowsocks'])

  const resolved = resolveLiveTarget('Proxy', [{
    id: 'grp-1', name: 'Proxy', selectedProxy: 'HK-WG-01', candidates: ['HK-WG-01'],
    selectionSource: 'Observed', resolvedExit: 'HK-WG-01', resolutionStatus: 'Resolved', kind: 'Select',
  }], cfg.proxyGroups)
  assert.deepEqual(resolved, { tone: 'proxy', resolvedExit: 'HK-WG-01', groupKind: 'Select' })
  assert.equal(resolveLiveTarget('DIRECT', [], cfg.proxyGroups).tone, 'direct')
  assert.equal(resolveLiveTarget('REJECT', [], cfg.proxyGroups).tone, 'reject')
})

void test('friendlyRuleKind and parseSmartRuleInput handle everyday inputs cleanly', () => {
  assert.equal(friendlyRuleKind(e.RuleKind.DomainSuffix), 'Domain')
  assert.equal(friendlyRuleKind(e.RuleKind.Domain), 'Exact')
  assert.equal(friendlyRuleKind(e.RuleKind.DomainKeyword), 'Keyword')
  assert.equal(friendlyRuleKind(e.RuleKind.IpCidr), 'IP range')
  assert.equal(friendlyRuleKind(e.RuleKind.IpCidr6), 'IP range')
  assert.equal(friendlyRuleKind(e.RuleKind.GeoIp), 'Country')
  assert.equal(friendlyRuleKind(e.RuleKind.GeoSite), 'Site list')
  assert.equal(friendlyRuleKind(e.RuleKind.RuleSet), 'Rule set')
  assert.equal(friendlyRuleKind(e.RuleKind.ProcessName), 'App')
  assert.equal(friendlyRuleKind(e.RuleKind.Network), 'Protocol')
  assert.equal(friendlyRuleKind(e.RuleKind.DstPort), 'Port')
  assert.equal(friendlyRuleKind(e.RuleKind.Match), 'Default')
  assert.equal(friendlyRuleKind(e.RuleKind.And), 'Compound')
  assert.equal(friendlyRuleKind(e.RuleKind.Or), 'Compound')
  assert.equal(friendlyRuleKind(e.RuleKind.Not), 'Compound')

  const cases: [string, string][] = [
    ['https://github.com/org/repo?tab=1', 'DOMAIN-SUFFIX,github.com,Proxy'],
    ['*.apple.com', 'DOMAIN-SUFFIX,apple.com,Proxy'],
    ['10.0.0.5', 'IP-CIDR,10.0.0.5/32,Proxy,no-resolve'],
    ['192.168.0.0/16', 'IP-CIDR,192.168.0.0/16,Proxy,no-resolve'],
    ['fc00::1', 'IP-CIDR6,fc00::1/128,Proxy,no-resolve'],
    ['fc00::/7', 'IP-CIDR6,fc00::/7,Proxy,no-resolve'],
    ['443', 'DST-PORT,443,Proxy'],
    ['claude.ai', 'DOMAIN-SUFFIX,claude.ai,Proxy'],
    ['telemetry', 'DOMAIN-KEYWORD,telemetry,Proxy'],
    ['DOMAIN,api.example.com,DIRECT', 'DOMAIN,api.example.com,DIRECT'],
  ]
  for (const [input, expected] of cases) {
    const parsed = parseSmartRuleInput(input, 'Proxy')
    assert.ok(parsed.ok, `expected ok for ${input}`)
    assert.equal(formatRuleLine(parsed.rule), expected)
  }

  assert.equal(parseSmartRuleInput('   ', 'Proxy').ok, false)
  assert.equal(parseSmartRuleInput('https://', 'Proxy').ok, false)
  assert.equal(parseSmartRuleInput('*.', 'Proxy').ok, false)
})

void test('essentialExitOptionKeys match actual protocol option keys and proxyGroupKindHint covers all kinds', () => {
  for (const protocol of Object.values(e.ExitProtocol)) {
    const exit = withProtocol({
      id: 'id', name: 'Test', server: 'example.test', port: 443, udp: true,
      excludeFromAutoProbe: false, hasSecret: false,
    }, protocol)
    const keys = essentialExitOptionKeys(protocol)
    assert.ok(keys.length > 0, `expected essential keys for protocol ${String(protocol)}`)
    const optionKeys = new Set(Object.keys(exit.options))
    for (const key of keys) {
      assert.ok(optionKeys.has(key), `missing key '${key}' on protocol ${String(protocol)}`)
    }
  }

  assert.equal(proxyGroupKindHint(e.ProxyGroupKind.Select).label, 'Manual pick')
  assert.equal(proxyGroupKindHint(e.ProxyGroupKind.UrlTest).label, 'Fastest proxy')
  assert.equal(proxyGroupKindHint(e.ProxyGroupKind.Fallback).label, 'Automatic failover')
  assert.equal(proxyGroupKindHint(e.ProxyGroupKind.LoadBalance).label, 'Load balance')
})

void test('requiresRestartHint mirrors backend hot-reload vs restart classification', () => {
  const base = sampleConfig()
  assert.equal(requiresRestartHint(null, base), true)
  assert.equal(requiresRestartHint(base, sampleConfig()), false)

  const firstGroup = base.proxyGroups[0]
  assert.ok(firstGroup)
  // Hot-reload changes
  const hotReloadCases: ConfigSnapshot[] = [
    { ...base, basic: { ...base.basic, mode: e.RoutingMode.Global } },
    { ...base, basic: { ...base.basic, logLevel: e.EngineLogLevel.Debug } },
    { ...base, rules: [...base.rules, { target: 'DIRECT', matcher: { kind: e.RuleKind.Domain, value: 'a.test', noResolve: false, conditions: null } }] },
    { ...base, dns: { ...base.dns, nameservers: ['https://dns.google/dns-query'] } },
    { ...base, sniffer: { ...base.sniffer, enable: true } },
    { ...base, exits: base.exits.slice(0, 1) },
    { ...base, proxyGroups: [{ ...firstGroup, name: 'Main' }] },
  ]
  for (const next of hotReloadCases) {
    assert.equal(requiresRestartHint(base, next), false)
  }

  // Supervised restart changes
  const restartCases: ConfigSnapshot[] = [
    { ...base, traffic: { ...base.traffic, mode: e.TrafficMode.SystemProxy } },
    { ...base, traffic: { ...base.traffic, guardMode: e.GuardMode.Off } },
    { ...base, traffic: { ...base.traffic, blockIpv6WhenEngineIpv6Disabled: false } },
    { ...base, basic: { ...base.basic, proxyPort: 8888 } },
    { ...base, basic: { ...base.basic, httpPort: 8080 } },
    { ...base, basic: { ...base.basic, socksPort: 1080 } },
    { ...base, basic: { ...base.basic, allowLan: true } },
    { ...base, basic: { ...base.basic, bindAddress: '0.0.0.0' } },
    { ...base, basic: { ...base.basic, interfaceName: 'en0' } },
    { ...base, basic: { ...base.basic, ipv6: true } },
    { ...base, profile: { ...base.profile, storeSelected: true } },
    { ...base, profile: { ...base.profile, storeSyntheticIpMap: true } },
    { ...base, tunnel: { ...base.tunnel, mtu: 1500 } },
    { ...base, dns: { ...base.dns, enable: false } },
    { ...base, dns: { ...base.dns, ipv6: true } },
    { ...base, dns: { ...base.dns, listen: '127.0.0.1:1054' } },
    { ...base, dns: { ...base.dns, resolutionMode: e.DnsResolutionMode.MappedHost } },
    { ...base, dns: { ...base.dns, syntheticIpPool: '198.19.0.0/16' } },
  ]
  for (const next of restartCases) {
    assert.equal(requiresRestartHint(base, next), true)
  }
})

void test('reconcileImportedSnapshot matches all H-06 security-bearing fields and prevents delimiter collisions', () => {
  const baseWithAll = (): ConfigSnapshot => {
    const cfg = sampleConfig()
    const mk = (id: string, name: string, protocol: Parameters<typeof withProtocol>[1]) =>
      withProtocol({ id, name, server: 'edge.example.test', port: 443, udp: true, excludeFromAutoProbe: false, hasSecret: true }, protocol)
    const vmess = mk('vm-1', 'VMess-1', e.ExitProtocol.VMess)
    const vless = mk('vl-1', 'VLess-1', e.ExitProtocol.VLess)
    const trojan = mk('tr-1', 'Trojan-1', e.ExitProtocol.Trojan)
    const hy2 = mk('hy-1', 'Hy2-1', e.ExitProtocol.Hysteria2)
    const tuic = mk('tu-1', 'Tuic-1', e.ExitProtocol.Tuic)
    const wg = mk('wg-1', 'WG-1', e.ExitProtocol.WireGuard)
    if (trojan.protocol === e.ExitProtocol.Trojan) {
      trojan.options.wsPath = '/a'
      trojan.options.wsHost = 'b.test'
      trojan.options.alpn = ['h2']
    }
    if (vmess.protocol === e.ExitProtocol.VMess) {
      vmess.options.cipher = 'aes-128-gcm'
      vmess.options.alterId = 0
    }
    if (vless.protocol === e.ExitProtocol.VLess) {
      vless.options.flow = 'xtls-rprx-vision'
      vless.options.clientFingerprint = 'chrome'
    }
    if (hy2.protocol === e.ExitProtocol.Hysteria2) hy2.options.alpn = ['h3']
    if (tuic.protocol === e.ExitProtocol.Tuic) tuic.options.alpn = ['h3']
    if (wg.protocol === e.ExitProtocol.WireGuard) {
      wg.options.ip = '10.0.0.2/32'
      wg.options.ipv6 = 'fd00::2/128'
      wg.options.reserved = [1, 2, 3]
    }
    return { ...cfg, exits: [vmess, vless, trojan, hy2, tuic, wg] }
  }

  const active = baseWithAll()

  // Case-insensitive wsHost still matches while server stays exact Ordinal
  const caseOnly = baseWithAll()
  caseOnly.exits.forEach(x => {
    x.id = 'fresh-' + x.id
    x.hasSecret = false
  })
  const caseTrojan = caseOnly.exits[2]
  assert.ok(caseTrojan && caseTrojan.protocol === e.ExitProtocol.Trojan)
  caseTrojan.options.wsHost = 'B.TEST'
  const caseRes = reconcileImportedSnapshot(caseOnly, active)
  assert.equal(caseRes.preservedExitCount, active.exits.length)
  assert.deepEqual(caseRes.exitsNeedingCredentials, [])

  // Each H-06 field change breaks matching
  const mutations: [(cfg: ConfigSnapshot) => void, string][] = [
    [cfg => { const x = cfg.exits[0]; if (x) x.server = x.server.toUpperCase() }, 'VMess-1'],
    [cfg => { const x = cfg.exits[0]; if (x?.protocol === e.ExitProtocol.VMess) x.options.cipher = 'none' }, 'VMess-1'],
    [cfg => { const x = cfg.exits[0]; if (x?.protocol === e.ExitProtocol.VMess) x.options.alterId = 1 }, 'VMess-1'],
    [cfg => { const x = cfg.exits[1]; if (x?.protocol === e.ExitProtocol.VLess) x.options.flow = null }, 'VLess-1'],
    [cfg => { const x = cfg.exits[1]; if (x?.protocol === e.ExitProtocol.VLess) x.options.clientFingerprint = 'firefox' }, 'VLess-1'],
    [cfg => { const x = cfg.exits[2]; if (x?.protocol === e.ExitProtocol.Trojan) x.options.alpn = ['http/1.1'] }, 'Trojan-1'],
    [cfg => { const x = cfg.exits[2]; if (x?.protocol === e.ExitProtocol.Trojan) { x.options.wsPath = '/a|b.test'; x.options.wsHost = null } }, 'Trojan-1'],
    [cfg => { const x = cfg.exits[3]; if (x?.protocol === e.ExitProtocol.Hysteria2) x.options.alpn = [] }, 'Hy2-1'],
    [cfg => { const x = cfg.exits[4]; if (x?.protocol === e.ExitProtocol.Tuic) x.options.alpn = ['h2'] }, 'Tuic-1'],
    [cfg => { const x = cfg.exits[5]; if (x?.protocol === e.ExitProtocol.WireGuard) x.options.ip = '10.0.0.3/32' }, 'WG-1'],
    [cfg => { const x = cfg.exits[5]; if (x?.protocol === e.ExitProtocol.WireGuard) x.options.ipv6 = 'fd00::3/128' }, 'WG-1'],
    [cfg => { const x = cfg.exits[5]; if (x?.protocol === e.ExitProtocol.WireGuard) x.options.reserved = [1, 2, 4] }, 'WG-1'],
  ]
  for (const [mutate, expectedName] of mutations) {
    const candidate = baseWithAll()
    candidate.exits.forEach(x => { x.id = 'fresh-' + x.id; x.hasSecret = false })
    mutate(candidate)
    const res = reconcileImportedSnapshot(candidate, active)
    assert.deepEqual(res.exitsNeedingCredentials, [expectedName])
  }
})

void test('validSecretChangesForConfig enforces protocol-specific envelopes and blocks incomplete payloads', () => {
  const cfg = sampleConfig()
  assert.equal(validSecretChangesForConfig(cfg, [{
    ownerKind: 'Exit', ownerId: 'exit-wg-1', action: 'Replace',
    secretPayload: '{"schemaVersion":1,"privateKey":"priv","preSharedKey":"psk"}',
  }]), true)
  assert.equal(validSecretChangesForConfig(cfg, [{
    ownerKind: 'Exit', ownerId: 'exit-vless-2', action: 'Replace',
    secretPayload: '{"schemaVersion":1,"uuid":"11111111-2222-3333-4444-555555555555"}',
  }]), true)
  assert.equal(validSecretChangesForConfig(cfg, [{
    ownerKind: 'Exit', ownerId: 'exit-vless-2', action: 'Replace',
    secretPayload: '{"schemaVersion":1,"password":"wrong-field"}',
  }]), false)
  assert.equal(validSecretChangesForConfig(cfg, [{
    ownerKind: 'Exit', ownerId: 'exit-wg-1', action: 'Replace',
    secretPayload: '{"schemaVersion":1,"privateKey":"priv","password":"extra"}',
  }]), false)
  assert.equal(validSecretChangesForConfig(cfg, [{
    ownerKind: 'Exit', ownerId: 'exit-wg-1', action: 'Replace', secretPayload: '',
  }]), false)
  assert.equal(validSecretChangesForConfig(cfg, [{
    ownerKind: 'ProxyProvider', ownerId: 'prov-1', action: 'Replace', secretPayload: '{"url":"https://sub.example.test/a"}',
  }]), true)
  assert.equal(validSecretChangesForConfig(cfg, [{
    ownerKind: 'ProxyProvider', ownerId: 'prov-1', action: 'Replace', secretPayload: '{"url":"http://insecure.test/a"}',
  }]), false)
  assert.equal(validSecretChangesForConfig(cfg, [{
    ownerKind: 'ProxyProvider', ownerId: 'prov-1', action: 'Replace', secretPayload: '',
  }]), false)
  assert.equal(validSecretChangesForConfig(cfg, [{
    ownerKind: 'ProxyProvider', ownerId: 'missing-prov', action: 'Replace', secretPayload: '{"url":"https://sub.example.test/a"}',
  }]), false)
  const localProviderCfg: ConfigSnapshot = {
    ...cfg,
    proxyProviders: cfg.proxyProviders.map(p => ({ ...p, sourceKind: e.ProviderSourceKind.LocalFile })),
  }
  assert.equal(validSecretChangesForConfig(localProviderCfg, [{
    ownerKind: 'ProxyProvider', ownerId: 'prov-1', action: 'Replace', secretPayload: '{"url":"https://sub.example.test/a"}',
  }]), false)
  const yaml = renderReadableYaml(cfg, [{
    ownerKind: 'Exit', ownerId: 'exit-wg-1', action: 'Replace', secretPayload: '',
  }], 'user').map(l => l.text).join('\n')
  assert.ok(yaml.includes('[incomplete credential — fix or revert before apply]'))
  assert.ok(!yaml.includes('[new credential staged — write-only]'))
})

void test('compound nested no-resolve round-trips and MATCH invariants reject mid-list or duplicate MATCH', () => {
  const nested = 'AND,((IP-CIDR,10.0.0.0/8,no-resolve),(NOT,((GEOIP,PRIVATE,no-resolve)))),DIRECT'
  const parsed = parseRuleLine(nested)
  assert.ok(parsed.ok)
  assert.equal(formatRuleLine(parsed.rule), nested)

  const midMatch = parseRulesBulk('MATCH,DIRECT\nDOMAIN,a.test,Proxy')
  assert.equal(midMatch.ok, false)
  assert.equal(midMatch.line, 1)

  const dupMatch = parseRulesBulk('DOMAIN,a.test,Proxy\nMATCH,DIRECT\nMATCH,Proxy')
  assert.equal(dupMatch.ok, false)
  assert.equal(dupMatch.line, 3)

  const withMidMatch = [
    { target: 'DIRECT', matcher: { kind: e.RuleKind.Domain, value: 'first.test', noResolve: false, conditions: null } },
    { target: 'Proxy', matcher: createMatcher(e.RuleKind.Match) },
    { target: 'DIRECT', matcher: { kind: e.RuleKind.Domain, value: 'stray.test', noResolve: false, conditions: null } },
  ]
  const inserted = insertRuleAboveFallback(withMidMatch, {
    target: 'REJECT', matcher: { kind: e.RuleKind.Domain, value: 'mid.test', noResolve: false, conditions: null },
  }, false)
  assert.deepEqual(inserted.map(formatRuleLine), [
    'DOMAIN,first.test,DIRECT',
    'DOMAIN,mid.test,REJECT',
    'MATCH,Proxy',
    'DOMAIN,stray.test,DIRECT',
  ])
})

void test('smart rule and override parsers handle URL ports, IPv6 brackets, CIDRs, and reject malformed colons', () => {
  const cases: [string, string][] = [
    ['https://example.com:8443/api', 'DOMAIN-SUFFIX,example.com,Proxy'],
    ['10.0.0.1:8080', 'IP-CIDR,10.0.0.1/32,Proxy,no-resolve'],
    ['10.0.0.1/24', 'IP-CIDR,10.0.0.1/24,Proxy,no-resolve'],
    ['https://[fc00::1]:443/', 'IP-CIDR6,fc00::1/128,Proxy,no-resolve'],
    ['[fc00::1]:443', 'IP-CIDR6,fc00::1/128,Proxy,no-resolve'],
    ['fc00::/7', 'IP-CIDR6,fc00::/7,Proxy,no-resolve'],
  ]
  for (const [input, expected] of cases) {
    const parsed = parseSmartRuleInput(input, 'Proxy')
    assert.ok(parsed.ok, `expected ok for ${input}`)
    assert.equal(formatRuleLine(parsed.rule), expected)
    const ov = buildOverrideRuleForInput(input, 'Proxy')
    assert.ok(ov, `expected override ok for ${input}`)
    assert.equal(formatRuleLine(ov), expected)
  }

  for (const bad of ['user:pass@host', 'foo:bar', 'https://user:pass@example.com/', '999.0.0.1:80', '[not-ipv6]:443']) {
    const parsed = parseSmartRuleInput(bad, 'Proxy')
    if (bad === '999.0.0.1:80') {
      // Hostname fallback isn't IP-CIDR6; reject or never emit IP-CIDR6.
      if (parsed.ok) assert.notEqual(parsed.rule.matcher.kind, e.RuleKind.IpCidr6)
      continue
    }
    assert.equal(parsed.ok, false, `expected failure for ${bad}`)
    assert.equal(buildOverrideRuleForInput(bad, 'Proxy'), null, `expected null override for ${bad}`)
  }
})

void test('collectPingableExitNames deduplicates exits and excludes groups and built-ins', () => {
  const allGroupNames = new Set(['ProtonVPN', 'Backup'])
  const candidates = [
    'ProtonVPN', 'HK-WG-01', 'DIRECT', 'direct', 'JP-VLESS-02', 'REJECT', 'reject', 'Backup', 'HK-WG-01',
  ]
  assert.deepEqual(collectPingableExitNames(candidates, allGroupNames), ['HK-WG-01', 'JP-VLESS-02'])
  assert.deepEqual(collectPingableExitNames(['DIRECT', 'REJECT', 'ProtonVPN'], allGroupNames), [])
})

void test('filterLiveGroups matches group headers, member names, and exit endpoints', () => {
  const cfg = sampleConfig()
  const exitsByName = new Map(cfg.exits.map(x => [x.name, x]))
  const groups: ProxyGroupSummaryDto[] = [
    {
      id: 'g-1', name: 'ProtonVPN-SG', selectedProxy: 'HK-WG-01', candidates: ['HK-WG-01', 'JP-VLESS-02'],
      selectionSource: 'Observed', resolvedExit: 'HK-WG-01', resolutionStatus: 'Resolved', kind: 'Fallback',
    },
    {
      id: 'g-2', name: 'Primary', selectedProxy: 'DIRECT', candidates: ['DIRECT', 'JP-VLESS-02'],
      selectionSource: 'Observed', resolvedExit: 'DIRECT', resolutionStatus: 'Resolved', kind: 'Select',
    },
  ]

  const all = filterLiveGroups(groups, '   ', exitsByName)
  assert.deepEqual(all.map(r => [r.group.id, r.candidates, r.matchedByMember]), [
    ['g-1', ['HK-WG-01', 'JP-VLESS-02'], false],
    ['g-2', ['DIRECT', 'JP-VLESS-02'], false],
  ])

  const byHeader = filterLiveGroups(groups, 'fallback', exitsByName)
  assert.deepEqual(byHeader.map(r => [r.group.id, r.candidates, r.matchedByMember]), [
    ['g-1', ['HK-WG-01', 'JP-VLESS-02'], false],
  ])

  const byMember = filterLiveGroups(groups, 'vless', exitsByName)
  assert.deepEqual(byMember.map(r => [r.group.id, r.candidates, r.matchedByMember]), [
    ['g-1', ['JP-VLESS-02'], true],
    ['g-2', ['JP-VLESS-02'], true],
  ])

  const byEndpoint = filterLiveGroups(groups, '203.0.113.10:51820', exitsByName)
  assert.deepEqual(byEndpoint.map(r => [r.group.id, r.candidates, r.matchedByMember]), [
    ['g-1', ['HK-WG-01'], true],
  ])

  assert.deepEqual(filterLiveGroups(groups, 'nonexistent-node', exitsByName), [])
  assert.deepEqual(filterGroupCandidates(['HK-WG-01', 'JP-VLESS-02', 'DIRECT'], 'vless', exitsByName), ['JP-VLESS-02'])
  assert.deepEqual(filterGroupCandidates(['HK-WG-01', 'JP-VLESS-02', 'DIRECT'], '203.0.113.10', exitsByName), ['HK-WG-01'])
  assert.deepEqual(filterGroupCandidates(['HK-WG-01', 'JP-VLESS-02', 'DIRECT'], 'select', exitsByName), [])
})

void test('formatLatencyLabel formats errors and durations consistently', () => {
  assert.equal(formatLatencyLabel('error'), 'failed')
  assert.equal(formatLatencyLabel(42), '42 ms')
})

void test('fresh-install helpers disable engine start without config and keep empty-state copy accurate', () => {
  assert.deepEqual(getEngineStartState({ supervisorReachable: false, enginePhase: 'Stopped', activeRevision: 1 }), {
    canStart: false, reason: 'Supervisor is unreachable',
  })
  assert.deepEqual(getEngineStartState({ supervisorReachable: true, enginePhase: 'Stopped', activeRevision: 0 }), {
    canStart: false, reason: 'Import or build a configuration first',
  })
  assert.deepEqual(getEngineStartState({ supervisorReachable: true, enginePhase: 'Starting', activeRevision: 1 }), {
    canStart: false, reason: 'Engine is Starting',
  })
  assert.deepEqual(getEngineStartState({ supervisorReachable: true, enginePhase: 'Stopped', activeRevision: 1 }), {
    canStart: true,
  })

  assert.deepEqual(getLiveRailEmptyMessages({ hasConfig: false, canReadDetail: true }), {
    groups: 'No configuration applied yet. Build or import Revision 1 to configure proxy groups.',
    yaml: 'No configuration applied yet. Build or import a configuration to preview policy YAML.',
  })
  assert.deepEqual(getLiveRailEmptyMessages({ hasConfig: true, canReadDetail: true }), {
    groups: 'No live proxy groups reported. Start the engine to switch proxies live.',
    yaml: 'The active snapshot is unavailable. Refresh the page.',
  })
  assert.deepEqual(getLiveRailEmptyMessages({ hasConfig: false, canReadDetail: false }), {
    groups: 'No configuration applied yet. Build or import Revision 1 to configure proxy groups.',
    yaml: 'Configuration detail requires Administer.',
  })

  assert.equal(getOverviewTrafficLabel('Tun', 0), 'Tunnel')
  assert.equal(getOverviewTrafficLabel('SystemProxy', 1), 'System proxy')
  assert.equal(getOverviewTrafficLabel(null, 0), 'Not configured')
  assert.equal(getOverviewTrafficLabel(null, 1), 'Traffic mode unavailable')
  assert.equal(getOverviewTrafficLabel(null, undefined), 'Traffic mode unavailable')
})

void test('formatShellArg and formatSelectProxyCommand quote unsafe shell arguments cleanly', () => {
  assert.equal(formatShellArg('Primary-VPN'), 'Primary-VPN')
  assert.equal(formatShellArg('edge.sg-01:443'), 'edge.sg-01:443')
  assert.equal(formatShellArg('Work Group'), "'Work Group'")
  assert.equal(formatShellArg("Bob's Exit"), "'Bob'\\''s Exit'")
  assert.equal(
    formatSelectProxyCommand('Work Group', "Bob's Exit"),
    "switchboard network routing select 'Work Group' 'Bob'\\''s Exit'",
  )
})

void test('buildProxyGroupPanelEntries merges live, draft, modified, removed, stopped, and read-only groups', () => {
  const base = sampleConfig()
  const activeGroup = base.proxyGroups[0]
  assert.ok(activeGroup)
  const fallbackActive = {
    ...activeGroup, id: 'grp-fb', name: 'Auto-Failover', kind: e.ProxyGroupKind.Fallback, proxies: ['HK-WG-01', 'JP-VLESS-02'],
  }
  const removedActive = {
    ...activeGroup, id: 'grp-rm', name: 'Old-Select', kind: e.ProxyGroupKind.Select, proxies: ['HK-WG-01'],
  }
  const activeGroups = [activeGroup, fallbackActive, removedActive]
  const modifiedGroup = { ...activeGroup, proxies: ['JP-VLESS-02', 'HK-WG-01', 'DIRECT'] }
  const draftOnlyGroup = {
    ...activeGroup, id: 'grp-new', name: 'New-Draft', kind: e.ProxyGroupKind.UrlTest, proxies: ['HK-WG-01', 'JP-VLESS-02'],
  }
  const liveGroups: ProxyGroupSummaryDto[] = [
    {
      id: 'live-1', name: 'Proxy', selectedProxy: 'HK-WG-01', candidates: ['HK-WG-01', 'JP-VLESS-02', 'DIRECT'],
      selectionSource: 'Observed', resolvedExit: 'HK-WG-01', resolutionStatus: 'Resolved', kind: 'Select',
    },
    {
      id: 'live-2', name: 'Auto-Failover', selectedProxy: 'HK-WG-01', candidates: ['HK-WG-01', 'JP-VLESS-02'],
      selectionSource: 'Observed', resolvedExit: 'HK-WG-01', resolutionStatus: 'Resolved', kind: 'Fallback',
    },
    {
      id: 'live-3', name: 'Old-Select', selectedProxy: 'HK-WG-01', candidates: ['HK-WG-01'],
      selectionSource: 'Observed', resolvedExit: 'HK-WG-01', resolutionStatus: 'Resolved', kind: 'Select',
    },
  ]

  const merged = buildProxyGroupPanelEntries({
    liveGroups,
    configuredGroups: [modifiedGroup, fallbackActive, draftOnlyGroup],
    activeGroups,
    hasActiveRevision: true,
  })
  assert.deepEqual(
    merged.map(entry => [entry.source, entry.name, entry.kind, entry.switchable, entry.memberCount, entry.draftStatus]),
    [
      ['live', 'Proxy', 'Select', true, 3, 'modified'],
      ['live', 'Auto-Failover', 'Fallback', false, 2, 'clean'],
      ['live', 'Old-Select', 'Select', false, 1, 'removed'],
      ['configured', 'New-Draft', 'UrlTest', false, 2, 'draft-only'],
    ],
  )

  const stopped = buildProxyGroupPanelEntries({
    liveGroups: [],
    configuredGroups: activeGroups,
    activeGroups,
    hasActiveRevision: true,
  })
  assert.deepEqual(
    stopped.map(entry => [entry.source, entry.name, entry.switchable, entry.draftStatus]),
    [
      ['configured', 'Proxy', false, 'stopped'],
      ['configured', 'Auto-Failover', false, 'stopped'],
      ['configured', 'Old-Select', false, 'stopped'],
    ],
  )

  const readOnly = buildProxyGroupPanelEntries({
    liveGroups: liveGroups.slice(0, 1),
    configuredGroups: [],
    activeGroups: null,
    hasActiveRevision: true,
  })
  assert.deepEqual(
    readOnly.map(entry => [entry.source, entry.name, entry.configured, entry.draftStatus]),
    [['live', 'Proxy', null, 'clean']],
  )
})

void test('buildProxyPanelEntries tracks clean, modified, draft, removed, groups, and credential states', () => {
  const base = sampleConfig()
  const activeFirst = base.exits[0]
  const activeSecond = base.exits[1]
  assert.ok(activeFirst && activeSecond)
  const modifiedFirst = { ...activeFirst, port: 51821 }
  const draftHttp = withProtocol({
    id: 'exit-http-3', name: 'Office-HTTP', server: 'http.example.test', port: 8080, udp: false,
    excludeFromAutoProbe: false, hasSecret: false,
  }, e.ExitProtocol.Http)
  const draftSs = withProtocol({
    id: 'exit-ss-4', name: 'New-SS', server: 'ss.example.test', port: 8388, udp: true,
    excludeFromAutoProbe: false, hasSecret: false,
  }, e.ExitProtocol.Shadowsocks)
  const entries = buildProxyPanelEntries({
    configuredExits: [modifiedFirst, draftHttp, draftSs],
    activeExits: [activeFirst, activeSecond],
    proxyGroups: base.proxyGroups,
    secretChanges: [{ ownerKind: 'Exit', ownerId: draftSs.id, action: 'Replace', secretPayload: '{"schemaVersion":1,"password":"pw"}' }],
    hasActiveRevision: true,
  })
  assert.deepEqual(
    entries.map(item => [item.name, item.protocolLabel, item.credentialStatus, item.draftStatus, item.groupNames]),
    [
      ['HK-WG-01', 'WireGuard', 'saved', 'modified', ['Proxy']],
      ['Office-HTTP', 'HTTP', 'optional', 'draft-only', []],
      ['New-SS', 'Shadowsocks', 'staged', 'draft-only', []],
      ['JP-VLESS-02', 'VLESS', 'saved', 'removed', []],
    ],
  )
  const secretEdited = buildProxyPanelEntries({
    configuredExits: [activeFirst],
    activeExits: [activeFirst],
    proxyGroups: base.proxyGroups,
    secretChanges: [{ ownerKind: 'Exit', ownerId: activeFirst.id, action: 'Replace', secretPayload: '{"schemaVersion":1,"privateKey":"k"}' }],
    hasActiveRevision: true,
  })
  const editedEntry = secretEdited[0]
  assert.ok(editedEntry)
  assert.equal(editedEntry.draftStatus, 'modified')
  assert.equal(editedEntry.credentialStatus, 'staged')
})

void test('buildProxyGroupConfigEntries tracks clean, modified, rename, draft-only, and removed groups', () => {
  const base = sampleConfig()
  const activeSelect = base.proxyGroups[0]
  assert.ok(activeSelect)
  const activeAuto = {
    ...activeSelect, id: 'grp-auto', name: 'Auto-Failover', kind: e.ProxyGroupKind.Fallback,
    proxies: ['HK-WG-01', 'JP-VLESS-02'], healthCheckUrl: 'https://www.gstatic.com/generate_204',
  }
  const activeRemoved = { ...activeSelect, id: 'grp-old', name: 'Old-Select', proxies: ['DIRECT'] }
  const renamedSelect = { ...activeSelect, name: 'Primary-VPN' }
  const editedAuto = { ...activeAuto, proxies: ['JP-VLESS-02', 'HK-WG-01'] }
  const draftNew = { ...activeSelect, id: 'grp-new', name: 'Work', proxies: ['HK-WG-01'] }

  const entries = buildProxyGroupConfigEntries({
    configuredGroups: [renamedSelect, editedAuto, draftNew],
    activeGroups: [activeSelect, activeAuto, activeRemoved],
    hasActiveRevision: true,
  })
  assert.deepEqual(
    entries.map(item => [item.name, item.kind, item.draftStatus, item.healthCheckConfigured]),
    [
      ['Primary-VPN', 'Select', 'modified', false],
      ['Auto-Failover', 'Fallback', 'modified', true],
      ['Work', 'Select', 'draft-only', false],
      ['Old-Select', 'Select', 'removed', false],
    ],
  )

  const cleanEntries = buildProxyGroupConfigEntries({
    configuredGroups: [activeSelect],
    activeGroups: [activeSelect],
    hasActiveRevision: true,
  })
  assert.equal(cleanEntries[0]?.draftStatus, 'clean')

  const rev0Entries = buildProxyGroupConfigEntries({
    configuredGroups: [activeSelect],
    activeGroups: null,
    hasActiveRevision: false,
  })
  assert.equal(rev0Entries[0]?.draftStatus, 'draft-only')
})

void test('Global routing helpers format YAML overlays, summaries, and CLI commands', () => {
  const base = sampleConfig()
  const globalCfg: ConfigSnapshot = {
    ...base,
    basic: { ...base.basic, mode: e.RoutingMode.Global, globalTarget: 'Primary' },
  }
  const userLines = renderReadableYaml(globalCfg, [], 'user').map(l => l.text)
  assert.ok(userLines.includes('  global-target: Primary'))
  const effective = renderReadableYaml(globalCfg, [], 'effective')
  const globalOverlay = effective.find(l => l.kind === 'overlay' && l.text.includes('"GLOBAL"'))
  assert.ok(globalOverlay)
  assert.equal(
    summarizeDifferences([{ section: 'general', action: 'Changed', description: 'basic.globalTarget · "A" → "B"' }]),
    'Global target: "A" → "B"',
  )
  assert.equal(formatSelectGlobalCommand('Primary VPN'), "switchboard network routing global select 'Primary VPN'")
})

void test('computeActiveRoutingScope classifies Rule, Direct, and Global paths safely', () => {
  const groups = [
    { name: 'Primary', members: ['Fallback', 'edge-sg'] },
    { name: 'Fallback', members: ['Primary', 'edge-jp'] },
    { name: 'Unused', members: ['edge-us'] },
  ]
  const proxyNames = ['edge-sg', 'edge-jp', 'edge-us']

  const rule = computeActiveRoutingScope({ mode: 'Rule', target: null, groups, proxyNames })
  assert.equal(rule.groupsBypassed, false)
  assert.equal(rule.proxiesBypassed, false)
  assert.equal(rule.rulesBypassed, false)
  assert.equal(rule.activeGroupNames.size, 3)
  assert.equal(rule.activeProxyNames.size, 3)

  const direct = computeActiveRoutingScope({ mode: 'Direct', target: null, groups, proxyNames })
  assert.equal(direct.groupsBypassed, true)
  assert.equal(direct.proxiesBypassed, true)
  assert.equal(direct.rulesBypassed, true)
  assert.equal(direct.activeGroupNames.size, 0)
  assert.equal(direct.activeProxyNames.size, 0)

  const nestedGlobal = computeActiveRoutingScope({ mode: 'Global', target: 'Primary', groups, proxyNames })
  assert.equal(nestedGlobal.targetKind, 'group')
  assert.equal(nestedGlobal.groupsBypassed, false)
  assert.equal(nestedGlobal.proxiesBypassed, false)
  assert.equal(nestedGlobal.rulesBypassed, true)
  assert.deepEqual([...nestedGlobal.activeGroupNames].sort(), ['Fallback', 'Primary'])
  assert.deepEqual([...nestedGlobal.activeProxyNames].sort(), ['edge-jp', 'edge-sg'])

  const directProxy = computeActiveRoutingScope({ mode: 'Global', target: 'edge-jp', groups, proxyNames })
  assert.equal(directProxy.targetKind, 'proxy')
  assert.equal(directProxy.groupsBypassed, true)
  assert.equal(directProxy.proxiesBypassed, false)
  assert.equal(directProxy.rulesBypassed, true)
  assert.deepEqual([...directProxy.activeGroupNames], [])
  assert.deepEqual([...directProxy.activeProxyNames], ['edge-jp'])

  const unsetGlobal = computeActiveRoutingScope({ mode: 'Global', target: null, groups, proxyNames })
  assert.equal(unsetGlobal.targetKind, null)
  assert.equal(unsetGlobal.groupsBypassed, false)
  assert.equal(unsetGlobal.proxiesBypassed, false)
  assert.equal(unsetGlobal.rulesBypassed, true)

  const legacyDirect = computeActiveRoutingScope({ mode: 'Global', target: 'DIRECT', groups, proxyNames })
  assert.equal(legacyDirect.targetKind, 'other')
  assert.equal(legacyDirect.groupsBypassed, true)
  assert.equal(legacyDirect.proxiesBypassed, true)
  assert.equal(legacyDirect.rulesBypassed, true)
})
