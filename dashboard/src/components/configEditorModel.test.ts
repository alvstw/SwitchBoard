import { draftPaths } from './routingMapModel.ts'
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { canonicalEnums as e, type ConfigSnapshot, type SecretChangeDto } from '../api.ts'
import {
  addCondition, changeFor, cloneSnapshot, computeConfigDiff, createClientRequestKey, createItemId, createMatcher,
  describeMatcher, move, retainChanges, setSecretChange, updateMatcher, updateSection, validPayload,
} from './configEditorModel.ts'
import { parseSnapshot, withProtocol } from './configEditorSchema.ts'

function sample(): ConfigSnapshot {
  const provider = { id: 'provider', name: 'Examples', sourceKind: e.ProviderSourceKind.Remote,
    localFilePath: null, refreshIntervalSeconds: null, hasSecret: true }
  return {
    configId: createItemId(), schemaVersion: 1,
    traffic: { mode: e.TrafficMode.SystemProxy, guardMode: e.GuardMode.Off, guardFaultPolicy: e.GuardFaultPolicy.HoldUntilUnseal,
      guardFaultReleaseTimeout: '00:01:00', blockIpv6WhenEngineIpv6Disabled: true, systemProxyBypassHosts: ['localhost'] },
    basic: { proxyPort: 8181, httpPort: null, socksPort: null, allowLan: false, bindAddress: '127.0.0.1',
      interfaceName: null, mode: e.RoutingMode.Rule, ipv6: false, logLevel: e.EngineLogLevel.Warning,
      unifiedDelay: true, tcpConcurrent: false, keepAliveIntervalSeconds: 60, geodataMode: false },
    profile: { storeSelected: false, storeSyntheticIpMap: false },
    tunnel: { enable: false, stack: e.TunnelStack.System, autoRoute: false, autoRedirect: false, autoDetectInterface: false,
      strictRoute: false, mtu: 1400, dnsHijack: [], routeAddresses: [], routeExcludeAddresses: [], endpointIndependentNat: false },
    dns: { enable: false, listen: '127.0.0.1:53', ipv6: false, resolutionMode: e.DnsResolutionMode.MappedHost,
      syntheticIpPool: '198.18.0.0/16', syntheticIpBypassPatterns: [], defaultNameservers: [], proxyServerNameservers: [],
      nameservers: [], fallback: [], fallbackFilter: { geoIp: false, geoIpCode: 'US', geoSite: [], ipCidr: [], domain: [] } },
    exits: Object.values(e.ExitProtocol).map(protocol => withProtocol({ id: String(protocol), name: 'Exit ' + String(protocol),
      server: 'example.test', port: 443, udp: true, hasSecret: true, excludeFromAutoProbe: false }, protocol)),
    sniffer: { enable: false, forceDnsMapping: false, parsePureIp: true, overrideDestination: false,
      protocols: [{ protocol: e.SniffProtocol.Tls, ports: ['443'], overrideDestination: null }], skipDomains: [], forceDomains: [] },
    proxyGroups: [{ id: 'g', name: 'Main', kind: e.ProxyGroupKind.Select, proxies: ['Exit 1'], useProviders: [],
      healthCheckUrl: null, healthCheckIntervalSeconds: null, healthCheckTimeoutMs: null, lazy: false, loadBalanceStrategy: null }],
    proxyProviders: [{ ...provider, healthCheckUrl: null, healthCheckIntervalSeconds: null, healthCheckLazy: false }],
    ruleProviders: [{ ...provider, behavior: e.RuleSetBehavior.Domain, format: e.RuleSetFormat.Structured }],
    rules: [{ target: 'Main', matcher: createMatcher(e.RuleKind.And) }, { target: 'DIRECT', matcher: createMatcher(e.RuleKind.Match) }],
  }
}

void test('all nine option shapes and numeric enums round-trip as a public snapshot', () => {
  const config = sample()
  const json = JSON.stringify(config)
  assert.deepEqual(parseSnapshot(json), config)
  assert.equal(JSON.stringify(parseSnapshot(json)), json)
  assert.equal(config.exits.length, 9)
  assert.equal(config.exits[0]?.hasSecret, true)
  assert.equal(config.rules[0]?.matcher.kind, 13)
  assert.equal(config.sniffer.protocols[0]?.overrideDestination, null)
})

void test('unsupported and private shapes are refused before display or export', () => {
  const config = sample()
  const exit = config.exits[0]
  assert.ok(exit)
  for (const bad of [{ ...exit, secretId: 'private' }, { ...exit, options: { ...exit.options, password: 'test' } },
    { ...exit, protocol: 'Shadowsocks' }, { ...exit, hasSecret: 1 }, { ...exit, options: null }]) {
    assert.equal(parseSnapshot(JSON.stringify({ ...config, exits: [bad] })), null)
  }
  assert.equal(parseSnapshot(JSON.stringify({ ...config, schemaVersion: 2 })), null)
  assert.equal(parseSnapshot('{'), null)
})

void test('owner kind and identity isolate replacements and remove stale payloads', () => {
  const change: SecretChangeDto = { ownerKind: 'ProxyProvider', ownerId: 'provider', action: 'Replace', secretPayload: '{"test":1}' }
  const first = setSecretChange([], change)
  const second = setSecretChange(first, { ...change, ownerKind: 'RuleProvider' })
  const third = setSecretChange(second, { ...change, action: 'Remove' })
  assert.equal(third.length, 2)
  assert.equal(changeFor(third, 'RuleProvider', 'provider')?.secretPayload, change.secretPayload)
  assert.equal(changeFor(third, 'ProxyProvider', 'provider')?.secretPayload, undefined)
  assert.equal(setSecretChange(first, { ...change, action: 'Keep' }).length, 0)
  assert.deepEqual(retainChanges({ ...sample(), ruleProviders: [] }, second), first)
  assert.ok(validPayload(change))
  assert.ok(!validPayload({ ...change, secretPayload: '[]' }))
  assert.ok(!validPayload({ ...change, secretPayload: 'bad JSON' }))
  assert.ok(!validPayload({ ...change, secretPayload: JSON.stringify({ test: 'ü'.repeat(8200) }) }))
  assert.ok(validPayload({ ownerKind: 'Exit', ownerId: '1', action: 'Replace', secretPayload: '{"schemaVersion":1,"privateKey":"k","preSharedKey":"p"}' }))
  assert.ok(!validPayload({ ownerKind: 'Exit', ownerId: '1', action: 'Replace', secretPayload: '{"privateKey":"k"}' }))
  assert.ok(!validPayload({ ownerKind: 'Exit', ownerId: '1', action: 'Replace', secretPayload: '{"schemaVersion":2,"privateKey":"k"}' }))
})

void test('compound edits are immutable, retain arity and only change the addressed predicate', () => {
  const root = createMatcher(e.RuleKind.And)
  const or = addCondition(createMatcher(e.RuleKind.Or))
  const not = createMatcher(e.RuleKind.Not)
  let next = updateMatcher(root, [0], or)
  next = updateMatcher(next, [0, 1], not)
  next = updateMatcher(next, [0, 1, 0], { ...createMatcher(e.RuleKind.GeoIp), value: 'US', noResolve: true })
  next = updateMatcher(next, [0, 0], null)
  assert.equal(describeMatcher(next), 'And(Or(Not(GeoIp US NoResolve), Domain), Domain)')
  assert.equal(describeMatcher(root), 'And(Domain, Domain)')
  assert.equal(updateMatcher(not, [0], null), not)
  assert.equal(addCondition(not), not)
  assert.equal(updateMatcher(root, [1], null), root)
})

void test('priority moves preserve every rule and the diff separates secret actions from public values', () => {
  const base = sample()
  const draft = cloneSnapshot(base)
  draft.basic.proxyPort = 8080
  draft.dns.syntheticIpBypassPatterns.push('example.test')
  draft.proxyGroups[0]?.proxies.push('Exit 2')
  draft.ruleProviders = []
  draft.exits.push(withProtocol({ id: 'new', name: 'New', server: 'other.test', port: 80, udp: false,
    excludeFromAutoProbe: false, hasSecret: false }, e.ExitProtocol.Http))
  const moved = updateSection(draft, 'rules', move(draft.rules, 0, 1))
  assert.equal(moved.rules[0]?.target, 'DIRECT')
  assert.equal(base.rules[0]?.target, 'Main')
  assert.equal(move(base.rules, 0, -1), base.rules)
  assert.deepEqual(computeConfigDiff(base, cloneSnapshot(base), []), [])
  const diff = computeConfigDiff(base, moved, [{ ownerKind: 'Exit', ownerId: '1', action: 'Replace', secretPayload: '{"schemaVersion":1,"password":"hidden"}' }])
  assert.deepEqual(diff.map(d => d.section), ['listeners', 'fakeIp', 'exits', 'proxyGroups', 'ruleProviders', 'rules', 'rules', 'exits'])
  assert.deepEqual(diff.map(d => d.action), ['Changed', 'Changed', 'Added', 'Changed', 'Removed', 'Moved', 'Moved', 'Changed'])
  assert.match(JSON.stringify(diff), /Replace credential/)
  assert.doesNotMatch(JSON.stringify(diff), /hidden|secretPayload/)
})

void test('canonical item IDs use UUIDv7 while each submission has a new random request key', () => {
  assert.match(createItemId(), /^[\da-f]{8}-[\da-f]{4}-7[\da-f]{3}-[89ab][\da-f]{3}-[\da-f]{12}$/)
  assert.notEqual(createClientRequestKey(), createClientRequestKey())
})

void test('draft routing only infers a single static member and refuses ambiguous names', () => {
  const config = sample()
  const group = config.proxyGroups[0]
  assert.ok(group)
  const map = draftPaths(config, 4)
  assert.equal(map?.groups[0]?.selectionSource, 'Inferred')
  assert.equal(map.destinations[0]?.referringRuleCount, 1)
  group.useProviders.push('Examples')
  assert.equal(draftPaths(config, 4)?.groups[0]?.selectedRef, null)
  group.name = 'Exit 1'
  assert.equal(draftPaths(config, 4), null)
})

void test('parseSnapshot preserves legacy basic without globalTarget and rejects extra keys', () => {
  const legacy = sample()
  const rawLegacy = JSON.stringify(legacy)
  const parsedLegacy = parseSnapshot(rawLegacy)
  assert.ok(parsedLegacy)
  assert.equal(parsedLegacy.basic.globalTarget, undefined)
  assert.equal(JSON.stringify(parsedLegacy), rawLegacy)
  assert.deepEqual(computeConfigDiff(legacy, parsedLegacy, []), [])

  const withTarget = { ...legacy, basic: { ...legacy.basic, mode: e.RoutingMode.Global, globalTarget: 'Main' } }
  const parsedTarget = parseSnapshot(JSON.stringify(withTarget))
  assert.ok(parsedTarget)
  assert.equal(parsedTarget.basic.globalTarget, 'Main')
  assert.deepEqual(
    computeConfigDiff(parsedLegacy, parsedTarget, []).map(d => d.description),
    ['basic.mode · Rule → Global', 'basic.globalTarget · null → "Main"'],
  )
  assert.deepEqual(
    computeConfigDiff(parsedTarget, parsedLegacy, []).map(d => d.description),
    ['basic.mode · Global → Rule', 'basic.globalTarget · "Main" → null'],
  )

  const extra = { ...legacy, basic: { ...legacy.basic, unexpected: 'x' } }
  assert.equal(parseSnapshot(JSON.stringify(extra)), null)

  const draftGlobal = draftPaths(withTarget, 5)
  assert.ok(draftGlobal?.globalRouting)
  assert.equal(draftGlobal.routingMode, 'Global')
  assert.equal(draftGlobal.globalRouting.configuredTarget, 'Main')
  assert.equal(draftGlobal.globalRouting.resolvedExit, 'Exit 1')
})
