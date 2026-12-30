import assert from 'node:assert/strict'
import { test } from 'node:test'
import { canonicalEnums as e, type MaterializedAssetDto } from '../api.ts'
import { parseSnapshot } from './configEditorSchema.ts'
import {
  createDefaultStarterExit, createStarterSnapshot, detectMissingAssets, safeCliImportFilename, starterSummary,
} from './starterConfig.ts'

void test('starter snapshots for all presets and capture modes pass strict public snapshot schema', () => {
  const exit = createDefaultStarterExit(e.ExitProtocol.Shadowsocks)
  exit.server = 'edge.example.test'

  const proxyAll = createStarterSnapshot({ preset: 'proxy-all', trafficChoice: 'tun-guard', firstExit: exit })
  assert.ok(parseSnapshot(JSON.stringify(proxyAll)))
  assert.equal(proxyAll.traffic.mode, e.TrafficMode.Tun)
  assert.equal(proxyAll.traffic.guardMode, e.GuardMode.GuardTunnel)
  assert.equal(proxyAll.tunnel.enable, true)
  assert.equal(proxyAll.dns.listen, '127.0.0.1:53')
  assert.equal(proxyAll.exits.length, 1)
  assert.equal(proxyAll.proxyGroups.length, 1)
  assert.deepEqual(proxyAll.proxyGroups[0]?.proxies, ['primary-proxy', 'DIRECT'])
  assert.equal(proxyAll.rules.length, 4)
  assert.equal(proxyAll.rules.at(-1)?.matcher.kind, e.RuleKind.Match)
  assert.equal(proxyAll.rules.at(-1)?.target, 'Proxy')

  const directDefault = createStarterSnapshot({ preset: 'direct-default', trafficChoice: 'system-proxy', firstExit: exit })
  assert.ok(parseSnapshot(JSON.stringify(directDefault)))
  assert.equal(directDefault.traffic.mode, e.TrafficMode.SystemProxy)
  assert.equal(directDefault.traffic.guardMode, e.GuardMode.Off)
  assert.equal(directDefault.tunnel.enable, false)
  assert.equal(directDefault.rules.length, 1)
  assert.equal(directDefault.rules[0]?.target, 'DIRECT')

  const directOnly = createStarterSnapshot({ preset: 'direct-only', trafficChoice: 'tun-guard', firstExit: exit })
  assert.ok(parseSnapshot(JSON.stringify(directOnly)))
  assert.equal(directOnly.exits.length, 0)
  assert.equal(directOnly.proxyGroups.length, 0)
  assert.equal(directOnly.rules.length, 1)
  assert.equal(directOnly.rules[0]?.target, 'DIRECT')
})

void test('detectMissingAssets finds nested GeoIp, GeoSite, and unmaterialized providers', () => {
  const base = createStarterSnapshot({ preset: 'direct-only', trafficChoice: 'tun-guard' })
  const withGeo = {
    ...base,
    basic: { ...base.basic, geodataMode: false },
    rules: [
      {
        target: 'DIRECT',
        matcher: {
          kind: e.RuleKind.And,
          value: null,
          noResolve: false,
          conditions: [
            { kind: e.RuleKind.GeoIp, value: 'US', noResolve: true, conditions: null },
            { kind: e.RuleKind.GeoSite, value: 'apple', noResolve: false, conditions: null },
          ],
        },
      },
      ...base.rules,
    ],
    proxyProviders: [{
      id: 'p1', name: 'corp-nodes', hasSecret: false, sourceKind: e.ProviderSourceKind.LocalFile,
      localFilePath: null, refreshIntervalSeconds: null, healthCheckUrl: null, healthCheckIntervalSeconds: null, healthCheckLazy: false,
    }],
    ruleProviders: [{
      id: 'r1', name: 'ad-block', hasSecret: false, sourceKind: e.ProviderSourceKind.LocalFile,
      localFilePath: null, refreshIntervalSeconds: null, behavior: e.RuleSetBehavior.Domain, format: e.RuleSetFormat.Structured,
    }],
  }

  const missingAll = detectMissingAssets({
    snapshot: withGeo,
    installedGeodata: [],
    installedProxyProviders: [],
    installedRuleProviders: [],
  })
  assert.deepEqual(missingAll.missingGeodata, ['CountryMmdb', 'GeoSite'])
  assert.deepEqual(missingAll.missingProxyProviders, ['corp-nodes'])
  assert.deepEqual(missingAll.missingRuleProviders, ['ad-block'])

  const asset = (assetKind: MaterializedAssetDto['assetKind'], name: string): MaterializedAssetDto => ({
    assetKind, name, sha256Hex: '0'.repeat(64), sizeBytes: 10, sourcePinnedVersion: null, promotedAtUtc: '2026-12-29T00:00:00Z',
  })
  const installed = detectMissingAssets({
    snapshot: { ...withGeo, basic: { ...withGeo.basic, geodataMode: true } },
    installedGeodata: [asset('Geodata', 'geoip.dat'), asset('Geodata', 'geosite.dat')],
    installedProxyProviders: [asset('ProxyProvider', 'corp-nodes')],
    installedRuleProviders: [asset('RuleProvider', 'ad-block')],
  })
  assert.deepEqual(installed, { missingGeodata: [], missingProxyProviders: [], missingRuleProviders: [] })
})

void test('safeCliImportFilename sanitizes paths and shell characters', () => {
  assert.equal(safeCliImportFilename('my-config_1.yaml'), 'my-config_1.yaml')
  assert.equal(safeCliImportFilename('/Users/me/work/clash.yml'), 'clash.yml')
  assert.equal(safeCliImportFilename('bad; rm -rf /.yaml'), 'config.yaml')
  assert.equal(safeCliImportFilename('..'), 'config.yaml')
  assert.equal(safeCliImportFilename(''), 'config.yaml')
  assert.equal(safeCliImportFilename(null), 'config.yaml')
})

void test('starterSummary describes each preset concisely', () => {
  assert.match(starterSummary('proxy-all', 'tun-guard', 'jp-1').rules, /MATCH → Proxy/)
  assert.match(starterSummary('direct-default', 'system-proxy', 'jp-1').traffic, /System proxy/)
  assert.match(starterSummary('direct-only', 'tun-guard', '').routing, /0 proxies/)
})
