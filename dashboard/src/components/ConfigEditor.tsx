import { useMemo, useState, type ReactNode } from 'react'
import {
  canonicalEnums as e, type ApiResult, type ApplyConfigRequest, type ConfigSnapshot, type ExitFields,
  type MatcherFields, type NetworkConfigSummaryDto, type SecretChangeDto, type SecretOwnerKind,
  type ValidationResponse,
} from '../api.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { hasCapability } from '../lib/permissions.ts'
import { Badge } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { Card } from '../ui/Card.tsx'
import { CliHint } from '../ui/CliHint.tsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.tsx'
import { Dialog } from '../ui/Dialog.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import {
  addCondition, changeFor, cloneSnapshot, computeConfigDiff, createClientRequestKey, createItemId, createMatcher,
  describeMatcher, enumLabel, move, retainChanges, sectionKeys, sections, setSecretChange, updateMatcher,
  updateSection, validPayload, type Difference, type Section,
} from './configEditorModel.ts'
import { limits, maxDepth, parseSnapshot, withProtocol } from './configEditorSchema.ts'
import { RoutingMap } from './RoutingMap.tsx'
import { draftPaths } from './routingMapModel.ts'

const grid = 'grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3'
const box = 'min-w-0 space-y-3 rounded-xl border border-line bg-raised p-4'
const field = 'flex min-w-0 flex-col gap-1 text-sm'
const listenerFields = ['proxyPort', 'httpPort', 'socksPort', 'allowLan', 'bindAddress', 'interfaceName']
const fakeFields = ['syntheticIpPool', 'syntheticIpBypassPatterns']
const names: Record<string, string> = {
  proxyPort: 'Proxy port (0 disables)', httpPort: 'HTTP port', socksPort: 'SOCKS port', allowLan: 'Allow LAN access',
  guardFaultReleaseTimeout: 'Fault release timeout (s)', ipv6: 'IPv6', blockIpv6WhenEngineIpv6Disabled: 'Block IPv6 when Engine IPv6 is off',
  tcpConcurrent: 'Concurrent TCP', dnsHijack: 'DNS interception', mtu: 'MTU', endpointIndependentNat: 'Endpoint-independent NAT',
  geoIp: 'Geographic IP filter', geoIpCode: 'Country code', ipCidr: 'IP prefixes', syntheticIpPool: 'Synthetic IP pool',
  syntheticIpBypassPatterns: 'Bypass patterns', defaultNameservers: 'Bootstrap resolver IPs', proxyServerNameservers: 'Proxy server resolvers',
  nameservers: 'Resolvers', fallback: 'Fallback resolvers', healthCheckUrl: 'Health check URL', healthCheckIntervalSeconds: 'Check interval (s)',
  healthCheckTimeoutMs: 'Check timeout (ms)', refreshIntervalSeconds: 'Refresh interval (s)', keepAliveIntervalSeconds: 'Keep-alive interval (s)',
  sni: 'SNI', alpn: 'ALPN', tls: 'TLS', udp: 'UDP', ip: 'IP address', wsPath: 'WebSocket path', wsHost: 'WebSocket host',
  skipCertVerify: 'Skip certificate verification', grpcServiceName: 'gRPC service name', alterId: 'Alter ID',
  reduceRtt: 'Reduce RTT', udpRelayMode: 'UDP relay mode', obfs: 'Obfuscation', publicKey: 'Public key',
  server: 'Server host', parsePureIp: 'Parse plain IP', forceDnsMapping: 'Force DNS mapping',
  persistentKeepalive: 'Persistent keepalive (s)', remoteDnsResolve: 'Remote DNS resolution',
  dns: 'Tunnel DNS servers', allowedIps: 'Allowed CIDRs',
}
function title(key: string) {
  return names[key] ?? key.charAt(0).toUpperCase() + key.slice(1).replace(/[A-Z]/g, c => ' ' + c.toLowerCase())
}

type Choices = Record<string, number>
function Choice<N extends number>({ label, values, value, change, exclude = [] }: {
  label: string; values: Record<string, N>; value: N; change: (value: N) => void; exclude?: number[]
}) {
  return <label className={field}>{label}
    <select value={value} onChange={event => {
      const next = Object.values(values).find(v => v === Number(event.target.value))
      if (next !== undefined) change(next)
    }}>
      {Object.entries(values).filter(([, n]) => !exclude.includes(n)).map(([key, n]) =>
        <option key={key} value={n}>{key === 'Tun' ? 'Tunnel' : key === 'SystemProxy' ? 'System proxy' : key}</option>)}
    </select>
  </label>
}

function Order({ index, length, change, remove }: {
  index: number; length: number; change: (to: number) => void; remove?: () => void
}) {
  return <div className="actions">
    <Button aria-label="Move up" disabled={index === 0} onClick={() => { change(index - 1) }}>↑</Button>
    <Button aria-label="Move down" disabled={index === length - 1} onClick={() => { change(index + 1) }}>↓</Button>
    {remove && <Button variant="ghost" onClick={remove}>Remove</Button>}
  </div>
}

function Ordered({ label, rows, change, choices }: {
  label: string; rows: string[]; change: (rows: string[]) => void; choices?: string[]
}) {
  return <fieldset className="col-span-full min-w-0 space-y-2">
    <legend className="mb-2 text-sm">{label} · {rows.length}</legend>
    {rows.map((row, i) => <div className="actions" key={i}>
      <input className="min-w-0 grow" aria-label={label + ' ' + String(i + 1)} value={row}
        onChange={ev => { change(rows.with(i, ev.target.value)) }} />
      <Order index={i} length={rows.length} change={to => { change(move(rows, i, to)) }} remove={() => { change(rows.toSpliced(i, 1)) }} />
    </div>)}
    {choices ? <select aria-label={'Add ' + label} value="" onChange={ev => { change([...rows, ev.target.value]) }}>
      <option value="">Add {label}</option>
      {choices.filter(Boolean).map((name, i) => <option key={i} disabled={rows.includes(name)}>{name}</option>)}
    </select> : <Button onClick={() => { change([...rows, '']) }}>+ Add row</Button>}
  </fieldset>
}

const numeric = new Set(['httpPort', 'socksPort', 'refreshIntervalSeconds', 'healthCheckIntervalSeconds', 'healthCheckTimeoutMs', 'mtu', 'persistentKeepalive'])
const bounds: Record<string, [number, number]> = {
  proxyPort: [0, 65535], httpPort: [1, 65535], socksPort: [1, 65535], port: [1, 65535],
  healthCheckTimeoutMs: [500, 30000], mtu: [1280, 9000], persistentKeepalive: [1, 65535],
}

function Fields<T extends object>({ value, change, enums = {}, omit = [], only }: {
  value: T; change: (value: T) => void; enums?: Record<string, Choices>; omit?: string[]; only?: string[]
}) {
  const entries = Object.entries(value) as [string, unknown][]
  return <div className={grid}>{entries.map(([key, item]) => {
    if (['id', 'hasSecret'].includes(key) || omit.includes(key) || (only && !only.includes(key))) return null
    const set = (next: unknown) => { change({ ...value, [key]: next }) }
    const label = title(key)
    const choices = enums[key]
    if (choices && typeof item === 'number') return <Choice key={key} values={choices} label={label} value={item} change={set} />
    if (typeof item === 'boolean') return <label className="actions py-2" key={key}>
      <input type="checkbox" checked={item} onChange={ev => { set(ev.target.checked) }} />{label}</label>
    if (Array.isArray(item)) {
      if (key === 'reserved') {
        const bytes = item as number[]
        return <div key={key} className="actions">Reserved bytes
          {bytes.map((byte, i) => <input aria-label={'Byte ' + String(i + 1)} key={i} className="w-20" type="number"
            min={0} max={255} value={byte} onChange={ev => { set(bytes.with(i, Number(ev.target.value))) }} />)}
          <Button onClick={() => { set(bytes.length ? [] : [0, 0, 0]) }}>{bytes.length ? 'Clear bytes' : 'Set bytes'}</Button>
        </div>
      }
      return <Ordered key={key} label={label} rows={item as string[]} change={set} />
    }
    if (key === 'guardFaultReleaseTimeout' && typeof item === 'string') {
      const seconds = item.split(':').reduce((sum, part) => sum * 60 + Number(part), 0)
      return <label key={key} className={field}>{label}
        <input type="number" min={5} max={3600} value={seconds} onChange={ev => {
          const s = Math.trunc(Number(ev.target.value))
          set([Math.floor(s / 3600), Math.floor(s / 60) % 60, s % 60].map(n => String(n).padStart(2, '0')).join(':'))
        }} />
      </label>
    }
    if (typeof item === 'number' || numeric.has(key)) {
      const [min, max] = bounds[key] ?? [0, 2147483647]
      return <label key={key} className={field}>{label}
        <input type="number" min={min} max={max} placeholder="Unset" value={typeof item === 'number' ? item : ''}
          onChange={ev => { set(!ev.target.value && numeric.has(key) ? null : Number(ev.target.value)) }} />
      </label>
    }
    if (typeof item !== 'string' && item !== null) return null
    const required = ['name', 'server', 'listen', 'bindAddress', 'geoIpCode', 'syntheticIpPool', 'cipher', 'ip', 'publicKey'].includes(key)
    return <label key={key} className={field}>{label}
      <input value={item ?? ''} placeholder={required ? 'Required' : 'Unset'} autoComplete="off"
        onChange={ev => { set(ev.target.value || (required ? '' : null)) }} />
    </label>
  })}</div>
}

function Predicate({ root, node, path, change }: {
  root: MatcherFields; node: MatcherFields; path: number[]; change: (matcher: MatcherFields) => void
}) {
  const set = (m: MatcherFields | null) => { change(updateMatcher(root, path, m)) }
  const k = e.RuleKind
  const children = node.conditions
  const noResolve = node.kind === k.IpCidr || node.kind === k.IpCidr6 || node.kind === k.GeoIp
  return <div className="space-y-2 border-l border-edge pl-3">
    <div className="actions">
      <Choice values={k} value={node.kind} label="Condition" change={kind => { set(createMatcher(kind)) }}
        exclude={[...(path.length ? [k.Match] : []), ...(path.length >= maxDepth ? [k.And, k.Or, k.Not] : [])]} />
      {!children && node.kind !== k.Match && <label className={field}>Value
        <input value={node.value ?? ''} onChange={ev => { set({ ...node, value: ev.target.value }) }} /></label>}
      {noResolve && <label className="actions"><input type="checkbox" checked={node.noResolve}
        onChange={ev => { set({ ...node, noResolve: ev.target.checked }) }} />NoResolve</label>}
    </div>
    {children?.map((child, i) => <div className="space-y-2" key={i}>
      <Predicate root={root} node={child} path={[...path, i]} change={change} />
      {children.length > 2 && <Button variant="ghost" onClick={() => { change(updateMatcher(root, [...path, i], null)) }}>Remove condition</Button>}
    </div>)}
    {children && node.kind !== k.Not && <Button onClick={() => { set(addCondition(node)) }}>Add condition</Button>}
  </div>
}

function Credential({ kind, item, optional, changes, change }: {
  kind: SecretOwnerKind; item: { id: string; hasSecret?: boolean }; optional: boolean
  changes: SecretChangeDto[]; change: (changes: SecretChangeDto[]) => void
}) {
  const entry = changeFor(changes, kind, item.id)
  const action = entry?.action ?? 'Keep'
  function set(next: SecretChangeDto['action'], secretPayload = '') {
    change(setSecretChange(changes, { ownerId: item.id, ownerKind: kind, action: next, secretPayload }))
  }
  return <div className="space-y-2 border-t border-line pt-3">
    <div className="actions">
      <Badge>{item.hasSecret ? 'Has saved credential' : 'No saved credential'}</Badge>
      <select aria-label="Credential action" value={action} onChange={ev => {
        const next = ev.target.value
        if (next === 'Keep' || next === 'Remove' || next === 'Replace') set(next)
      }}>
        <option value="Keep">Keep</option><option value="Replace">Replace credential JSON</option>
        {optional && <option value="Remove">Remove credential</option>}
      </select>
    </div>
    {kind !== 'Exit' && <p>Remote provider URLs belong in the private credential.</p>}
    {kind === 'Exit' && action === 'Replace' && <p>Use version 1 JSON: <code>{`{"schemaVersion":1,"password":"..."}`}</code>, <code>{`{"schemaVersion":1,"uuid":"..."}`}</code>, or WireGuard <code>{`{"schemaVersion":1,"privateKey":"...","preSharedKey":"..."}`}</code>.</p>}
    {action === 'Replace' && <label className={field}>New credential JSON · write only
      <input type="password" autoComplete="new-password" spellCheck={false} maxLength={16384}
        value={entry?.secretPayload ?? ''} onChange={ev => { set('Replace', ev.target.value) }} />
    </label>}
    {entry && !validPayload(entry) && <p className="text-warn">{kind === 'Exit' ? 'Enter a version 1 credential JSON object (schemaVersion: 1) of at most 16,384 bytes.' : 'Enter a JSON object of at most 16,384 bytes.'}</p>}
  </div>
}

function EditExit({ exit, change }: { exit: ExitFields; change: (value: ExitFields) => void }) {
  return <>
    <Fields value={exit} change={change} omit={['options', 'protocol']} />
    <Choice values={e.ExitProtocol} value={exit.protocol} label="Protocol" change={protocol => { change(withProtocol(exit, protocol)) }} />
    <p>Changing protocol resets the options below. Check that the credential fits the new protocol.</p>
    <Fields key={exit.protocol} value={exit.options} change={options => { change({ ...exit, options } as ExitFields) }} />
  </>
}

function Collection<T>({ rows, limit, noun, describe, create, change, children, sortable = false }: {
  rows: T[]; limit: number; noun: string; describe: (row: T) => string; create: () => T; change: (rows: T[]) => void
  children: (item: T, change: (item: T) => void) => ReactNode; sortable?: boolean
}) {
  const [index, select] = useState(0)
  const [query, filter] = useState('')
  const selected = rows[index]
  const matches = rows.map((item, i) => ({ i, name: describe(item) })).filter(row => row.name.toLowerCase().includes(query.toLowerCase()))
  function moveTo(to: number) {
    if (to < 0 || to >= rows.length || !Number.isInteger(to)) return
    change(move(rows, index, to))
    select(to)
  }
  return <div className="space-y-3">
    <div className="between">
      <input type="search" aria-label={'Find ' + noun} value={query} placeholder={'Find ' + noun}
        onChange={ev => { filter(ev.target.value) }} />
      <small>{matches.length} shown · {rows.length} of {limit}</small>
      <Button disabled={rows.length >= limit} onClick={() => { change([...rows, create()]); filter(''); select(rows.length) }}>+ Add {noun}</Button>
    </div>
    <div className="grid min-w-0 gap-3 lg:grid-cols-[minmax(14rem,1fr)_minmax(0,3fr)]">
      <div className="max-h-56 space-y-1 overflow-auto lg:max-h-[60vh]">
        {matches.map(({ i, name }) => <Button key={i} data-list-item className="w-full justify-start text-left"
          variant={index === i ? 'primary' : 'ghost'} aria-pressed={index === i} onClick={() => { select(i) }}>
          {i + 1} · {name || 'Untitled'}
        </Button>)}
      </div>
      {selected !== undefined && <div className={box}>
        <div className="between">
          <h3>{noun} {index + 1}</h3>
          {sortable && <>
            <Order index={index} length={rows.length} change={moveTo} />
            <label>Move to priority <input className="w-24" type="number" min={1} max={rows.length} key={index} defaultValue={index + 1}
              onBlur={ev => { moveTo(Number(ev.target.value) - 1) }}
              onKeyDown={ev => { if (ev.key === 'Enter') ev.currentTarget.blur() }} /></label>
          </>}
          <Button variant="danger" onClick={() => { change(rows.toSpliced(index, 1)); select(Math.max(0, index - 1)) }}>Remove {noun}</Button>
        </div>
        {children(selected, next => { change(rows.with(index, next)) })}
      </div>}
    </div>
  </div>
}

function Dependencies({ config, name }: { config: ConfigSnapshot; name: string }) {
  if (!name) return null
  const refs = [
    ...config.rules.flatMap((r, i) => r.target === name ? ['Rule ' + String(i + 1)] : []),
    ...config.proxyGroups.filter(g => g.proxies.includes(name)).map(g => g.name),
    ...[...config.dns.nameservers, ...config.dns.fallback].filter(resolver => resolver.endsWith('#' + name)),
  ]
  return refs.length ? <p className="text-warn">Review before renaming or removing · {refs.join(', ')}</p> : null
}

function SectionFields({ section, value: c, changes, edit }: {
  section: Section; value: ConfigSnapshot; changes: SecretChangeDto[]; edit: (value: ConfigSnapshot, changes?: SecretChangeDto[]) => void
}) {
  function set<K extends keyof ConfigSnapshot>(key: K) {
    return (value: ConfigSnapshot[K]) => { edit(updateSection(c, key, value)) }
  }
  const targets = ['DIRECT', 'REJECT', ...c.proxyGroups.map(g => g.name), ...c.exits.map(exit => exit.name)]
  function credential(kind: SecretOwnerKind, item: { id: string; hasSecret?: boolean }, optional: boolean) {
    return <Credential key={item.id} kind={kind} item={item} optional={optional} changes={changes}
      change={next => { edit(c, next) }} />
  }
  const newProvider = () => ({ id: createItemId(), name: '', sourceKind: e.ProviderSourceKind.LocalFile,
    localFilePath: null, refreshIntervalSeconds: null, hasSecret: false })
  const health = { healthCheckUrl: null, healthCheckIntervalSeconds: null }
  switch (section) {
    case 'general': return <>
      <h3>Traffic &amp; Guard</h3>
      <Fields value={c.traffic} change={set('traffic')} enums={{ mode: e.TrafficMode, guardMode: e.GuardMode, guardFaultPolicy: e.GuardFaultPolicy }} />
      <p>{c.traffic.guardFaultPolicy === e.GuardFaultPolicy.ReleaseAfterTimeout
        ? 'Timed release may allow direct traffic.' : 'The timeout is inactive while Guard holds until unsealed.'}</p>
      <h3>Engine &amp; profile</h3>
      <Fields value={c.basic} change={set('basic')} omit={listenerFields} enums={{ mode: e.RoutingMode, logLevel: e.EngineLogLevel }} />
      <Fields value={c.profile} change={set('profile')} />
      <h3>Tunnel</h3>
      {c.traffic.mode !== e.TrafficMode.Tun && <p>Tunnel preferences are inactive in System proxy mode.</p>}
      <Fields value={c.tunnel} change={set('tunnel')} enums={{ stack: e.TunnelStack }} />
    </>
    case 'listeners': return <>
      <p>Use distinct ports. Without LAN access, bind to loopback. System proxy needs at least one listener.</p>
      <Fields value={c.basic} only={listenerFields} change={set('basic')} />
    </>
    case 'fakeIp': return <>
      {c.dns.resolutionMode !== e.DnsResolutionMode.SyntheticIp && <p>The synthetic pool is inactive in mapped host mode.</p>}
      <Fields value={c.dns} only={fakeFields} change={set('dns')} />
    </>
    case 'dns': return <>
      <Fields value={c.dns} omit={[...fakeFields, 'fallbackFilter']} change={set('dns')} enums={{ resolutionMode: e.DnsResolutionMode }} />
      <p>Use literal bootstrap addresses. Only ordinary and fallback resolvers can specify an exit or group.</p>
      <h3>Fallback filter</h3>
      <Fields value={c.dns.fallbackFilter} change={fallbackFilter => { set('dns')({ ...c.dns, fallbackFilter }) }} />
    </>
    case 'sniffer': return <>
      <Fields value={c.sniffer} omit={['protocols']} change={set('sniffer')} />
      {Object.entries(e.SniffProtocol).map(([name, protocol]) => {
        const rows = c.sniffer.protocols
        const i = rows.findIndex(row => row.protocol === protocol)
        const row = rows[i]
        const replace = (protocols: typeof rows) => { set('sniffer')({ ...c.sniffer, protocols }) }
        return <div className={box} key={protocol}>
          <label className="actions"><input type="checkbox" checked={!!row} onChange={ev => {
            replace(ev.target.checked ? [...rows, { protocol, ports: [], overrideDestination: null }] : rows.toSpliced(i, 1))
          }} />{name}</label>
          {row && <>
            <label>Destination override <select value={String(row.overrideDestination)} onChange={ev => {
              const opt = ev.target.value
              replace(rows.with(i, { ...row, overrideDestination: opt === 'null' ? null : opt === 'true' }))
            }}><option value="null">Inherit</option><option value="true">On</option><option value="false">Off</option></select></label>
            <Ordered label="Ports and ranges" rows={row.ports} change={ports => { replace(rows.with(i, { ...row, ports })) }} />
          </>}
        </div>
      })}
    </>
    case 'exits': return <Collection rows={c.exits} limit={limits.exits} noun="exit" change={set('exits')}
      describe={x => x.name + ' · ' + enumLabel(e.ExitProtocol, x.protocol) + ' · ' + x.server}
      create={() => withProtocol({ id: createItemId(), name: '', server: '', port: 443, udp: false,
        excludeFromAutoProbe: false, hasSecret: false }, e.ExitProtocol.Shadowsocks)}>
      {(exit, change) => <>
        <Dependencies name={exit.name} config={c} />
        <EditExit exit={exit} change={change} />
        {credential('Exit', exit, exit.protocol === e.ExitProtocol.Http || exit.protocol === e.ExitProtocol.Socks5)}
      </>}
    </Collection>
    case 'proxyGroups': return <Collection rows={c.proxyGroups} limit={limits.proxyGroups} noun="group" change={set('proxyGroups')}
      describe={g => g.name + ' · ' + enumLabel(e.ProxyGroupKind, g.kind)}
      create={() => ({ id: createItemId(), name: '', kind: e.ProxyGroupKind.Select, proxies: [], useProviders: [], ...health,
        healthCheckTimeoutMs: null, lazy: false, loadBalanceStrategy: null })}>
      {(group, change) => <>
        <Dependencies name={group.name} config={c} />
        <Fields value={group} omit={['proxies', 'useProviders']} change={change} enums={{ kind: e.ProxyGroupKind }} />
        <Ordered label="Members" rows={group.proxies} choices={targets.filter(t => t !== group.name)}
          change={proxies => { change({ ...group, proxies }) }} />
        <Ordered label="Proxy providers" rows={group.useProviders} choices={c.proxyProviders.map(p => p.name)}
          change={useProviders => { change({ ...group, useProviders }) }} />
      </>}
    </Collection>
    case 'rules': return <Collection rows={c.rules} limit={limits.rules} noun="rule" change={set('rules')} sortable
      describe={rule => describeMatcher(rule.matcher) + ' → ' + rule.target}
      create={() => ({ target: 'DIRECT', matcher: createMatcher() })}>
      {(rule, change) => <>
        <Predicate root={rule.matcher} node={rule.matcher} path={[]} change={matcher => { change({ ...rule, matcher }) }} />
        <label className={field}>Target
          <select value={rule.target} onChange={ev => { change({ ...rule, target: ev.target.value }) }}>
            {!targets.includes(rule.target) && <option value={rule.target}>Missing · {rule.target}</option>}
            {targets.map((target, i) => <option key={i} value={target}>{target}</option>)}
          </select>
        </label>
      </>}
    </Collection>
    case 'proxyProviders': return <Collection rows={c.proxyProviders} limit={limits.proxyProviders} noun="proxy provider"
      change={set('proxyProviders')} describe={p => p.name} create={() => ({ ...newProvider(), ...health, healthCheckLazy: true })}>
      {(p, change) => <>
        <Fields value={p} change={change} enums={{ sourceKind: e.ProviderSourceKind }} />
        {credential('ProxyProvider', p, p.sourceKind === e.ProviderSourceKind.LocalFile)}
      </>}
    </Collection>
    case 'ruleProviders': return <Collection rows={c.ruleProviders} limit={limits.ruleProviders} noun="rule provider"
      change={set('ruleProviders')} describe={p => p.name}
      create={() => ({ ...newProvider(), behavior: e.RuleSetBehavior.Domain, format: e.RuleSetFormat.Structured })}>
      {(p, change) => <>
        <Fields value={p} change={change} enums={{ sourceKind: e.ProviderSourceKind, behavior: e.RuleSetBehavior, format: e.RuleSetFormat }} />
        {credential('RuleProvider', p, p.sourceKind === e.ProviderSourceKind.LocalFile)}
      </>}
    </Collection>
  }
}

function Warnings({ config }: { config: ConfigSnapshot }) {
  const match = config.rules.findIndex(r => r.matcher.kind === e.RuleKind.Match)
  const guard = config.traffic.guardMode === e.GuardMode.GuardTunnel
  return <div className="space-y-2">
    {match >= 0 && match + 1 < config.rules.length && <p className="text-warn">Unreachable after Match · rule indices {match + 1}–{config.rules.length - 1} (zero-based)</p>}
    {config.tunnel.autoRedirect && <p>Automatic redirect has no effect on this Mac.</p>}
    {config.basic.interfaceName && config.tunnel.autoDetectInterface && <p>Interface pinning overrides automatic detection.</p>}
    {guard && config.tunnel.autoRoute && <p>Expected after apply · SwitchBoard manages split routes. Engine automatic routing will be off.</p>}
    {guard && config.tunnel.routeExcludeAddresses.length > 0 && <p>Check private subnet exclusions against Guard coverage.</p>}
  </div>
}

function Changes({ differences }: { differences: Difference[] }) {
  return <div className="max-h-80 space-y-3 overflow-auto">
    {sectionKeys.map(key => {
      const entries = differences.filter(d => d.section === key)
      return entries.length > 0 && <section key={key}>
        <h3>{sections[key]} · {entries.length}</h3>
        {entries.map((d, i) => <p key={i}><strong>{d.action}</strong> {d.description}</p>)}
      </section>
    })}
  </div>
}

interface Draft {
  revision: number
  base: ConfigSnapshot | null
  config: ConfigSnapshot
  changes: SecretChangeDto[]
}

export function ConfigEditor({ summary, disabled, submit, imported, clearImport }: {
  summary: NetworkConfigSummaryDto; disabled: boolean; submit: (input: ApplyConfigRequest) => void
  imported: ConfigSnapshot | null; clearImport: () => void
}) {
  const { api, session } = useSession()
  const allowed = hasCapability(session, 'network.config.read_detail')
  const current = summary.activeRevision ?? 0
  const active = useMemo(() => allowed ? parseSnapshot(summary.canonicalSnapshotJson) : null, [allowed, summary.canonicalSnapshotJson])
  const [draft, setDraft] = useState<Draft>()
  const [section, setSection] = useState<Section>('general')
  const [modal, setModal] = useState<'review' | 'discard' | 'rebase' | null>(null)
  const [message, setMessage] = useState('')
  const [checking, setChecking] = useState(false)
  const [validation, setValidation] = useState<ApiResult<ValidationResponse>>()
  const [search, setSearch] = useState('')
  const revision = draft?.revision ?? current
  const config = draft?.config ?? active
  const [preview, setPreview] = useState(false)
  const paths = useMemo(() => config && preview && section === 'rules' && config.basic.mode === e.RoutingMode.Rule
    ? draftPaths(config, revision) : null, [config, preview, section, revision])
  const changes = draft?.changes ?? []
  const stale = current !== revision
  const diffs = useMemo<Difference[]>(() => {
    if (!draft) return []
    if (draft.base) return computeConfigDiff(draft.base, draft.config, draft.changes)
    return [{ section: 'general', action: 'Added', description: 'First configuration' },
      ...computeConfigDiff({ ...draft.config, exits: [], proxyProviders: [], ruleProviders: [], rules: [], proxyGroups: [] },
        draft.config, draft.changes)]
  }, [draft])
  const valid = validation?.ok && validation.data.valid && !stale
  const canValidate = hasCapability(session, 'network.config.validate')
  const canWrite = hasCapability(session, 'network.config.write')
  const dirty = diffs.length > 0
  const blocked = disabled || checking || stale
  function reset() {
    setDraft(undefined)
    setMessage('')
    setValidation(undefined)
    setModal(null)
  }
  function edit(next: ConfigSnapshot, payloads = changes) {
    setDraft({ revision, base: draft ? draft.base : active, config: next, changes: retainChanges(next, payloads) })
    setValidation(undefined)
  }
  async function validate() {
    if (!config || blocked || !canValidate) return
    setChecking(true)
    setValidation(undefined)
    const response = await api.validateNetworkConfig(JSON.stringify(config), undefined, changes)
    setValidation(response)
    setChecking(false)
  }
  function apply() {
    if (!config || !dirty || !valid || blocked || !message.trim() || !hasCapability(session, 'network.config.write')) return
    submit({ canonicalSnapshotJson: JSON.stringify(config), summary: message.trim(), expectedActiveRevision: revision,
      clientRequestKey: createClientRequestKey(), secretChanges: changes })
    setDraft({ revision, base: draft ? draft.base : active, config, changes: [] })
    setModal(null)
    setValidation(undefined)
    setMessage('')
  }
  const restart = validation?.ok && validation.data.requiresRestart
  const impact = restart ? 'Requires engine restart · connections may be interrupted.' : 'Engine reload expected.'
  return <Card title="Configuration editor" actions={<Badge>Active revision {summary.activeRevision ?? '—'}</Badge>}>
    <p>{summary.trafficMode === 'Tun' ? 'Tunnel' : summary.trafficMode === 'SystemProxy' ? 'System proxy' : 'No active configuration'}
      {' · '}{summary.exitCount} exits · {summary.proxyGroupCount} groups · {summary.ruleCount} rules · {summary.proxyProviderCount} proxy providers · {summary.ruleProviderCount} rule providers</p>
    {summary.warnings.map((warning, i) => <p key={i} className="text-warn">{warning}</p>)}
    {allowed && <ConfirmDialog open={!!imported} title="Load import preview?" confirmLabel="Load into editor"
      onClose={clearImport} onConfirm={() => {
        if (!imported || disabled || checking || (current && !active)) return
        reset()
        setDraft({ revision: current, base: active, config: cloneSnapshot(imported), changes: [] })
        clearImport()
      }}>
      <p>This replaces any draft, including new credentials. Extracted credentials were discarded. Enter replacements before validation.</p>
      {current > 0 && !active && <p>Read the active configuration before replacing it.</p>}
    </ConfirmDialog>}
    {!allowed ? <p>Read only · Administer is required for configuration details.</p>
      : !config ? <p>{current ? 'The public snapshot is unavailable or unsupported. Refresh the configuration.' : 'Import a preview to prepare the first revision.'}</p>
        : <>
          {stale && <div className="notice tone-warn">
            Draft based on revision {revision}. Revision {current} is now active.
            <Button disabled={!active || disabled || checking} onClick={() => { setModal('rebase') }}>Compare revisions</Button>
          </div>}
          <div className="actions">
            {canValidate && <Button busy={checking} disabled={blocked || !changes.every(validPayload)}
              onClick={() => { void validate() }}>Validate</Button>}
            {canWrite && <Button variant="primary" disabled={!dirty || !valid || blocked}
              onClick={() => { setModal('review') }}>Review &amp; Apply · {diffs.length}</Button>}
            {(draft || dirty) && <Button disabled={checking} onClick={() => { setModal('discard') }}>Discard changes</Button>}
            <small>Base revision {revision} · {dirty ? 'Unsaved draft' : 'No changes'}</small>
          </div>
          {!changes.every(validPayload) && <p role="alert">Check the replacement credential JSON before validation.</p>}
          {validation && (validation.ok ? <div role="status" className="space-y-2">
            <Badge tone={validation.data.valid ? 'ok' : 'alert'}>{validation.data.valid ? 'Valid' : 'Invalid'}</Badge>
            {validation.data.valid && <Badge tone={restart ? 'warn' : 'neutral'}>{impact}</Badge>}
            {validation.data.warnings.map((w, i) => <p key={i} className="text-warn">{w}</p>)}
            {validation.data.errors.map((error, i) => <p key={i} className="text-alert">{error}</p>)}
          </div> : <RefusalBanner action="Validate configuration" error={validation.error} />)}
          <Warnings config={config} />
          <div className="actions" role="group" aria-label="Configuration sections">
            <input value={search} type="search" className="w-40" aria-label="Find section" placeholder="Find section"
              onChange={ev => { setSearch(ev.target.value) }} />
            {sectionKeys.filter(k => sections[k].toLowerCase().includes(search.toLowerCase())).map(k =>
              <Button key={k} aria-pressed={section === k} variant={section === k ? 'primary' : 'ghost'}
                onClick={() => { setSection(k); setSearch('') }}>{sections[k]}</Button>)}
          </div>
          <fieldset className={box} disabled={blocked || (!canWrite && !canValidate)}>
            <legend className="px-2 font-semibold">{sections[section]}</legend>
            <SectionFields key={section} section={section} value={config} changes={changes} edit={edit} />
          </fieldset>
          {section === 'rules' && (config.basic.mode === e.RoutingMode.Rule
            ? <>
              <Button aria-expanded={preview} onClick={() => { setPreview(!preview) }}>{preview ? 'Hide draft routing' : 'Preview draft routing'}</Button>
              {preview && (paths
                ? <RoutingMap key={JSON.stringify(config.rules)} snapshot={paths} draft={JSON.stringify(config)} disabled refresh={() => undefined} />
                : <p>Check for missing targets and duplicate names before previewing paths.</p>)}
            </>
            : <p>Ordered rules apply only in Rule mode.</p>)}
          <details><summary>Review changes · {diffs.length}</summary><Changes differences={diffs} /></details>
          <details><summary>Command line</summary>
            <CliHint command="switchboard network config validate FILE" />
            <CliHint command={'switchboard network config apply FILE --expected-revision ' + String(revision)} />
          </details>
          <ConfirmDialog open={modal === 'discard'} title="Discard draft?" confirmLabel="Discard changes" danger
            onClose={() => { setModal(null) }} onConfirm={reset}>
            <p>All unsaved edits and replacement credentials will be cleared.</p>
          </ConfirmDialog>
          {active && draft && <ConfirmDialog open={modal === 'rebase'} title="Compare with active revision" confirmLabel="Use current base"
            onClose={() => { setModal(null) }} onConfirm={() => {
              setDraft({ ...draft, revision: current, base: active })
              setValidation(undefined)
              setModal(null)
            }}>
            <p>Base {revision} → active {current}. Keeping this draft can overwrite another administrator’s changes.</p>
            {draft.base && <Changes differences={computeConfigDiff(draft.base, active, [])} />}
            <h3>Active {current} → draft</h3><Changes differences={computeConfigDiff(active, config, changes)} />
          </ConfirmDialog>}
          <Dialog open={modal === 'review'} title="Review & Apply" onClose={() => { setModal(null) }}
            actions={<Button variant="primary" disabled={blocked || !valid || !message.trim()} onClick={apply}>Apply configuration</Button>}>
            <p>Base {revision} · {impact}</p>
            {stale && <p className="text-alert">Active revision changed. Close and compare revisions.</p>}
            <Changes differences={diffs} />
            {!draft?.base && <details><summary>First configuration</summary><pre>{JSON.stringify(config, null, 2)}</pre></details>}
            {validation?.ok && validation.data.warnings.map((w, i) => <p key={i} className="text-warn">{w}</p>)}
            <Warnings config={config} />
            <label className={field}>Revision summary
              <input required value={message} autoComplete="off" maxLength={200} onChange={ev => { setMessage(ev.target.value) }} />
            </label>
          </Dialog>
        </>}
  </Card>
}
