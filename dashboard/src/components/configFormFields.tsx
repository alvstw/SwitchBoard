import { useState, type ReactNode } from 'react'
import {
  canonicalEnums as e, type ExitFields, type SecretChangeDto, type SecretOwnerKind,
} from '../api.ts'
import { Badge } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { changeFor, move, setSecretChange } from './configEditorModel.ts'
import { withProtocol } from './configEditorSchema.ts'
import {
  decodeExitSecretDraft, decodeProviderSecretUrl, encodeExitSecret, encodeProviderSecretUrl,
  essentialExitOptionKeys, exitCredentialKind,
} from './configPresentation.ts'

export const formGridClass = 'grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-3'
export const formBoxClass = 'min-w-0 space-y-3 rounded-xl border border-line bg-raised p-4'
export const formFieldClass = 'flex min-w-0 flex-col gap-1 text-sm'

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
  dns: 'Tunnel DNS servers', allowedIps: 'Allowed CIDRs', excludeFromAutoProbe: 'Exclude from auto probe',
}

function title(key: string) {
  return names[key] ?? key.charAt(0).toUpperCase() + key.slice(1).replace(/[A-Z]/g, c => ' ' + c.toLowerCase())
}

export type Choices = Record<string, number>

export function Choice<N extends number>({ label, values, value, change, exclude = [], formatOption }: {
  label: string; values: Record<string, N>; value: N; change: (value: N) => void; exclude?: number[]
  formatOption?: (key: string, n: N) => string
}) {
  return <label className={formFieldClass}>{label}
    <select value={value} onChange={event => {
      const next = Object.values(values).find(v => v === Number(event.target.value))
      if (next !== undefined) change(next)
    }}>
      {Object.entries(values).filter(([, n]) => !exclude.includes(n)).map(([key, n]) =>
        <option key={key} value={n}>
          {formatOption ? formatOption(key, n) : (key === 'Tun' ? 'Tunnel' : key === 'SystemProxy' ? 'System proxy' : key === 'GuardTunnel' ? 'Guard tunnel' : key)}
        </option>)}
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

export function Ordered({ label, rows, change, choices }: {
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

const numeric = new Set(['httpPort', 'socksPort', 'refreshIntervalSeconds', 'healthCheckIntervalSeconds', 'healthCheckTimeoutMs', 'persistentKeepalive'])
const bounds: Record<string, [number, number]> = {
  proxyPort: [0, 65535], httpPort: [1, 65535], socksPort: [1, 65535], port: [1, 65535],
  healthCheckTimeoutMs: [500, 30000], mtu: [1280, 9000], persistentKeepalive: [1, 65535],
}

export function Fields<T extends object>({ value, change, enums = {}, omit = [], only, nullable = [] }: {
  value: T; change: (value: T) => void; enums?: Record<string, Choices>; omit?: string[]; only?: string[]; nullable?: readonly string[]
}) {
  const entries = Object.entries(value) as [string, unknown][]
  return <div className={formGridClass}>{entries.map(([key, item]) => {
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
      return <label key={key} className={formFieldClass}>{label}
        <input type="number" min={5} max={3600} value={seconds} onChange={ev => {
          const s = Math.trunc(Number(ev.target.value))
          set([Math.floor(s / 3600), Math.floor(s / 60) % 60, s % 60].map(n => String(n).padStart(2, '0')).join(':'))
        }} />
      </label>
    }
    const isNullable = numeric.has(key) || nullable.includes(key)
    if (typeof item === 'number' || isNullable) {
      const [min, max] = bounds[key] ?? [0, 2147483647]
      return <label key={key} className={formFieldClass}>{label}
        <input type="number" min={min} max={max} placeholder="Unset" value={typeof item === 'number' ? item : ''}
          onChange={ev => { set(!ev.target.value && isNullable ? null : Number(ev.target.value)) }} />
      </label>
    }
    if (typeof item !== 'string' && item !== null) return null
    const required = ['name', 'server', 'listen', 'bindAddress', 'geoIpCode', 'syntheticIpPool', 'cipher', 'ip', 'publicKey'].includes(key)
    return <label key={key} className={formFieldClass}>{label}
      <input value={item ?? ''} placeholder={required ? 'Required' : 'Unset'} autoComplete="off"
        onChange={ev => { set(ev.target.value || (required ? '' : null)) }} />
    </label>
  })}</div>
}

export function ExitCredential({ exit, changes, change }: {
  exit: ExitFields; changes: SecretChangeDto[]; change: (changes: SecretChangeDto[]) => void
}) {
  const optional = exit.protocol === e.ExitProtocol.Http || exit.protocol === e.ExitProtocol.Socks5
  const entry = changeFor(changes, 'Exit', exit.id)
  const action = entry?.action ?? 'Keep'
  const credKind = exitCredentialKind(exit.protocol)
  const decoded = decodeExitSecretDraft(exit.protocol, entry?.secretPayload)
  const [primary, setPrimary] = useState(decoded.primary)
  const [psk, setPsk] = useState(decoded.preSharedKey ?? '')
  const [credError, setCredError] = useState('')
  const incomplete = action === 'Replace' && !entry?.secretPayload
  const effectiveError = credError || (incomplete ? 'Enter the WireGuard private key alongside the pre-shared key to update credentials, or click Keep saved.' : '')

  function updateValues(nextPrimary: string, nextPsk: string) {
    setPrimary(nextPrimary)
    setPsk(nextPsk)
    if (credKind === 'wireguard' && !nextPrimary.trim() && nextPsk.trim()) {
      setCredError('Enter the WireGuard private key alongside the pre-shared key to update credentials.')
      change(setSecretChange(changes, { ownerId: exit.id, ownerKind: 'Exit', action: 'Replace', secretPayload: '' }))
      return
    }
    setCredError('')
    const encoded = encodeExitSecret(exit.protocol, { primary: nextPrimary, ...(nextPsk ? { preSharedKey: nextPsk } : {}) })
    if (encoded) {
      change(setSecretChange(changes, { ownerId: exit.id, ownerKind: 'Exit', action: 'Replace', secretPayload: encoded }))
    } else {
      change(setSecretChange(changes, { ownerId: exit.id, ownerKind: 'Exit', action: 'Keep' }))
    }
  }

  const statusTone = effectiveError ? 'warn' : action === 'Replace' ? 'ok' : action === 'Remove' ? 'warn' : exit.hasSecret ? 'ok' : optional ? 'neutral' : 'warn'
  const statusText = effectiveError ? 'Incomplete credential' : action === 'Replace' ? 'New credential staged' : action === 'Remove' ? 'Will remove credential'
    : exit.hasSecret ? 'Saved' : optional ? 'Optional' : 'Required'

  return <div className="space-y-2 border-t border-line pt-3">
    <div className="between">
      <div className="actions">
        <strong>Credential</strong>
        <Badge tone={statusTone}>{statusText}</Badge>
      </div>
      <div className="actions">
        {action !== 'Keep' && <Button variant="ghost" onClick={() => {
          setPrimary('')
          setPsk('')
          setCredError('')
          change(setSecretChange(changes, { ownerId: exit.id, ownerKind: 'Exit', action: 'Keep' }))
        }}>Keep saved</Button>}
        {optional && exit.hasSecret && action !== 'Remove' && <Button variant="ghost" onClick={() => {
          setPrimary('')
          setPsk('')
          setCredError('')
          change(setSecretChange(changes, { ownerId: exit.id, ownerKind: 'Exit', action: 'Remove' }))
        }}>Remove</Button>}
      </div>
    </div>
    {action !== 'Remove' && <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
      <label className={formFieldClass}>
        {credKind === 'uuid' ? 'UUID' : credKind === 'wireguard' ? 'Private key' : 'Password'}
        <input type="password" autoComplete="new-password" spellCheck={false}
          placeholder={exit.hasSecret ? 'Leave blank to keep saved' : 'Enter write-only value'}
          value={primary} onChange={ev => { updateValues(ev.target.value, psk) }} />
      </label>
      {credKind === 'wireguard' && <label className={formFieldClass}>
        Pre-shared key (optional)
        <input type="password" autoComplete="new-password" spellCheck={false}
          placeholder="Optional WireGuard PSK"
          value={psk} onChange={ev => { updateValues(primary, ev.target.value) }} />
      </label>}
    </div>}
    {effectiveError && <p className="text-xs text-warn">{effectiveError}</p>}
    <small>Write-only: stored isolated on this Mac and never displayed back.</small>
  </div>
}

export function ProviderCredential({ kind, item, optional, changes, change }: {
  kind: Extract<SecretOwnerKind, 'ProxyProvider' | 'RuleProvider'>
  item: { id: string; hasSecret?: boolean }
  optional: boolean
  changes: SecretChangeDto[]
  change: (changes: SecretChangeDto[]) => void
}) {
  const entry = changeFor(changes, kind, item.id)
  const action = entry?.action ?? 'Keep'
  const [url, setUrl] = useState(() => decodeProviderSecretUrl(entry?.secretPayload))
  const [urlError, setUrlError] = useState('')
  const incomplete = action === 'Replace' && !entry?.secretPayload
  const effectiveError = urlError || (incomplete ? 'Use a valid https:// URL without spaces, or click Keep saved.' : '')

  function updateUrl(next: string) {
    setUrl(next)
    if (!next.trim()) {
      setUrlError('')
      change(setSecretChange(changes, { ownerId: item.id, ownerKind: kind, action: 'Keep' }))
      return
    }
    const encoded = encodeProviderSecretUrl(next)
    if (!encoded) {
      setUrlError('Use a valid https:// URL without spaces.')
      change(setSecretChange(changes, { ownerId: item.id, ownerKind: kind, action: 'Replace', secretPayload: '' }))
      return
    }
    setUrlError('')
    change(setSecretChange(changes, { ownerId: item.id, ownerKind: kind, action: 'Replace', secretPayload: encoded }))
  }

  const statusTone = effectiveError ? 'warn' : action === 'Replace' ? 'ok' : action === 'Remove' ? 'warn' : item.hasSecret ? 'ok' : optional ? 'neutral' : 'warn'
  const statusText = effectiveError ? 'Invalid URL' : action === 'Replace' ? 'New URL staged' : action === 'Remove' ? 'Will remove URL' : item.hasSecret ? 'Saved URL' : 'No saved URL'

  return <div className="space-y-2 border-t border-line pt-3">
    <div className="between">
      <div className="actions">
        <strong>Remote source URL</strong>
        <Badge tone={statusTone}>{statusText}</Badge>
      </div>
      <div className="actions">
        {action !== 'Keep' && <Button variant="ghost" onClick={() => {
          setUrl('')
          setUrlError('')
          change(setSecretChange(changes, { ownerId: item.id, ownerKind: kind, action: 'Keep' }))
        }}>Keep saved</Button>}
        {optional && item.hasSecret && action !== 'Remove' && <Button variant="ghost" onClick={() => {
          setUrl('')
          setUrlError('')
          change(setSecretChange(changes, { ownerId: item.id, ownerKind: kind, action: 'Remove' }))
        }}>Remove</Button>}
      </div>
    </div>
    {!optional && action !== 'Remove' && <label className={formFieldClass}>
      Private HTTPS URL (write-only)
      <input type="password" autoComplete="new-password" spellCheck={false}
        placeholder={item.hasSecret ? 'Leave blank to keep saved URL' : 'https://...'}
        value={url} onChange={ev => { updateUrl(ev.target.value) }} />
    </label>}
    {effectiveError && <p className="text-xs text-warn">{effectiveError}</p>}
  </div>
}

export function EditExit({ exit, change, credential }: {
  exit: ExitFields; change: (value: ExitFields) => void; credential: ReactNode
}) {
  const essentialKeys = essentialExitOptionKeys(exit.protocol)
  return <div className="space-y-3">
    <Fields value={exit} change={change} only={['name', 'server', 'port']} />
    <Choice values={e.ExitProtocol} value={exit.protocol} label="Protocol" change={protocol => { change(withProtocol(exit, protocol)) }} />
    <Fields key={String(exit.protocol) + ':ess'} value={exit.options} only={[...essentialKeys]}
      change={options => { change({ ...exit, options } as ExitFields) }} />
    {credential}
    <details className="fold-section">
      <summary>Advanced protocol &amp; probe options</summary>
      <div className="space-y-3 pt-3">
        <div className="space-y-2">
          <small className="block font-semibold uppercase tracking-wide">Proxy &amp; probe</small>
          <Fields value={exit} change={change} only={['udp', 'excludeFromAutoProbe']} />
        </div>
        <div className="space-y-2 border-t border-line pt-3">
          <small className="block font-semibold uppercase tracking-wide">Protocol options</small>
          <Fields key={String(exit.protocol) + ':adv'} value={exit.options} omit={[...essentialKeys]} nullable={['mtu']}
            change={options => { change({ ...exit, options } as ExitFields) }} />
        </div>
      </div>
    </details>
  </div>
}
