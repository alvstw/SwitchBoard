import { useCallback, useEffect, useRef, useState, type ReactNode } from 'react'
import type {
  ApiFailure, ApiResult, ConfigImportPreviewDto, ConfigSnapshot, GeodataKind, GeodataStatusDto,
  MaterializedAssetDto, NetworkStatusDto, ProvidersStatusDto, RevisionSummary, RollbackRequest,
} from '../api.ts'
import { ConfigEditor } from '../components/ConfigEditor.tsx'
import { createClientRequestKey } from '../components/configEditorModel.ts'
import { parseSnapshot } from '../components/configEditorSchema.ts'
import { useConfigOperation } from '../components/configOperation.tsx'
import { getEngineStartState, renderReadableYaml } from '../components/configPresentation.ts'
import { useReading } from '../components/RoutingMap.tsx'
import { useSession } from '../frame/SessionContext.tsx'
import { engineLabels, guardLabels } from '../lib/address.ts'
import { hasCapability } from '../lib/permissions.ts'
import { formatUtc } from '../lib/time.ts'
import { Badge } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { Card } from '../ui/Card.tsx'
import { CliHint } from '../ui/CliHint.tsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.tsx'
import { Dialog } from '../ui/Dialog.tsx'
import { Kv } from '../ui/Kv.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import { Table } from '../ui/Table.tsx'
import type { PageProps } from './types.ts'

type Action = 'Start' | 'Stop' | 'Reload' | 'Restart'

function EngineRuntimeHeader({
  status, disabled, refresh,
}: {
  status: NetworkStatusDto
  disabled: boolean
  refresh: () => void
}) {
  const { api, session } = useSession()
  const [confirm, setConfirm] = useState<Action>()
  const [busy, setBusy] = useState<Action>()
  const [result, setResult] = useState<ApiResult<undefined>>()
  const canControl = hasCapability(session, 'network.engine.control')
  const hasActiveConfig = status.activeRevision > 0
  const startState = getEngineStartState(status)
  const canStart = startState.canStart
  const running = status.enginePhase === 'Running'

  const commands = { Start: api.startEngine, Stop: api.stopEngine, Reload: api.reloadEngine, Restart: api.restartEngine }
  async function run(action: Action) {
    if (busy || disabled || !canControl) return
    if (action === 'Start' && !canStart) return
    if (action !== 'Start' && !status.supervisorReachable) return
    setBusy(action)
    setConfirm(undefined)
    setResult(undefined)
    setResult(await commands[action]())
    setBusy(undefined)
    refresh()
  }

  return <div className="space-y-2.5 w-full">
    <div className="between">
      <div className="actions">
        <h2 className="text-base font-semibold tracking-tight">Engine</h2>
        <Badge tone={running ? 'ok' : hasActiveConfig ? 'warn' : 'neutral'}>
          <span className="status-dot" />
          {engineLabels[status.enginePhase]}
        </Badge>
        {hasActiveConfig && <span className="scope-tag scope-tag-live">Applies immediately</span>}
        <small className="text-xs">
          {guardLabels[status.guardPhase]} · Health {status.healthPhase} · Rev {status.activeRevision || '—'}
        </small>
      </div>
      <div className="actions">
        {canControl && !running && (hasActiveConfig || !status.supervisorReachable) && <Button
          variant="primary"
          disabled={disabled || !!busy || !canStart}
          busy={busy === 'Start'}
          {...(startState.reason ? { title: startState.reason } : {})}
          onClick={() => { void run('Start') }}>
          Start
        </Button>}
        {canControl && running && (['Reload', 'Restart', 'Stop'] as const).map(action =>
          <Button key={action} disabled={disabled || !!busy || !status.supervisorReachable} busy={action === busy}
            variant={action === 'Stop' ? 'danger' : 'secondary'}
            onClick={() => {
              if (action === 'Stop' || action === 'Restart') setConfirm(action)
              else void run(action)
            }}>{action}</Button>)}
        <Button variant="ghost" onClick={refresh}>Refresh</Button>
      </div>
    </div>
    {!running && !hasActiveConfig && status.supervisorReachable &&
      <p className="text-xs">
        {hasCapability(session, 'network.config.write')
          ? 'No active configuration yet. Build or import Revision 1 below to start the engine.'
          : 'No active configuration yet.'}
      </p>}
    {result && !result.ok && <RefusalBanner action="Engine control" error={result.error} />}
    {confirm && <ConfirmDialog open title={confirm + ' Engine?'} confirmLabel={confirm} danger busy={disabled}
      onConfirm={() => { void run(confirm) }} onClose={() => { setConfirm(undefined) }}>
      <p>Active connections may be interrupted. Check Guard coverage before continuing.</p>
      <CliHint command={'switchboard network engine ' + confirm.toLowerCase()} />
    </ConfirmDialog>}
  </div>
}

function RevisionDetail({ number, close }: { number: number; close: () => void }) {
  const { api, configTick } = useSession()
  const [format, setFormat] = useState<'yaml' | 'json'>('yaml')
  const read = useCallback(() => api.getConfigRevisionDetail(number), [api, number])
  const { data, notice } = useReading(read, configTick, 'revision details')
  const snapshot = data && parseSnapshot(data.canonicalSnapshotJson)
  return <Dialog open title={'Revision ' + String(number)} onClose={close}>
    {notice}
    {data && <div className="space-y-3">
      <p>{data.summary}</p>
      <Kv rows={[['Created', formatUtc(data.createdAtUtc)], ['By', data.createdBy], ['Available on this Mac', data.materializedOnRoot ? 'Yes' : 'No']]} />
      {snapshot ? <>
        <div className="seg" role="group" aria-label="Revision view format">
          <button type="button" aria-pressed={format === 'yaml'} onClick={() => { setFormat('yaml') }}>Readable YAML</button>
          <button type="button" aria-pressed={format === 'json'} onClick={() => { setFormat('json') }}>Raw JSON</button>
        </div>
        {format === 'yaml'
          ? <div className="yaml-view">
              {renderReadableYaml(snapshot, [], 'user').map((line, i) =>
                <span key={i} className={'yaml-line' + (line.kind !== 'normal' ? ' yaml-' + line.kind : '')}>{line.text}</span>)}
            </div>
          : <pre className="yaml-view">{JSON.stringify(snapshot, null, 2)}</pre>}
      </> : <p role="alert">Unsupported public snapshot.</p>}
    </div>}
  </Dialog>
}

function Revisions({ rows, revision, disabled, submit }: {
  rows: RevisionSummary[]; revision: number; disabled: boolean; submit: (input: RollbackRequest) => void
}) {
  const { session } = useSession()
  const [inspect, setInspect] = useState<number>()
  const [rollback, setRollback] = useState<{ from: number; to: number }>()
  const read = hasCapability(session, 'network.config.read_detail')
  const restore = hasCapability(session, 'network.config.rollback')
  const eligible = (row: RevisionSummary) => row.materializedOnRoot && !row.isActive && row.revisionNumber !== revision
  const target = rows.find(row => row.revisionNumber === rollback?.to && eligible(row))
  const blocked = disabled || revision !== rollback?.from || !target
  return <Card title="Revision history">
    {!rows.length ? <p>No revisions yet.</p> : <Table caption="Configuration revisions" headers={['Revision', 'Created', 'Summary', 'Status', 'Restore']}>
      {rows.map(row => <tr key={row.revisionNumber}>
        <td>{read ? <Button variant="ghost" onClick={() => { setInspect(row.revisionNumber) }}>Rev {row.revisionNumber}</Button> : `Rev ${String(row.revisionNumber)}`}</td>
        <td>{formatUtc(row.createdAtUtc)}<p>{row.createdBy}</p></td>
        <td>{row.summary}{row.requiresRestart && <p>Restart required</p>}</td>
        <td><Badge tone={row.isActive ? 'ok' : 'neutral'}>{row.isActive ? 'Active' : row.isPreviousGood ? 'Previous good' : row.materializedOnRoot ? 'Available' : 'Unavailable'}</Badge></td>
        <td>{restore && eligible(row) && <Button disabled={disabled} onClick={() => {
          setRollback({ from: revision, to: row.revisionNumber })
        }}>Rollback</Button>}</td>
      </tr>)}
    </Table>}
    {read && inspect !== undefined && <RevisionDetail number={inspect} close={() => { setInspect(undefined) }} />}
    {restore && rollback && <ConfirmDialog open title={'Roll back to revision ' + String(rollback.to) + '?'} danger
      confirmLabel="Rollback" busy={blocked} onClose={() => { setRollback(undefined) }} onConfirm={() => {
        if (blocked) return
        submit({ targetRevision: rollback.to, expectedActiveRevision: rollback.from, clientRequestKey: createClientRequestKey() })
        setRollback(undefined)
      }}>
      <p>Replace active revision {rollback.from} with {rollback.to}. Active connections may be briefly interrupted.</p>
      <p>{target?.summary}</p>
      <CliHint command={'switchboard network config rollback --revision ' + String(rollback.to) + ' --expected-revision ' + String(rollback.from)} />
    </ConfirmDialog>}
  </Card>
}

function ImportPreview({ load, close }: { load: (snapshot: ConfigSnapshot) => void; close: () => void }) {
  const { api, session } = useSession()
  const [result, setResult] = useState<ApiResult<ConfigImportPreviewDto>>()
  const [busy, setBusy] = useState(false)
  const [problem, setProblem] = useState('')
  const preview = result?.ok ? result.data : undefined
  const config = preview?.valid ? parseSnapshot(preview.canonicalSnapshotJson) : null
  async function submit(form: HTMLFormElement) {
    if (busy || !hasCapability(session, 'network.config.import')) return
    const fields = new FormData(form)
    const file = fields.get('file')
    const text = fields.get('text')
    const pasted = typeof text === 'string' ? text : ''
    const picked = file instanceof File && file.name !== ''
    const limit = 4 * 1024 * 1024
    setResult(undefined)
    setProblem('')
    form.reset()
    if (picked === !!pasted.trim() || (picked ? file.size : new TextEncoder().encode(pasted).length) > limit) {
      setProblem('Choose one YAML file or paste YAML, up to 4 MiB.')
      return
    }
    setBusy(true)
    try {
      const raw = picked ? await file.text() : pasted
      if (form.isConnected && hasCapability(session, 'network.config.import')) setResult(await api.importNetworkConfigPreview(raw))
    } catch {
      setProblem('Could not read the selected file. Choose a readable YAML file.')
    } finally {
      setBusy(false)
    }
  }
  return <Dialog open title="Import YAML" onClose={close}>
    <div className="space-y-3">
      <p>Unchanged exits automatically keep their saved credentials when loaded into your draft. For bulk new credentials, import from Terminal.</p>
      <form className="space-y-3" onSubmit={event => { event.preventDefault(); void submit(event.currentTarget) }}>
        <input type="file" name="file" accept=".yaml,.yml" aria-label="YAML file" />
        <textarea className="w-full [-webkit-text-security:disc]" rows={4} name="text" placeholder="Or paste engine YAML"
          aria-label="Paste YAML" autoComplete="off" spellCheck={false} maxLength={4194304} />
        <Button type="submit" variant="primary" busy={busy}>Parse YAML</Button>
      </form>
      {problem && <p role="alert">{problem}</p>}
      {result && !result.ok && <RefusalBanner action="Import YAML" error={result.error} />}
      {preview && <>
        <Badge tone={preview.valid ? 'ok' : 'alert'}>{preview.valid ? 'Parsed cleanly' : 'Invalid YAML'}</Badge>
        <p>Stripped SwitchBoard-managed keys · {preview.strippedManagedKeys.join(', ') || 'None'}</p>
        {preview.warnings.map((w, i) => <p key={i} className="text-warn">{w}</p>)}
        {preview.errors.map((w, i) => <p key={i} className="text-alert">{w}</p>)}
        {preview.valid && !config && <p role="alert">Unsupported public snapshot.</p>}
        {config && <>
          <p>{config.exits.length} exits · {config.proxyGroups.length} groups · {config.rules.length} rules</p>
          <Button variant="primary" onClick={() => { load(config) }}>Load into editor</Button>
        </>}
      </>}
      <CliHint command="switchboard network config import config.yaml --apply" />
    </div>
  </Dialog>
}

const assetActions = ['Fetch geodata', 'Import local geodata', 'Sync provider'] as const
type AssetAction = typeof assetActions[number]
const kinds: GeodataKind[] = ['GeoIp', 'GeoSite', 'CountryMmdb', 'AsnMmdb']
function AssetForm({ action, close, finish, disabled }: {
  action: AssetAction; close: () => void; finish: (item: MaterializedAssetDto) => void; disabled: boolean
}) {
  const { api, session } = useSession()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<ApiFailure>()
  const sync = action === 'Sync provider'
  const local = action === 'Import local geodata'
  async function send(form: HTMLFormElement) {
    if (busy || disabled || !hasCapability(session, 'network.assets.manage')) return
    const data = new FormData(form)
    function field(key: string) {
      const value = data.get(key)
      return typeof value === 'string' ? value.trim() : ''
    }
    const expectedSha256Hex = field('digest')
    const sourceUri = field('source')
    const kind = kinds.find(k => k === field('kind'))
    const provider = field('kind')
    if (!/^[a-fA-F0-9]{64}$/.test(expectedSha256Hex)) return
    setBusy(true)
    setError(undefined)
    const result = sync && (provider === 'ProxyProvider' || provider === 'RuleProvider')
      ? await api.syncProvider({ providerName: field('name'), kind: provider, sourceUri, expectedSha256Hex })
      : kind && (local ? await api.importGeodata({ kind, localSourcePath: sourceUri, expectedSha256Hex })
        : await api.fetchGeodata({ kind, sourceUri, expectedSha256Hex, pinnedVersion: field('pin') || null }))
    setBusy(false)
    if (result?.ok) finish(result.data)
    else setError(result?.error)
  }
  return <Dialog open title={action} onClose={() => { if (!busy) close() }}>
    <form className="grid gap-3" onSubmit={event => { event.preventDefault(); void send(event.currentTarget) }}>
      <label className="grid">Kind<select name="kind">
        {(sync ? ['ProxyProvider', 'RuleProvider'] : kinds).map(k => <option key={k}>{k}</option>)}
      </select></label>
      {sync && <label className="grid">Provider name<input name="name" required maxLength={128} /></label>}
      <label className="grid">{local ? 'Source path on this Mac' : 'HTTPS source URL'}
        <input name="source" type={local ? 'text' : 'url'} autoComplete="off" required pattern={local ? undefined : 'https://.+'} />
      </label>
      {!local && !sync && <label className="grid">Pinned version (optional)<input name="pin" /></label>}
      <label className="grid">Expected SHA-256 · 64 hexadecimal digits
        <input name="digest" required pattern="[A-Fa-f0-9]{64}" maxLength={64} spellCheck={false} />
      </label>
      {error && <RefusalBanner error={error} action={action} />}
      <Button variant="primary" type="submit" busy={busy} disabled={disabled}>{action}</Button>
    </form>
  </Dialog>
}

function Assets({
  disabled, geo, providers, open, onToggle, detailsRef,
}: {
  disabled: boolean
  geo: { data: GeodataStatusDto | undefined; notice: ReactNode; fresh: boolean; refresh: () => void }
  providers: { data: ProvidersStatusDto | undefined; notice: ReactNode; fresh: boolean; refresh: () => void }
  open: boolean
  onToggle: (next: boolean) => void
  detailsRef: React.RefObject<HTMLDetailsElement | null>
}) {
  const { session } = useSession()
  const [action, setAction] = useState<AssetAction>()
  const [result, setResult] = useState<MaterializedAssetDto>()
  const items = [...geo.data?.installed ?? [], ...providers.data?.proxyProviders ?? [], ...providers.data?.ruleProviders ?? []]
  const manage = hasCapability(session, 'network.assets.manage')
  return <details ref={detailsRef} open={open} onToggle={ev => { onToggle(ev.currentTarget.open) }} className="card fold-card">
    <summary className="between cursor-pointer list-none">
      <h2 className="text-base font-semibold">Geodata &amp; Providers · {items.length} installed</h2>
      <small>Expand to inspect SHA-256 digests or fetch assets</small>
    </summary>
    <div className="space-y-3 pt-4">
      {geo.notice}{providers.notice}
      {geo.data && <p>Required by active revision · {geo.data.requiredByActiveConfig.join(', ') || 'None'}</p>}
      {items.length ? <Table caption="Installed geodata and providers" headers={['Kind', 'Name', 'Version', 'Bytes', 'Promoted', 'SHA-256']}>
        {items.map(item => <tr key={item.assetKind + item.name}>
          <td>{item.assetKind}</td><td>{item.name}</td><td>{item.sourcePinnedVersion ?? '—'}</td><td>{item.sizeBytes}</td>
          <td>{formatUtc(item.promotedAtUtc)}</td><td><code>{item.sha256Hex}</code></td>
        </tr>)}
      </Table> : geo.fresh && providers.fresh && <p>No installed assets.</p>}
      {manage && <div className="actions">{assetActions.map(label =>
        <Button key={label} disabled={disabled} onClick={() => { setAction(label) }}>{label}</Button>)}</div>}
      {manage && action && <AssetForm action={action} disabled={disabled} close={() => { setAction(undefined) }}
        finish={item => { setAction(undefined); setResult(item); geo.refresh(); providers.refresh() }} />}
      {result && <p role="status">{result.name} · {result.sizeBytes} bytes · {formatUtc(result.promotedAtUtc)}</p>}
    </div>
  </details>
}

export function ConfigPage({
  stagedSetupDraft, consumeStagedSetupDraft, pendingOpenAssets, consumeOpenAssets,
}: PageProps) {
  const { api, session, networkTick, routingTick, configTick, connection } = useSession()
  const operation = useConfigOperation()
  const [imported, load] = useState<ConfigSnapshot | null>(null)
  const [importOpen, setImportOpen] = useState(false)
  const [exporting, setExporting] = useState(false)
  const [exportError, setExportError] = useState<ApiFailure>()
  const [assetsOpen, setAssetsOpen] = useState(() => !!pendingOpenAssets)
  const assetsRef = useRef<HTMLDetailsElement>(null)

  useEffect(() => {
    if (!pendingOpenAssets) return
    assetsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    consumeOpenAssets?.()
  }, [pendingOpenAssets, consumeOpenAssets])

  const tick = [configTick, operation.refresh].join('/')
  const network = useReading(api.getNetworkStatus, [networkTick, operation.refresh].join('/'), 'Engine')
  const config = useReading(api.getNetworkConfig, tick, 'configuration')
  const history = useReading(api.listConfigRevisions, tick, 'revisions')
  const groups = useReading(api.listProxyGroups, [routingTick, operation.refresh].join('/'), 'live proxy groups')
  const geo = useReading(api.getGeodataStatus, configTick, 'geodata')
  const providers = useReading(api.getProvidersStatus, configTick, 'providers')
  const disabled = connection !== 'live' || operation.locked
  const canImport = hasCapability(session, 'network.config.import')
  const canExport = hasCapability(session, 'network.config.export')

  async function handleExport() {
    if (exporting || !canExport) return
    setExporting(true)
    setExportError(undefined)
    const result = await api.exportNetworkConfig()
    setExporting(false)
    if (!result.ok) { setExportError(result.error); return }
    const json = JSON.stringify(result.data, null, 2)
    if (!parseSnapshot(json)) {
      setExportError({ kind: 'protocol', code: 'ProtocolViolation', message: 'Unsupported public snapshot. Download cancelled.', status: result.status })
      return
    }
    const link = document.createElement('a')
    const url = URL.createObjectURL(new Blob([json], { type: 'application/json' }))
    link.href = url
    link.download = 'switchboard-network.json'
    link.click()
    window.setTimeout(() => { URL.revokeObjectURL(url) }, 1000)
  }

  const refreshLive = () => { network.refresh(); groups.refresh() }
  const openAssets = useCallback(() => {
    setAssetsOpen(true)
    window.requestAnimationFrame(() => {
      assetsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
    })
  }, [])
  const activeRevision = config.data?.activeRevision ?? 0

  return <div className="space-y-4">
    {network.notice}{groups.notice}
    {exportError && <RefusalBanner action="Export JSON" error={exportError} />}
    {config.notice}
    {config.data && <ConfigEditor
      key={operation.committed}
      summary={config.data}
      liveGroups={groups.data ?? []}
      disabled={disabled || !config.fresh}
      submit={operation.submit}
      imported={imported}
      clearImport={() => { load(null) }}
      {...(canImport ? { onOpenImport: () => { setImportOpen(true) } } : {})}
      {...(canExport ? { onExport: () => { void handleExport() } } : {})}
      exporting={exporting}
      operationBanner={operation.panel}
      operationLocked={operation.locked}
      engineHeader={network.data && <EngineRuntimeHeader status={network.data} disabled={disabled || !network.fresh} refresh={refreshLive} />}
      onRefreshLive={refreshLive}
      {...(stagedSetupDraft ? { stagedSetupDraft } : {})}
      {...(consumeStagedSetupDraft ? { consumeStagedSetupDraft } : {})}
      installedGeodata={geo.data?.installed ?? []}
      installedProxyProviders={providers.data?.proxyProviders ?? []}
      installedRuleProviders={providers.data?.ruleProviders ?? []}
      onOpenAssets={openAssets}
    />}
    {canImport && importOpen && <ImportPreview close={() => { setImportOpen(false) }} load={snap => { load(snap); setImportOpen(false) }} />}
    {history.notice}
    {history.data && (activeRevision > 0 || history.data.length > 0) && <Revisions rows={history.data} revision={activeRevision}
      disabled={disabled || !history.fresh || !config.fresh} submit={operation.submit} />}
    <Assets disabled={disabled} geo={geo} providers={providers} open={assetsOpen} onToggle={setAssetsOpen} detailsRef={assetsRef} />
  </div>
}
