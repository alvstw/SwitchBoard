import { useCallback, useEffect, useState } from 'react'
import type {
  Api, ApiFailure, ApiResult, ApplyConfigRequest, ConfigApplyResultDto, ConfigImportPreviewDto,
  ConfigOperationStatusDto, ConfigSnapshot, GeodataKind, MaterializedAssetDto, NetworkStatusDto, ProxyGroupSummaryDto,
  RevisionSummary, RollbackRequest,
} from '../api.ts'
import { ConfigEditor } from '../components/ConfigEditor.tsx'
import { createClientRequestKey } from '../components/configEditorModel.ts'
import { parseSnapshot } from '../components/configEditorSchema.ts'
import { LiveSelection, useReading } from '../components/RoutingMap.tsx'
import { useSession } from '../frame/SessionContext.tsx'
import { engineLabels } from '../lib/address.ts'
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

type Action = 'Start' | 'Stop' | 'Reload' | 'Restart'
function Engine({ status, disabled, refresh }: { status: NetworkStatusDto; disabled: boolean; refresh: () => void }) {
  const { api, session } = useSession()
  const [confirm, setConfirm] = useState<Action>()
  const [busy, setBusy] = useState<Action>()
  const [result, setResult] = useState<ApiResult<undefined>>()
  const commands = { Start: api.startEngine, Stop: api.stopEngine, Reload: api.reloadEngine, Restart: api.restartEngine }
  async function run(action: Action) {
    if (busy || disabled || !hasCapability(session, 'network.engine.control')) return
    setBusy(action)
    setConfirm(undefined)
    setResult(undefined)
    setResult(await commands[action]())
    setBusy(undefined)
    refresh()
  }
  return <Card title="Engine" actions={<Badge tone={status.enginePhase === 'Running' ? 'ok' : 'warn'}>{engineLabels[status.enginePhase]}</Badge>}>
    <div className="between">
      <p>Active revision {status.activeRevision || '—'} · {status.revisionPhase} · Generation {status.engineGeneration}</p>
      {hasCapability(session, 'network.engine.control') && <div className="actions">
        {(['Start', 'Reload', 'Restart', 'Stop'] as const).map(action => <Button key={action}
          disabled={disabled || !!busy} busy={action === busy} variant={action === 'Stop' ? 'danger' : 'secondary'}
          onClick={() => {
            if (action === 'Stop' || action === 'Restart') setConfirm(action)
            else void run(action)
          }}>{action}</Button>)}
      </div>}
    </div>
    {result && (result.ok ? <p role="status">Command accepted. Check the Engine state above.</p>
      : <RefusalBanner action="Engine control" error={result.error} />)}
    {confirm && <ConfirmDialog open title={confirm + ' Engine?'} confirmLabel={confirm} danger busy={disabled}
      onConfirm={() => { void run(confirm) }} onClose={() => { setConfirm(undefined) }}>
      <p>Active connections may be interrupted. Check Guard coverage before continuing.</p>
      <CliHint command={'switchboard network engine ' + confirm.toLowerCase()} />
    </ConfirmDialog>}
  </Card>
}

function DelayTest({ exits, disabled }: { exits: string[]; disabled: boolean }) {
  const { api, session } = useSession()
  const [name, setName] = useState('')
  const [url, setUrl] = useState('')
  const [busy, setBusy] = useState(false)
  const [outcome, setOutcome] = useState<ApiResult<number>>()
  const exit = exits.includes(name) ? name : exits[0]
  async function test() {
    if (!exit || disabled || busy || !hasCapability(session, 'network.routing.delay')) return
    setBusy(true)
    setOutcome(undefined)
    setOutcome(await api.testExitDelay(exit, url.trim()))
    setBusy(false)
  }
  return <form className="space-y-2" onSubmit={ev => { ev.preventDefault(); void test() }}>
    <div className="actions">
      <select disabled={busy} aria-label="Exit for delay test" value={exit ?? ''} onChange={ev => {
        setName(ev.target.value); setOutcome(undefined)
      }}>{exits.map(member => <option key={member}>{member}</option>)}</select>
      <input disabled={busy} aria-label="HTTPS probe URL" type="url" autoComplete="off" required pattern="https://.+"
        placeholder="HTTPS probe URL" value={url} onChange={ev => { setUrl(ev.target.value); setOutcome(undefined) }} />
      <Button type="submit" disabled={!exit || disabled} busy={busy}>Test exit delay</Button>
      {outcome?.ok && <Badge tone="ok">{outcome.data} ms</Badge>}
    </div>
    {outcome && !outcome.ok && <RefusalBanner action="Test exit delay" error={outcome.error} />}
  </form>
}

function LiveGroups({ groups, disabled, refresh }: { groups: ProxyGroupSummaryDto[]; disabled: boolean; refresh: () => void }) {
  const { session } = useSession()
  const groupNames = new Set(groups.map(g => g.name))
  const exits = Array.from(new Set(groups.flatMap(g => g.candidates)))
    .filter(name => !groupNames.has(name) && !['DIRECT', 'REJECT'].includes(name.toUpperCase()))
  return <Card title="Live proxy groups" actions={<Button variant="ghost" onClick={refresh}>Refresh</Button>}>
    {!groups.length && <p>No proxy groups configured.</p>}
    {groups.map(group => <div className="between border-t border-line pt-3" key={group.id}>
      <div><strong>{group.name}</strong> · {group.kind} <Badge>{group.selectionSource}</Badge>
        <p>{group.selectedProxy || 'No selection'}
          {group.selectedProxy !== group.resolvedExit && <> → {group.resolvedExit ?? group.resolutionStatus}</>}</p>
        <details><summary>{group.candidates.length} members</summary><p>{group.candidates.join(' · ')}</p></details>
      </div>
      {group.kind === 'Select' && <LiveSelection group={group} disabled={disabled} refresh={refresh} />}
    </div>)}
    {exits.length > 0 && hasCapability(session, 'network.routing.delay') &&
      <DelayTest key={JSON.stringify(exits)} exits={exits} disabled={disabled} />}
  </Card>
}

interface Submission {
  key: string
  response: Promise<ApiResult<ConfigApplyResultDto>>
}

// Remember only the caller's receipt while navigating within this session. Never replay a write.
const outstanding = new WeakMap<Api, Submission>()

function useOperation() {
  const { api, configTick, session } = useSession()
  const [request, setRequest] = useState(() => outstanding.get(api))
  const [observation, setObservation] = useState<{ status: ConfigOperationStatusDto; tick: number }>()
  const status = observation?.status
  const [error, setError] = useState<ApiFailure>()
  const [accepted, setAccepted] = useState<ConfigApplyResultDto>()
  const [refresh, setRefresh] = useState(0)
  const [retry, setRetry] = useState(0)
  const [committed, setCommitted] = useState('')
  const pending = !!request && (!status || status.outcome === 'Pending')
  const locked = pending || status?.outcome === 'RollbackFailed'
  function submit(input: ApplyConfigRequest | RollbackRequest) {
    const apply = 'canonicalSnapshotJson' in input
    if (locked || outstanding.has(api) || !hasCapability(session, apply ? 'network.config.write' : 'network.config.rollback')) return
    const job = { key: input.clientRequestKey, response: apply ? api.applyNetworkConfig(input) : api.rollbackNetworkConfig(input) }
    outstanding.set(api, job)
    setRequest(job)
    setAccepted(undefined)
    setObservation(undefined)
    setError(undefined)
  }
  useEffect(() => {
    if (!request || !pending) return
    let current = true
    const cancelled = () => !current
    let timer: number | undefined
    const job = request
    async function follow() {
      const response = await job.response
      if (cancelled()) return
      if (response.ok) setAccepted(response.data)
      else if (['validation', 'forbidden', 'unauthorized', 'conflict'].includes(response.error.kind)) {
        setError(response.error)
        outstanding.delete(api)
        setRequest(undefined)
        setRefresh(n => n + 1)
        return
      }
      const id = response.ok ? response.data.operationId : undefined
      const read = id ? await api.getConfigOperation(id) : await api.getConfigOperationByKey(job.key)
      if (cancelled()) return
      if (!read.ok) {
        setError(read.error)
        if (read.error.kind === 'network' || read.error.kind === 'unavailable')
          timer = window.setTimeout(() => { void follow() }, 5000)
        return
      }
      const next = read.data
      if (!next.operationId || !Number.isSafeInteger(next.operationVersion)
        || !['Pending', 'Rejected', 'RolledBack', 'RollbackFailed', 'Committed'].includes(next.outcome)
        || (id && next.operationId !== id) || (status && status.operationId !== next.operationId)) {
        setError({ kind: 'protocol', code: 'ProtocolViolation', message: 'Operation readback did not match the request. Check the revision before continuing.', status: read.status })
        return
      }
      setError(undefined)
      if (status && next.operationVersion < status.operationVersion) {
        timer = window.setTimeout(() => { void follow() }, 1500)
        return
      }
      if (next.outcome !== 'Pending') {
        if (next.outcome !== 'RollbackFailed') outstanding.delete(api)
        if (next.outcome === 'Committed') setCommitted(next.operationId)
        setRefresh(n => n + 1)
      }
      setObservation({ status: next, tick: configTick })
    }
    timer = window.setTimeout(() => { void follow() }, observation?.tick === configTick ? 1500 : 0)
    return () => { current = false; window.clearTimeout(timer) }
  }, [api, request, status, observation, pending, configTick, retry])
  const panel = (request || error) && <Card title="Configuration operation" actions={
    <Badge tone={status?.outcome === 'Committed' && status.liveEvidenceReady ? 'ok' : locked ? 'warn' : 'neutral'}>
      {status?.outcome ?? (accepted ? 'Accepted' : request ? 'Submitting' : 'Refused')}
    </Badge>}>
    {error && <RefusalBanner action={request ? 'Read operation' : 'Change configuration'} error={error} />}
    {error && request && <div className="between">
      <p>Outcome unknown. Request key <code>{request.key}</code>. Check the result before making another change.</p>
      <Button onClick={() => { setRetry(n => n + 1) }}>Check outcome</Button>
    </div>}
    {accepted?.warnings.map((warning, i) => <p key={i} className="text-warn">{warning}</p>)}
    {status && <div role="status">
      <p>{status.phase} · {status.outcome} · Candidate {status.candidateRevision} · Committed {status.committedRevision ?? '—'}
        {' · '}Effective {status.outcome === 'RollbackFailed' ? 'unknown' : status.effectiveRevision ?? '—'} · Previous good {status.previousGoodRevision ?? '—'}</p>
      <p>Verification window {status.verificationDurationSeconds} s · {status.liveEvidenceReady ? 'Live evidence confirmed' : 'No live confirmation'}</p>
      <small>{status.operationId} · {formatUtc(status.observedAtUtc)}</small>
      {status.failureCode && <p className="text-alert">{status.failureCode}</p>}
      {status.outcome === 'RollbackFailed' && <p className="notice tone-alert">Reconcile the effective revision on this Mac before making changes.</p>}
    </div>}
  </Card>
  return { submit, panel, locked, refresh, committed }
}

function RevisionDetail({ number, close }: { number: number; close: () => void }) {
  const { api, configTick } = useSession()
  const read = useCallback(() => api.getConfigRevisionDetail(number), [api, number])
  const { data, notice } = useReading(read, configTick, 'revision details')
  const snapshot = data && parseSnapshot(data.canonicalSnapshotJson)
  return <Dialog open title={'Revision ' + String(number)} onClose={close}>
    {notice}
    {data && <>
      <p>{data.summary}</p>
      <Kv rows={[[ 'Created', formatUtc(data.createdAtUtc)], ['By', data.createdBy], ['Available on this Mac', data.materializedOnRoot ? 'Yes' : 'No']]} />
      {snapshot ? <pre>{JSON.stringify(snapshot, null, 2)}</pre> : <p role="alert">Unsupported public snapshot.</p>}
    </>}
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
  return <Card title="Revisions">
    {!rows.length ? <p>No revisions yet.</p> : <Table caption="Configuration revisions" headers={['Revision', 'Created', 'Summary', 'Status', 'Restore']}>
      {rows.map(row => <tr key={row.revisionNumber}>
        <td>{read ? <Button onClick={() => { setInspect(row.revisionNumber) }}>{row.revisionNumber}</Button> : row.revisionNumber}</td>
        <td>{formatUtc(row.createdAtUtc)}<p>{row.createdBy}</p></td><td>{row.summary}{row.requiresRestart && <p>Restart required</p>}</td>
        <td>{row.isActive ? 'Active' : row.isPreviousGood ? 'Previous good' : row.materializedOnRoot ? 'Available' : 'Unavailable'}</td>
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
      <p>Replace active revision {rollback.from} with {rollback.to}. This may interrupt connections and discard unsaved edits.</p>
      <p>{target?.summary}</p>
      {blocked && <p>Waiting for current readings. If the revision changed, close and review again.</p>}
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
  return <Dialog open title="Import preview" onClose={close}>
    <div className="space-y-3">
      <p>Preview only. Extracted credentials are counted and discarded. To import credentials, use the command line.</p>
      <form className="space-y-3" onSubmit={event => { event.preventDefault(); void submit(event.currentTarget) }}>
        <input type="file" name="file" accept=".yaml,.yml" aria-label="YAML file" />
        <textarea className="w-full [-webkit-text-security:disc]" rows={4} name="text" placeholder="Or paste YAML"
          aria-label="Paste YAML" autoComplete="off" spellCheck={false} maxLength={4194304} />
        <Button type="submit" busy={busy}>Preview import</Button>
      </form>
      {problem && <p role="alert">{problem}</p>}
      {result && !result.ok && <RefusalBanner action="Import preview" error={result.error} />}
      {preview && <>
        <Badge tone={preview.valid ? 'ok' : 'alert'}>{preview.valid ? 'Valid' : 'Invalid'}</Badge>
        <p>Extracted credentials · {preview.extractedSecretCount}</p>
        <p>Stripped managed fields · {preview.strippedManagedKeys.join(', ') || 'None'}</p>
        {preview.warnings.map((w, i) => <p key={i} className="text-warn">{w}</p>)}
        {preview.errors.map((w, i) => <p key={i} className="text-alert">{w}</p>)}
        {preview.valid && !config && <p role="alert">Unsupported public snapshot.</p>}
        {config && <>
          <p>{config.exits.length} exits · {config.proxyGroups.length} groups · {config.rules.length} rules</p>
          <Button onClick={() => {
            // A preview's extracted credentials are absent from the active credential store.
            for (const owner of [...config.exits, ...config.proxyProviders, ...config.ruleProviders]) owner.hasSecret = false
            load(config)
          }}>Load into editor</Button>
        </>}
      </>}
      <CliHint command="switchboard network config import <file> --apply" />
    </div>
  </Dialog>
}

function Transfer({ load, disabled }: { load: (config: ConfigSnapshot) => void; disabled: boolean }) {
  const { session, api } = useSession()
  const [open, setOpen] = useState(false)
  const [error, setError] = useState<ApiFailure>()
  const [busy, setBusy] = useState(false)
  const canImport = hasCapability(session, 'network.config.import')
  const canExport = hasCapability(session, 'network.config.export')
  async function download() {
    if (busy || !canExport) return
    setBusy(true)
    setError(undefined)
    const result = await api.exportNetworkConfig()
    setBusy(false)
    if (!result.ok) { setError(result.error); return }
    if (!hasCapability(session, 'network.config.export')) return
    const json = JSON.stringify(result.data, null, 2)
    if (!parseSnapshot(json)) {
      setError({ kind: 'protocol', code: 'ProtocolViolation', message: 'Unsupported public snapshot. Download cancelled.', status: result.status })
      return
    }
    const link = document.createElement('a')
    const url = URL.createObjectURL(new Blob([json], { type: 'application/json' }))
    link.href = url
    link.download = 'switchboard-network.json'
    link.click()
    window.setTimeout(() => { URL.revokeObjectURL(url) }, 1000)
  }
  if (!canImport && !canExport) return null
  return <div className="actions">
    {canExport && <Button busy={busy} disabled={disabled} onClick={() => { void download() }}>Export JSON</Button>}
    {canImport && <Button disabled={disabled} onClick={() => { setOpen(true) }}>Import preview</Button>}
    {error && <RefusalBanner action="Export JSON" error={error} />}
    {canImport && open && <ImportPreview close={() => { setOpen(false) }} load={config => { load(config); setOpen(false) }} />}
  </div>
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

function Assets({ disabled }: { disabled: boolean }) {
  const { api, session, configTick } = useSession()
  const geo = useReading(api.getGeodataStatus, configTick, 'geodata')
  const providers = useReading(api.getProvidersStatus, configTick, 'providers')
  const [action, setAction] = useState<AssetAction>()
  const [result, setResult] = useState<MaterializedAssetDto>()
  const items = [...geo.data?.installed ?? [], ...providers.data?.proxyProviders ?? [], ...providers.data?.ruleProviders ?? []]
  const manage = hasCapability(session, 'network.assets.manage')
  return <Card title="Geodata & Providers">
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
  </Card>
}

export function ConfigPage() {
  const { api, networkTick, routingTick, configTick, connection } = useSession()
  const operation = useOperation()
  const [imported, load] = useState<ConfigSnapshot | null>(null)
  const tick = [configTick, operation.refresh].join('/')
  const network = useReading(api.getNetworkStatus, [networkTick, operation.refresh].join('/'), 'Engine')
  const config = useReading(api.getNetworkConfig, tick, 'configuration')
  const history = useReading(api.listConfigRevisions, tick, 'revisions')
  const groups = useReading(api.listProxyGroups, [routingTick, operation.refresh].join('/'), 'live proxy groups')
  const disabled = connection !== 'live' || operation.locked
  return <div className="space-y-4">
    {network.notice}
    {network.data && <Engine status={network.data} disabled={disabled || !network.fresh} refresh={() => {
      network.refresh(); groups.refresh()
    }} />}
    {operation.panel}
    {groups.notice}
    {groups.data && <LiveGroups groups={groups.data} disabled={disabled || !groups.fresh} refresh={groups.refresh} />}
    {config.notice}
    <Transfer load={load} disabled={disabled || !config.fresh} />
    {config.data && <ConfigEditor key={operation.committed} summary={config.data} disabled={disabled || !config.fresh}
      submit={operation.submit} imported={imported} clearImport={() => { load(null) }} />}
    {history.notice}
    {history.data && <Revisions rows={history.data} revision={config.data?.activeRevision ?? 0}
      disabled={disabled || !history.fresh || !config.fresh} submit={operation.submit} />}
    <Assets disabled={disabled} />
  </div>
}
