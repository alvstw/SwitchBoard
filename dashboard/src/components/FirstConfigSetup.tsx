import { useEffect, useMemo, useRef, useState, type DragEvent, type ReactNode } from 'react'
import {
  canonicalEnums as e, type ApiResult, type ApplyConfigRequest, type ConfigImportPreviewDto,
  type ExitFields, type MaterializedAssetDto, type SecretChangeDto, type ValidationResponse,
} from '../api.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { hasCapability } from '../lib/permissions.ts'
import type { StagedSetupDraft } from '../pages/types.ts'
import { Badge } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { CliHint } from '../ui/CliHint.tsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import { createClientRequestKey, setSecretChange, validSecretChangesForConfig } from './configEditorModel.ts'
import { parseSnapshot } from './configEditorSchema.ts'
import { EditExit, ExitCredential, formBoxClass } from './configFormFields.tsx'
import {
  createDefaultStarterExit, createStarterSnapshot, detectMissingAssets, safeCliImportFilename,
  starterSummary, type StarterPreset, type StarterTrafficChoice,
} from './starterConfig.ts'

type SetupTab = 'build' | 'import'

const MAX_YAML_BYTES = 4 * 1024 * 1024

const presetCards: readonly { id: StarterPreset; title: string; subtitle: string }[] = [
  { id: 'proxy-all', title: 'Proxy all traffic', subtitle: 'Route internet through your proxy; bypass LAN and *.local directly.' },
  { id: 'direct-default', title: 'Direct by default', subtitle: 'Keep traffic direct except domains and apps you add to Proxy.' },
  { id: 'direct-only', title: 'Direct only', subtitle: 'Start Managed Network and DNS with no proxy; add proxies later.' },
]

export function FirstConfigSetup({
  disabled, operationBanner, installedGeodata, installedProxyProviders, installedRuleProviders,
  onOpenAssets, onSubmitConfig, onOpenInEditor,
}: {
  disabled: boolean
  operationBanner?: ReactNode
  installedGeodata: readonly MaterializedAssetDto[]
  installedProxyProviders: readonly MaterializedAssetDto[]
  installedRuleProviders: readonly MaterializedAssetDto[]
  onOpenAssets?: () => void
  onSubmitConfig: (input: ApplyConfigRequest) => void
  onOpenInEditor: (draft: StagedSetupDraft) => void
}) {
  const { api, session } = useSession()
  const canWrite = hasCapability(session, 'network.config.write')
  const canImport = hasCapability(session, 'network.config.import')

  const [tab, setTab] = useState<SetupTab>('build')
  const [preset, setPreset] = useState<StarterPreset>('proxy-all')
  const [trafficChoice, setTrafficChoice] = useState<StarterTrafficChoice>('tun-guard')
  const [firstExit, setFirstExit] = useState<ExitFields>(() => createDefaultStarterExit())
  const [changes, setChanges] = useState<SecretChangeDto[]>([])
  const [credEpoch, setCredEpoch] = useState(0)
  const [checking, setChecking] = useState(false)
  const [validation, setValidation] = useState<ApiResult<ValidationResponse>>()
  const [pendingApply, setPendingApply] = useState<{
    source: 'starter' | 'import'
    request: ApplyConfigRequest
    warnings: readonly string[]
  } | null>(null)

  // Inline YAML import & preflight state (pasted YAML stays uncontrolled so plaintext secrets never linger in state).
  const fileInputRef = useRef<HTMLInputElement>(null)
  const mountedRef = useRef(true)
  const actionEpochRef = useRef(0)
  const latestDisabledRef = useRef(disabled)
  const [dragging, setDragging] = useState(false)
  const [pasteOpen, setPasteOpen] = useState(false)
  const [fileName, setFileName] = useState<string | null>(null)
  const [fileBytes, setFileBytes] = useState<number | null>(null)
  const [importBusy, setImportBusy] = useState(false)
  const [importProblem, setImportProblem] = useState('')
  const [importResult, setImportResult] = useState<ApiResult<ConfigImportPreviewDto>>()
  const [importApplying, setImportApplying] = useState(false)
  const [importValidation, setImportValidation] = useState<ApiResult<ValidationResponse>>()

  useEffect(() => {
    mountedRef.current = true
    return () => { mountedRef.current = false }
  }, [])
  useEffect(() => { latestDisabledRef.current = disabled }, [disabled])

  const locked = disabled || checking || importApplying

  const needsExit = preset !== 'direct-only'
  const buildSnapshot = useMemo(
    () => createStarterSnapshot({ preset, trafficChoice, firstExit: needsExit ? firstExit : null }),
    [preset, trafficChoice, needsExit, firstExit],
  )
  const buildChanges = useMemo(
    () => needsExit ? changes.filter(c => c.ownerKind === 'Exit' && c.ownerId === firstExit.id) : [],
    [needsExit, changes, firstExit.id],
  )
  const buildSummary = useMemo(
    () => starterSummary(preset, trafficChoice, firstExit.name),
    [preset, trafficChoice, firstExit.name],
  )

  const preview = importResult?.ok ? importResult.data : undefined
  const parsedImport = useMemo(
    () => preview?.valid ? parseSnapshot(preview.canonicalSnapshotJson) : null,
    [preview],
  )
  const missingAssets = useMemo(
    () => parsedImport
      ? detectMissingAssets({
          snapshot: parsedImport,
          installedGeodata,
          installedProxyProviders,
          installedRuleProviders,
        })
      : null,
    [parsedImport, installedGeodata, installedProxyProviders, installedRuleProviders],
  )
  const hasMissingAssets = !!missingAssets && (
    missingAssets.missingGeodata.length > 0
    || missingAssets.missingProxyProviders.length > 0
    || missingAssets.missingRuleProviders.length > 0
  )

  function handleExitChange(next: ExitFields) {
    setValidation(undefined)
    if (next.protocol !== firstExit.protocol) {
      setFirstExit({ ...next, hasSecret: false })
      setChanges(prev => setSecretChange(prev, { ownerId: firstExit.id, ownerKind: 'Exit', action: 'Keep' }))
    } else {
      setFirstExit(next)
    }
  }

  async function validateAndStartStarter() {
    if (locked || importBusy || !canWrite || !validSecretChangesForConfig(buildSnapshot, buildChanges)) return
    const epoch = ++actionEpochRef.current
    setChecking(true)
    setValidation(undefined)
    const response = await api.validateNetworkConfig(JSON.stringify(buildSnapshot), undefined, buildChanges)
    if (!mountedRef.current || epoch !== actionEpochRef.current) return
    setChecking(false)
    setValidation(response)
    if (!response.ok || !response.data.valid || latestDisabledRef.current) return
    setPendingApply({
      source: 'starter',
      request: {
        canonicalSnapshotJson: JSON.stringify(buildSnapshot),
        summary: preset === 'direct-only' ? 'Initial direct configuration' : `Initial configuration (${firstExit.name.trim() || 'primary-proxy'})`,
        expectedActiveRevision: 0,
        clientRequestKey: createClientRequestKey(),
        secretChanges: buildChanges,
      },
      warnings: response.data.warnings,
    })
  }

  async function runImportPreview(raw: string, sourceName: string | null, epoch: number) {
    const byteLength = new TextEncoder().encode(raw).length
    if (!raw.trim() || byteLength > MAX_YAML_BYTES) {
      if (mountedRef.current && epoch === actionEpochRef.current) {
        setImportBusy(false)
        setImportProblem('Choose a readable YAML file or paste YAML, up to 4 MiB.')
      }
      return
    }
    if (latestDisabledRef.current) {
      if (mountedRef.current && epoch === actionEpochRef.current) setImportBusy(false)
      return
    }
    setFileName(sourceName)
    setFileBytes(byteLength)
    const result = await api.importNetworkConfigPreview(raw)
    if (!mountedRef.current || epoch !== actionEpochRef.current) return
    setImportBusy(false)
    setImportResult(result)
  }

  async function parseYamlPayload(raw: string, sourceName: string | null) {
    if (locked || importBusy || !canImport) return
    const epoch = ++actionEpochRef.current
    setImportProblem('')
    setImportResult(undefined)
    setImportValidation(undefined)
    setImportBusy(true)
    await runImportPreview(raw, sourceName, epoch)
  }

  async function handlePickedFile(file: File | undefined) {
    if (fileInputRef.current) fileInputRef.current.value = ''
    if (!file || locked || importBusy || !canImport) return
    setImportProblem('')
    setImportResult(undefined)
    setImportValidation(undefined)
    if (file.size > MAX_YAML_BYTES) {
      setImportProblem('YAML file exceeds the 4 MiB limit.')
      return
    }
    const epoch = ++actionEpochRef.current
    setImportBusy(true)
    try {
      const raw = await file.text()
      if (!mountedRef.current || epoch !== actionEpochRef.current) return
      await runImportPreview(raw, file.name, epoch)
    } catch {
      if (!mountedRef.current || epoch !== actionEpochRef.current) return
      setImportBusy(false)
      setImportProblem('Could not read the selected file. Choose a readable YAML file.')
    }
  }

  function handleDrop(event: DragEvent<HTMLDivElement>) {
    event.preventDefault()
    setDragging(false)
    if (locked || importBusy || !canImport) return
    const file = event.dataTransfer.files[0]
    void handlePickedFile(file)
  }

  async function validateAndStartImported() {
    if (!parsedImport || locked || importBusy || !canWrite) return
    const epoch = ++actionEpochRef.current
    setImportApplying(true)
    setImportValidation(undefined)
    const response = await api.validateNetworkConfig(JSON.stringify(parsedImport), undefined, [])
    if (!mountedRef.current || epoch !== actionEpochRef.current) return
    setImportApplying(false)
    setImportValidation(response)
    if (!response.ok || !response.data.valid || latestDisabledRef.current) return
    setPendingApply({
      source: 'import',
      request: {
        canonicalSnapshotJson: JSON.stringify(parsedImport),
        summary: `Imported ${safeCliImportFilename(fileName)}`,
        expectedActiveRevision: 0,
        clientRequestKey: createClientRequestKey(),
        secretChanges: [],
      },
      warnings: response.data.warnings,
    })
  }

  function resetImport() {
    actionEpochRef.current += 1
    setPendingApply(null)
    setImportResult(undefined)
    setImportProblem('')
    setImportValidation(undefined)
    setFileName(null)
    setFileBytes(null)
    setPasteOpen(false)
    if (fileInputRef.current) fileInputRef.current.value = ''
  }

  const cliCommand = `switchboard network config import ${safeCliImportFilename(fileName)} --apply`
  const buildSecretsValid = validSecretChangesForConfig(buildSnapshot, buildChanges)

  return <div className="space-y-4">
    <div className="seg" role="tablist" aria-label="First configuration setup mode">
      <button type="button" role="tab" aria-selected={tab === 'build'} disabled={locked || importBusy}
        onClick={() => { actionEpochRef.current += 1; setTab('build'); setPasteOpen(false) }}>
        Build it now
      </button>
      {canImport && <button type="button" role="tab" aria-selected={tab === 'import'} disabled={locked || importBusy}
        onClick={() => { actionEpochRef.current += 1; setTab('import') }}>
        Import YAML
      </button>}
    </div>

    {operationBanner}

    {tab === 'build' && <div className="space-y-4">
      <div className="space-y-1">
        <h3 className="text-sm font-semibold text-ink">1. Choose a starter routing preset</h3>
        <div className="setup-preset-grid" role="group" aria-label="Starter routing preset">
          {presetCards.map(card => <button key={card.id} type="button"
            className={'setup-preset-card' + (preset === card.id ? ' setup-preset-card-active' : '')}
            aria-pressed={preset === card.id}
            disabled={locked}
            onClick={() => { setPreset(card.id); setValidation(undefined) }}>
            <strong className="text-sm text-ink">{card.title}</strong>
            <small className="text-xs">{card.subtitle}</small>
          </button>)}
        </div>
      </div>

      <div className="between rounded-xl border border-line bg-raised px-4 py-3">
        <div>
          <strong className="block text-sm text-ink">Traffic capture</strong>
          <small className="text-xs">
            {trafficChoice === 'tun-guard'
              ? 'Captures all Mac traffic through Tunnel and blocks leaks if the engine stops.'
              : 'Routes only apps using macOS system proxy settings on port 7890.'}
          </small>
        </div>
        <div className="seg" role="group" aria-label="Starter traffic capture">
          <button type="button" aria-pressed={trafficChoice === 'tun-guard'} disabled={locked}
            onClick={() => { setTrafficChoice('tun-guard'); setValidation(undefined) }}>Tunnel + Guard</button>
          <button type="button" aria-pressed={trafficChoice === 'system-proxy'} disabled={locked}
            onClick={() => { setTrafficChoice('system-proxy'); setValidation(undefined) }}>System proxy</button>
        </div>
      </div>

      {needsExit && <fieldset disabled={locked || !canWrite} className={formBoxClass}>
        <div className="between">
          <h3 className="text-sm font-semibold text-ink">2. First proxy</h3>
          <small className="text-xs">You can add more proxies later.</small>
        </div>
        <EditExit
          exit={firstExit}
          change={handleExitChange}
          credential={<ExitCredential
            key={`${firstExit.id}:${String(firstExit.protocol)}:${String(credEpoch)}`}
            exit={firstExit}
            changes={buildChanges}
            change={next => { setChanges(next); setValidation(undefined) }}
          />}
        />
      </fieldset>}

      <div className="setup-summary-box" role="region" aria-label="Revision 1 preview">
        <span className="block text-xs text-secondary">Revision 1 preview</span>
        <span className="block text-xs">traffic: <strong className="text-ok">{buildSummary.traffic}</strong></span>
        <span className="block text-xs">routing: <strong className="text-ok">{buildSummary.routing}</strong></span>
        <span className="block text-xs">rules: <strong className="text-ok">{buildSummary.rules}</strong></span>
      </div>

      {validation && !validation.ok && <RefusalBanner action="Validate starter configuration" error={validation.error} />}
      {validation?.ok && !validation.data.valid && <div className="notice tone-alert block space-y-1">
        {validation.data.errors.map((err, i) => <p key={i} className="text-xs">{err}</p>)}
      </div>}

      <div className="between border-t border-line pt-3">
        <Button variant="ghost" disabled={locked} onClick={() => {
          onOpenInEditor({
            config: buildSnapshot,
            changes: buildChanges,
            ...(needsExit && !firstExit.server.trim() ? { openModal: 'proxy' as const } : {}),
          })
        }}>
          Customize rules, groups &amp; DNS →
        </Button>
        {canWrite && <Button variant="primary" immediate busy={checking} disabled={locked || !buildSecretsValid}
          onClick={() => { void validateAndStartStarter() }}>
          {checking ? 'Validating…' : 'Validate & Start Engine'}
        </Button>}
      </div>
    </div>}

    {tab === 'import' && canImport && <div className="space-y-4">
      {!preview ? <>
        <div
          className={'setup-dropzone' + (dragging ? ' setup-dropzone-active' : '')}
          onDragOver={ev => { ev.preventDefault(); setDragging(true) }}
          onDragLeave={() => { setDragging(false) }}
          onDrop={handleDrop}>
          <strong className="text-sm text-ink">Drop an engine <code>config.yaml</code> file here, or paste YAML</strong>
          <small className="text-xs">
            Checks structure, credentials, and required geodata before applying.
          </small>
          <input
            ref={fileInputRef}
            type="file"
            accept=".yaml,.yml"
            aria-label="Choose YAML file"
            className="sr-only"
            onChange={ev => {
              const file = ev.target.files?.[0]
              void handlePickedFile(file)
            }}
          />
          <div className="actions">
            <Button variant="primary" busy={importBusy} disabled={locked || importBusy}
              onClick={() => { fileInputRef.current?.click() }}>
              Choose YAML file
            </Button>
            <Button variant="secondary" disabled={locked || importBusy}
              onClick={() => { setPasteOpen(open => !open) }}>
              {pasteOpen ? 'Hide paste box' : 'Paste YAML'}
            </Button>
          </div>
        </div>

        {pasteOpen && <form className="space-y-2.5" onSubmit={ev => {
          ev.preventDefault()
          const form = ev.currentTarget
          const text = new FormData(form).get('yaml')
          const raw = typeof text === 'string' ? text : ''
          form.reset()
          void parseYamlPayload(raw, null)
        }}>
          <textarea
            name="yaml"
            className="w-full font-mono text-xs"
            rows={5}
            aria-label="Paste engine YAML"
            placeholder="Paste engine YAML contents here"
            autoComplete="off"
            spellCheck={false}
            disabled={locked || importBusy}
            maxLength={MAX_YAML_BYTES}
          />
          <div className="actions">
            <Button type="submit" variant="primary" busy={importBusy} disabled={locked || importBusy}>
              Check YAML
            </Button>
          </div>
        </form>}

        {importProblem && <p role="alert" className="text-xs text-alert">{importProblem}</p>}
        {importResult && !importResult.ok && <RefusalBanner action="Import YAML" error={importResult.error} />}

        <div className="space-y-1.5 border-t border-line pt-3">
          <small className="block text-xs">Or import from Terminal (imports proxy credentials automatically):</small>
          <CliHint command="switchboard network config import config.yaml --apply" />
        </div>
      </> : <div className="space-y-3 rounded-xl border border-edge bg-raised p-4">
        <div className="between">
          <div className="actions">
            <Badge tone={preview.valid ? 'ok' : 'alert'}>{preview.valid ? 'Parsed cleanly' : 'Invalid YAML'}</Badge>
            <strong className="text-sm text-ink">{fileName ?? 'Pasted YAML'}</strong>
            {fileBytes !== null && <small className="text-xs">{Math.max(1, Math.round(fileBytes / 1024))} KB</small>}
          </div>
          <Button variant="ghost" disabled={locked || importBusy} onClick={resetImport}>← Choose another file</Button>
        </div>

        {parsedImport && <>
          <div className="setup-stat-strip">
            <div className="setup-stat-box"><small>Proxy</small><strong>{parsedImport.exits.length}</strong></div>
            <div className="setup-stat-box"><small>Groups</small><strong>{parsedImport.proxyGroups.length}</strong></div>
            <div className="setup-stat-box"><small>Rules</small><strong>{parsedImport.rules.length}</strong></div>
            <div className="setup-stat-box">
              <small>Credentials</small>
              <strong className={preview.extractedSecretCount > 0 ? 'text-warn' : 'text-ok'}>
                {preview.extractedSecretCount} detected
              </strong>
            </div>
          </div>

          <small className="block text-xs">
            Traffic: <strong>{parsedImport.traffic.mode === e.TrafficMode.Tun ? 'Tunnel' : 'System proxy'}</strong>
            {' · '}Guard: <strong>{parsedImport.traffic.guardMode === e.GuardMode.GuardTunnel ? 'Protected' : 'Off'}</strong>
            {' · '}Stripped SwitchBoard-managed keys: <code>{preview.strippedManagedKeys.join(', ') || 'None'}</code>
          </small>
        </>}

        {preview.warnings.map((w, i) => <p key={i} className="text-xs text-warn">{w}</p>)}
        {preview.errors.map((err, i) => <p key={i} className="text-xs text-alert">{err}</p>)}
        {preview.valid && !parsedImport && <p role="alert" className="text-xs text-alert">Unsupported public snapshot.</p>}

        {hasMissingAssets && <div className="notice tone-warn">
          <div className="text-xs">
            <strong>Missing assets required by this config: </strong>
            {[
              missingAssets.missingGeodata.length > 0 ? `Geodata (${missingAssets.missingGeodata.join(', ')})` : '',
              missingAssets.missingProxyProviders.length > 0 ? `Proxy providers (${missingAssets.missingProxyProviders.join(', ')})` : '',
              missingAssets.missingRuleProviders.length > 0 ? `Rule providers (${missingAssets.missingRuleProviders.join(', ')})` : '',
            ].filter(Boolean).join(' · ')}
          </div>
          {onOpenAssets && <Button onClick={onOpenAssets}>Manage geodata &amp; providers</Button>}
        </div>}

        {importValidation && !importValidation.ok && <RefusalBanner action="Validate imported config" error={importValidation.error} />}
        {importValidation?.ok && !importValidation.data.valid && <div className="notice tone-alert block space-y-1">
          {importValidation.data.errors.map((err, i) => <p key={i} className="text-xs">{err}</p>)}
        </div>}

        {parsedImport && (preview.extractedSecretCount > 0 ? <div className="space-y-3 border-t border-line pt-3">
          <p className="text-xs">
            Browser preview strips proxy and provider credentials so secrets are never returned to the browser.
            Run this command in Terminal to import all {preview.extractedSecretCount} credential{preview.extractedSecretCount === 1 ? '' : 's'} automatically and start the engine, or load into the editor to enter credentials here.
          </p>
          <CliHint command={cliCommand} />
          <div className="between">
            <Button variant="secondary" disabled={locked} onClick={() => {
              const hasExits = parsedImport.exits.length > 0
              onOpenInEditor({
                config: parsedImport,
                changes: [],
                openModal: hasExits ? 'proxy' : 'settings-providers',
                notice: [hasExits
                  ? `Enter write-only credentials for imported proxies before applying (${String(preview.extractedSecretCount)} stripped from browser preview).`
                  : `Enter write-only remote provider URLs under Advanced → Providers before applying (${String(preview.extractedSecretCount)} stripped from browser preview).`],
              })
            }}>
              Load into editor (enter credentials here) →
            </Button>
          </div>
        </div> : <div className="space-y-3 border-t border-line pt-3">
          <div className="between">
            <Button variant="secondary" disabled={locked} onClick={() => {
              onOpenInEditor({ config: parsedImport, changes: [] })
            }}>
              Edit draft first →
            </Button>
            {canWrite && <Button variant="primary" immediate busy={importApplying} disabled={locked}
              onClick={() => { void validateAndStartImported() }}>
              {importApplying ? 'Validating…' : 'Validate & Start Engine'}
            </Button>}
          </div>
          <CliHint command={cliCommand} />
        </div>)}
      </div>}
    </div>}

    {pendingApply && <ConfirmDialog open tone="primary" immediate
      title="Apply Revision 1 and start Engine?"
      confirmLabel="Apply & Start Engine"
      busy={disabled}
      onClose={() => { setPendingApply(null) }}
      onConfirm={() => {
        const target = pendingApply
        setPendingApply(null)
        onSubmitConfig(target.request)
        if (target.source === 'starter') {
          setChanges([])
          setCredEpoch(n => n + 1)
        }
      }}>
      <div className="space-y-2.5">
        <p>Summary: <strong>{pendingApply.request.summary}</strong></p>
        <p className="text-xs">Applies Revision 1 immediately and starts the engine on this Mac.</p>
        {pendingApply.warnings.map((w, i) => <p key={i} className="text-xs text-warn">{w}</p>)}
      </div>
    </ConfirmDialog>}
  </div>
}
