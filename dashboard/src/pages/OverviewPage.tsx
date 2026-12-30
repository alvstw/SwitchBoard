import { useState } from 'react'
import type { ApiFailure } from '../api.ts'
import { useConfigOperation } from '../components/configOperation.tsx'
import { getOverviewTrafficLabel } from '../components/configPresentation.ts'
import { FirstConfigSetup } from '../components/FirstConfigSetup.tsx'
import { RoutingMap, useReading } from '../components/RoutingMap.tsx'
import { deriveFirstRunSetup } from '../components/setupModel.ts'
import { useSession } from '../frame/SessionContext.tsx'
import { destinationLabel, engineLabels, guardLabels, recoveryLabels } from '../lib/address.ts'
import { hasCapability } from '../lib/permissions.ts'
import { formatUtc } from '../lib/time.ts'
import { tip, tips } from '../lib/tooltips.ts'
import { Badge, ScopeTag } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { Card } from '../ui/Card.tsx'
import { CliHint } from '../ui/CliHint.tsx'
import { ConfirmDialog } from '../ui/ConfirmDialog.tsx'
import { Kv } from '../ui/Kv.tsx'
import { RefusalBanner } from '../ui/RefusalBanner.tsx'
import type { PageProps } from './types.ts'

type FocusedStep = 1 | 2 | 3

export function OverviewPage({
  navigate, openConfigWithDraft, openConfigAssets,
  setupSkipped = false, setSetupSkipped, watchDismissed = false, setWatchDismissed,
}: PageProps) {
  const { api, session, networkTick, routingTick, machineTick, platformTick, configTick, connection } = useSession()
  const operation = useConfigOperation()
  const [localSkipped, setLocalSkipped] = useState(false)
  const [localWatchDismissed, setLocalWatchDismissed] = useState(false)
  const [focusedStep, setFocusedStep] = useState<FocusedStep>(1)
  const [watchBusy, setWatchBusy] = useState(false)
  const [watchConfirm, setWatchConfirm] = useState<{ alsoExitFocused: boolean } | null>(null)
  const [watchError, setWatchError] = useState<ApiFailure>()

  const skipped = setSetupSkipped ? setupSkipped : localSkipped
  const dismissedWatch = setWatchDismissed ? watchDismissed : localWatchDismissed

  const canWriteConfig = hasCapability(session, 'network.config.write')
  const canReadTampering = hasCapability(session, 'machine.tampering.read')
  const canWriteRecovery = hasCapability(session, 'network.recovery.write')

  const network = useReading(api.getNetworkStatus, [networkTick, operation.refresh].join('/'), 'Managed Network')
  const hasActiveConfig = (network.data?.activeRevision ?? 0) > 0
  const map = useReading(api.getRoutingMap, routingTick, 'routing paths', hasActiveConfig)
  const guard = useReading(api.getGuardStatus, networkTick, 'Guard')
  const recovery = useReading(api.getRecoveryStatus, networkTick, 'Recovery')
  const posture = useReading(api.getMachinePosture, machineTick, 'Mac Security')
  const tampering = useReading(api.getMachineTampering, machineTick, 'tampering baseline', canReadTampering)
  const update = useReading(api.getUpdateStatus, platformTick, 'release status')
  const config = useReading(api.getNetworkConfig, configTick, 'proxy port', hasCapability(session, 'network.config.read_summary'))

  const needsSetupAssets = network.data?.activeRevision === 0 && canWriteConfig && !skipped
  const geo = useReading(api.getGeodataStatus, configTick, 'geodata', needsSetupAssets)
  const providers = useReading(api.getProvidersStatus, configTick, 'providers', needsSetupAssets)

  const n = network.data, mac = posture.data, release = update.data, tamper = tampering.data
  const state = guard.data?.phase ?? n?.guardPhase
  const mode = recovery.data?.mode ?? n?.recoveryMode
  const traffic = n?.trafficMode ?? config.data?.trafficMode
  const port = config.data?.activeRevision === n?.activeRevision ? config.data?.proxyPort : null

  const setup = deriveFirstRunSetup({
    activeRevision: n?.activeRevision,
    enginePhase: n?.enginePhase,
    guardPhase: state,
    canWriteConfig,
    canReadTampering,
    tamperingPhase: tamper?.phase,
    tamperingSetCount: tamper?.sets.length ?? 0,
    recoveryMode: mode,
    canWriteRecovery,
    setupSkipped: skipped,
    watchDismissed: dismissedWatch,
  })

  function skipFocusedSetup() {
    if (setSetupSkipped) setSetupSkipped(true)
    else setLocalSkipped(true)
  }

  function resumeFocusedSetup() {
    setFocusedStep(1)
    if (setSetupSkipped) setSetupSkipped(false)
    else setLocalSkipped(false)
  }

  function dismissWatchStep() {
    if (setWatchDismissed) setWatchDismissed(true)
    else setLocalWatchDismissed(true)
  }

  async function enableWatch(alsoExitFocused = false) {
    if (watchBusy || connection !== 'live' || !canWriteRecovery) return
    setWatchBusy(true)
    setWatchError(undefined)
    const result = await api.setRecoveryMode('Watch')
    setWatchBusy(false)
    if (!result.ok) {
      setWatchError(result.error)
      return
    }
    recovery.refresh()
    network.refresh()
    if (alsoExitFocused) skipFocusedSetup()
  }

  const jump = (target: 'security' | 'engine' | 'config' | 'recovery' | 'audit') =>
    <Button variant="ghost" tooltip={tips.nav[target]} tooltipAlign="end" onClick={() => { navigate(target) }}>
      {target === 'config' ? 'Configure' : destinationLabel(target)} →
    </Button>

  const watchConfirmDialog = watchConfirm && <ConfirmDialog open immediate title="Enable Watch recovery mode?"
    confirmLabel="Enable Watch" busy={watchBusy || connection !== 'live'}
    onClose={() => { setWatchConfirm(null) }}
    onConfirm={() => {
      const target = watchConfirm
      setWatchConfirm(null)
      void enableWatch(target.alsoExitFocused)
    }}>
    <div className="space-y-2.5">
      <p>Applies immediately. Watch mode runs read-only connectivity probes and diagnoses faults without restarting the engine automatically.</p>
      <CliHint command="switchboard network recovery mode set Watch" />
    </div>
  </ConfirmDialog>

  // Direction B: Focused 3-step setup flow before Revision 1 is applied.
  if (setup.mode === 'focused') {
    const tamperingCount = tamper?.sets.length ?? 8
    const disabled = connection !== 'live' || operation.locked
    return <div className="space-y-4">
      <div className="setup-header-row">
        <div>
          <h2 className="text-lg font-semibold tracking-tight">Set up SwitchBoard</h2>
          <p className="text-xs">Complete these steps to start Managed Network and protect this Mac.</p>
        </div>
        <Button variant="ghost" disabled={operation.locked} onClick={skipFocusedSetup}>Skip to dashboard →</Button>
      </div>

      <div className="setup-steps-bar" role="tablist" aria-label="First-time setup steps">
        <button type="button" role="tab" aria-selected={focusedStep === 1}
          className={'setup-step-pill' + (focusedStep === 1 ? ' setup-step-pill-current' : setup.networkDone ? ' setup-step-pill-done' : '')}
          onClick={() => { setFocusedStep(1) }}>
          <span className="setup-step-num">{setup.networkDone ? '✓' : '1'}</span>
          <span>Network config</span>
        </button>
        {setup.tamperingRequired && <button type="button" role="tab" aria-selected={focusedStep === 2}
          className={'setup-step-pill' + (focusedStep === 2 ? ' setup-step-pill-current' : setup.tamperingDone ? ' setup-step-pill-done' : '')}
          onClick={() => { setFocusedStep(2) }}>
          <span className="setup-step-num">{setup.tamperingDone ? '✓' : '2'}</span>
          <span>Tampering baseline</span>
        </button>}
        {setup.watchOffered && <button type="button" role="tab" aria-selected={focusedStep === 3}
          className={'setup-step-pill' + (focusedStep === 3 ? ' setup-step-pill-current' : setup.watchDone ? ' setup-step-pill-done' : '')}
          onClick={() => { setFocusedStep(3) }}>
          <span className="setup-step-num">{setup.watchDone ? '✓' : '3'}</span>
          <span>Connectivity watch</span>
        </button>}
      </div>

      {operation.panel}

      {focusedStep === 1 && <Card className="setup-card-ok">
        <div className="setup-header-row">
          <div>
            <h2>Step 1 · Add your first Managed Network configuration</h2>
            <p className="text-xs">Start from a preset or import an existing engine YAML file.</p>
          </div>
          {(setup.tamperingRequired || setup.watchOffered) && <Button variant="ghost"
            onClick={() => { setFocusedStep(setup.tamperingRequired ? 2 : 3) }}>
            Next step →
          </Button>}
        </div>
        <FirstConfigSetup
          disabled={disabled}
          installedGeodata={geo.data?.installed ?? []}
          installedProxyProviders={providers.data?.proxyProviders ?? []}
          installedRuleProviders={providers.data?.ruleProviders ?? []}
          onOpenAssets={() => {
            if (openConfigAssets) openConfigAssets()
            else navigate('config')
          }}
          onSubmitConfig={operation.submit}
          onOpenInEditor={draft => {
            if (openConfigWithDraft) openConfigWithDraft(draft)
            else navigate('config')
          }}
        />
      </Card>}

      {focusedStep === 2 && setup.tamperingRequired && <Card className={setup.tamperingDone ? 'setup-card-ok' : 'setup-card-warn'}>
        <div className="between">
          <h2>Step 2 · Pin your Mac tampering baseline</h2>
          <Badge tone={setup.tamperingDone ? 'ok' : tamper?.phase === 'AnchorMismatch' || tamper?.phase === 'Drifted' ? 'alert' : tamper ? 'warn' : 'neutral'}>
            {setup.tamperingDone ? 'Root-pinned' : tamper ? `${tamper.phase} · ${String(tamperingCount)} sets` : 'Loading…'}
          </Badge>
        </div>
        <p className="text-sm">
          {setup.tamperingDone
            ? 'Your Mac tampering baseline is pinned to Root and matched.'
            : setup.tamperingUnapproved
              ? `${String(tamperingCount)} watched macOS sets are monitored (launch items, system extensions, certificates, DNS, proxy, authorization, authentication, profiles). Approval runs in Terminal over local.sock so the browser cannot self-approve system changes. This screen updates live once pinned.`
              : `Tampering status is ${tamper?.phase ?? 'pending'}. Inspect the watched sets on Mac Security before taking action.`}
        </p>
        {setup.tamperingUnapproved && <CliHint command="switchboard machine tampering approve" />}
        <div className="between border-t border-line pt-3">
          <Button variant="ghost" onClick={() => { setFocusedStep(1) }}>← Back</Button>
          <div className="actions">
            <Button variant="ghost" onClick={() => { navigate('security') }}>Review sets →</Button>
            {setup.watchOffered
              ? <Button variant="primary" onClick={() => { setFocusedStep(3) }}>{setup.tamperingDone ? 'Continue →' : 'Do this later →'}</Button>
              : <Button variant="primary" onClick={skipFocusedSetup}>Open dashboard →</Button>}
          </div>
        </div>
      </Card>}

      {focusedStep === 3 && setup.watchOffered && <Card className="setup-card-ok">
        <div className="between">
          <h2>Step 3 · Turn on connectivity monitoring (Watch)?</h2>
          <Badge tone={setup.watchDone ? 'ok' : 'neutral'}>{setup.watchDone ? `${mode ?? 'Watch'} active` : 'Optional'}</Badge>
        </div>
        <p className="text-sm">
          Watch mode runs read-only connectivity probes and diagnoses faults without restarting the engine automatically. You can switch between Off, Watch, and Auto anytime on Recovery &amp; Guard.
        </p>
        <CliHint command="switchboard network recovery mode set Watch" />
        {watchError && <RefusalBanner action="Enable Watch mode" error={watchError} />}
        <div className="between border-t border-line pt-3">
          <Button variant="ghost" onClick={() => { setFocusedStep(setup.tamperingRequired ? 2 : 1) }}>← Back</Button>
          <div className="actions">
            {setup.watchDone ? <Button variant="primary" onClick={skipFocusedSetup}>Open dashboard →</Button>
              : <>
                  <Button variant="secondary" onClick={() => { dismissWatchStep(); skipFocusedSetup() }}>
                    Keep Off &amp; open dashboard
                  </Button>
                  <ScopeTag kind="live">Applies immediately</ScopeTag>
                  <Button variant="primary" immediate tooltip={tips.overview.enableWatch} tooltipAlign="end" busy={watchBusy} disabled={connection !== 'live'}
                    onClick={() => { setWatchConfirm({ alsoExitFocused: true }) }}>
                    Enable Watch &amp; open dashboard
                  </Button>
                </>}
          </div>
        </div>
      </Card>}
      {watchConfirmDialog}
    </div>
  }

  return <div className="space-y-4">
    {setup.mode === 'skipped' && <div className="notice tone-warn">
      <span className="text-xs">First-time setup is incomplete. Managed Network has no active configuration yet.</span>
      <Button variant="primary" onClick={resumeFocusedSetup}>Resume setup →</Button>
    </div>}

    {operation.panel}

    {/* Direction A: After Rev 1 inline live checklist until remaining steps complete or are dismissed */}
    {setup.mode === 'checklist' && <Card className="setup-card-ok">
      <div className="between">
        <div>
          <h2>Finish setting up this Mac</h2>
          <p className="text-xs">
            Managed Network is active. Finish the remaining item{setup.totalCount - setup.completedCount === 1 ? '' : 's'} below.
          </p>
        </div>
        <Badge tone="ok">{setup.completedCount} / {setup.totalCount} complete</Badge>
      </div>

      <div className="setup-progress" aria-hidden="true">
        <div className={`setup-progress-fill setup-progress-${String(setup.progressTier)}`} />
      </div>

      <div className="setup-checklist">
        <div className="setup-check-row setup-check-done">
          <div className="between">
            <div className="actions">
              <span className="setup-step-num">✓</span>
              <strong className="text-sm">Managed Network active</strong>
              <Badge tone="ok">
                Rev {n?.activeRevision ?? '—'} · {n ? engineLabels[n.enginePhase] : '—'}{state ? ` · ${guardLabels[state]}` : ''}
              </Badge>
            </div>
            <Button variant="ghost" onClick={() => { navigate('config') }}>Configure →</Button>
          </div>
        </div>

        {setup.showTamperingInChecklist && <div className={'setup-check-row' + (setup.tamperingDone ? ' setup-check-done' : ' setup-check-active')}>
          <div className="between">
            <div className="actions">
              <span className="setup-step-num">{setup.tamperingDone ? '✓' : '2'}</span>
              <strong className="text-sm">Approve Mac tampering baseline</strong>
              <Badge tone={setup.tamperingDone ? 'ok' : 'warn'}>
                {setup.tamperingDone ? 'Root-pinned' : `Unapproved · ${String(tamper?.sets.length ?? 8)} sets`}
              </Badge>
            </div>
            <Button variant="ghost" onClick={() => { navigate('security') }}>Review sets →</Button>
          </div>
          {setup.tamperingUnapproved && <>
            <p className="text-xs">Runs in Terminal over <code>local.sock</code> so the browser cannot self-approve system changes. Updates here live once pinned.</p>
            <CliHint command="switchboard machine tampering approve" />
          </>}
        </div>}

        {setup.watchOffered && !dismissedWatch && <div className={'setup-check-row' + (setup.watchDone ? ' setup-check-done' : '')}>
          <div className="between">
            <div className="actions">
              <span className="setup-step-num">{setup.watchDone ? '✓' : setup.showTamperingInChecklist ? '3' : '2'}</span>
              <strong className="text-sm">Connectivity monitoring (Watch)</strong>
              <Badge tone={setup.watchDone ? 'ok' : 'neutral'}>{setup.watchDone ? `${mode ?? 'Watch'} active` : 'Optional'}</Badge>
            </div>
            {!setup.watchDone && <div className="actions">
              <ScopeTag kind="live">Applies immediately</ScopeTag>
              <Button variant="primary" immediate tooltip={tips.overview.enableWatch} tooltipAlign="end" busy={watchBusy} disabled={connection !== 'live'}
                onClick={() => { setWatchConfirm({ alsoExitFocused: false }) }}>
                Enable Watch
              </Button>
              <Button variant="ghost" onClick={dismissWatchStep}>Keep Off</Button>
            </div>}
          </div>
          {!setup.watchDone && <>
            <p className="text-xs">Runs read-only probes and diagnoses faults without restarting the engine automatically.</p>
            <CliHint command="switchboard network recovery mode set Watch" />
          </>}
          {watchError && <RefusalBanner action="Enable Watch mode" error={watchError} />}
        </div>}
      </div>
    </Card>}

    <Card title="Managed Network" actions={<div className="actions">{jump('engine')}{jump('config')}{jump('recovery')}{jump('security')}</div>}>
      {network.notice}{config.notice}
      <div className="between">
        <div {...tip(tips.engineState.process, 'top', 'start')}>Engine <Badge tone={n?.enginePhase === 'Running' ? 'ok' : 'warn'}>{n ? engineLabels[n.enginePhase] : '—'}</Badge></div>
        <strong {...tip(tips.overview.trafficCapture)}>{getOverviewTrafficLabel(traffic ?? null, n?.activeRevision)}</strong>
        {config.data?.routingMode === 'Global' && <span {...tip(tips.engine.globalRouting)}>
          Global <strong>→ {map.data?.globalRouting?.selectedTarget ?? config.data.globalTarget ?? '—'}</strong>
        </span>}
        <span {...tip(tips.overview.activeRevision)}>Active revision <strong>{n?.activeRevision ? n.activeRevision : '—'}</strong></span>
        <span {...tip(state ? tips.guardState[state] : tips.engineState.guard)}>Guard <strong>{state ? guardLabels[state] : '—'}</strong></span>
        <span {...tip(mode ? tips.recoveryMode[mode] : tips.engineState.recovery)}>Recovery <strong>{mode ? recoveryLabels[mode] : '—'}</strong></span>
        {port != null && <span {...tip(tips.overview.proxyPort, 'top', 'end')}>Proxy port <strong>{port || 'Disabled'}</strong></span>}
      </div>
      {!hasCapability(session, 'network.config.read_detail') && <small>Configuration details require Administer.</small>}
    </Card>
    {hasActiveConfig ? <>
      {map.notice}
      {map.data && <RoutingMap key={map.data.snapshotId} snapshot={map.data} refresh={map.refresh} disabled={!map.fresh} />}
    </> : n && <Card title="Routing paths" actions={jump('config')}>
      <p>No configuration applied yet. Build or import Revision 1 on Config to inspect routing paths.</p>
    </Card>}
    <div className="card-grid">
      <Card title="This Mac" actions={jump('security')}>
        {posture.notice}
        {mac && <>
          <div className="actions">
            <Badge tone={mac.exposedCount ? 'alert' : 'neutral'}>{mac.exposedCount} exposed</Badge>
            <Badge tone="ok">{mac.protectedCount} protected</Badge>
            <Badge>{mac.notReadCount} not read</Badge><Badge>{mac.unverifiedCount} unverified</Badge>
            <Badge>{mac.notJudgedCount} not judged</Badge>
          </div>
          {mac.exposedCount > 0 && <p className="text-alert">{mac.readings.filter(r => r.standing === 'Exposed')
            .slice(0, 3).map(r => r.name).join(' · ')}</p>}
          <small>Last scan · {formatUtc(mac.lastScanAtUtc)}</small>
        </>}
      </Card>
      <Card title="Monitor" actions={jump('recovery')}>
        {recovery.notice}{guard.notice}
        <Kv rows={[['Diagnosis', recovery.data?.healthPhase ?? n?.healthPhase], ['Guard', state && guardLabels[state]],
          ['Recovery', mode && recoveryLabels[mode]], ['Phase', recovery.data?.phase ?? n?.recoveryPhase]]} />
        {recovery.data?.healthDetail && <p>{recovery.data.healthDetail}</p>}
        {recovery.data?.circuitTripped && <Badge tone="alert">Recovery circuit tripped</Badge>}
      </Card>
      {update.notice}
      {release && (release.availableVersion || release.lastError) && <Card title="Release" actions={jump('audit')}>
        <div className="between"><strong>{release.currentVersion ?? 'Unknown'} → {release.availableVersion ?? 'Unknown'}</strong>
          <Badge tone={release.signatureVerified ? 'ok' : 'warn'}>{release.signatureVerified ? 'Signature verified' : 'Signature unverified'}</Badge>
        </div>
        {release.lastError && <p className="text-alert">{release.lastError}</p>}
        <p className="whitespace-pre-wrap">{release.releaseNotesSummary}</p>
      </Card>}
    </div>
    {watchConfirmDialog}
  </div>
}
