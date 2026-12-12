import { RoutingMap, useReading } from '../components/RoutingMap.tsx'
import { useSession } from '../frame/SessionContext.tsx'
import { destinationLabel, engineLabels, guardLabels, recoveryLabels } from '../lib/address.ts'
import { hasCapability } from '../lib/permissions.ts'
import { formatUtc } from '../lib/time.ts'
import { Badge } from '../ui/Badge.tsx'
import { Button } from '../ui/Button.tsx'
import { Card } from '../ui/Card.tsx'
import { Kv } from '../ui/Kv.tsx'
import type { PageProps } from './types.ts'

export function OverviewPage({ navigate }: PageProps) {
  const { api, session, networkTick, routingTick, machineTick, platformTick, configTick } = useSession()
  const network = useReading(api.getNetworkStatus, networkTick, 'Managed Network')
  const map = useReading(api.getRoutingMap, routingTick, 'routing paths')
  const guard = useReading(api.getGuardStatus, networkTick, 'Guard')
  const recovery = useReading(api.getRecoveryStatus, networkTick, 'Recovery')
  const posture = useReading(api.getMachinePosture, machineTick, 'Mac Security')
  const update = useReading(api.getUpdateStatus, platformTick, 'release status')
  const config = useReading(api.getNetworkConfig, configTick, 'proxy port', hasCapability(session, 'network.config.read_summary'))
  const n = network.data, mac = posture.data, release = update.data
  const state = guard.data?.phase ?? n?.guardPhase
  const mode = recovery.data?.mode ?? n?.recoveryMode
  const traffic = n?.trafficMode ?? config.data?.trafficMode
  const port = config.data?.activeRevision === n?.activeRevision ? config.data?.proxyPort : null
  const jump = (target: 'security' | 'config' | 'recovery' | 'audit') =>
    <Button variant={target === 'config' ? 'primary' : 'ghost'} onClick={() => { navigate(target) }}>
      {target === 'config' ? 'Configure' : destinationLabel(target)} →
    </Button>
  return <div className="space-y-4">
    <Card title="Managed Network" actions={<div className="actions">{jump('config')}{jump('recovery')}{jump('security')}</div>}>
      {network.notice}{config.notice}
      <div className="between">
        <div>Engine <Badge tone={n?.enginePhase === 'Running' ? 'ok' : 'warn'}>{n ? engineLabels[n.enginePhase] : '—'}</Badge></div>
        <strong>{traffic === 'Tun' ? 'Tunnel' : traffic === 'SystemProxy' ? 'System proxy' : 'Traffic mode unavailable'}</strong>
        <span>Active revision <strong>{n?.activeRevision ?? '—'}</strong></span>
        <span>Guard <strong>{state ? guardLabels[state] : '—'}</strong></span>
        <span>Recovery <strong>{mode ? recoveryLabels[mode] : '—'}</strong></span>
        {port != null && <span>Proxy port <strong>{port || 'Disabled'}</strong></span>}
      </div>
      {!hasCapability(session, 'network.config.read_detail') && <small>Configuration details require Administer.</small>}
    </Card>
    {map.notice}
    {map.data && <RoutingMap key={map.data.snapshotId} snapshot={map.data} refresh={map.refresh} disabled={!map.fresh} />}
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
        <Kv rows={[[ 'Diagnosis', recovery.data?.healthPhase ?? n?.healthPhase], ['Guard', state && guardLabels[state]],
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
  </div>
}
