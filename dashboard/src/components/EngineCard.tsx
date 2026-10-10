import type { EngineStatus } from '../api.ts'
import { describeFailure } from '../api.ts'
import type { Resource } from '../useResource.ts'

export function EngineCard({ engine }: { engine: Resource<EngineStatus> }) {
  const status = engine.data

  return (
    <section>
      <h2>Engine</h2>
      {engine.error !== null && <p className="failure">{describeFailure(engine.error, 'Observe')}</p>}
      {status !== null && (
        <>
          {/* SwitchBoard's tokens guard the engine only while nothing else can reach its controller. */}
          {!status.controller.isExclusive && (
            <p className="warning">
              The engine&apos;s own controller can be reached without SwitchBoard (exposure: {status.controller.exposure}). Anything on
              this machine can steer the engine directly.
            </p>
          )}
          <dl>
            <dt>Version</dt>
            <dd>{status.version}</dd>
            <dt>Mode</dt>
            <dd>{status.mode}</dd>
            <dt>Tunnel</dt>
            <dd>{status.tunnel.enabled ? `on, ${status.tunnel.device ?? 'no device'} (${status.tunnel.stack ?? 'unknown stack'})` : 'off'}</dd>
            <dt>Proxy port</dt>
            <dd>
              {status.inbound.mixedPort}
              {status.inbound.allowLan ? ', open to the LAN' : ', this machine only'}
            </dd>
            <dt>Outbound interface</dt>
            <dd>{status.outboundInterface ?? 'not reported'}</dd>
            <dt>IPv6</dt>
            <dd>{status.ipv6Enabled ? 'on' : 'off'}</dd>
            <dt>Controller</dt>
            <dd>
              {status.controller.transport}, {status.controller.exposure}
            </dd>
          </dl>
        </>
      )}
    </section>
  )
}
