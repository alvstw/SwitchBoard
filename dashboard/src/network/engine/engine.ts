// The engine's facts, one row each, and what each means. The values are the API's own; the meanings are the
// ones the Network module's contracts give them.

import type { ControllerExposure, ControllerTransport, EngineStatus, EngineUi } from '../../api.ts'
import type { Status } from '../../lib/status.ts'
import { needsAPerson } from '../../lib/status.ts'

const ExposureMeanings: Record<ControllerExposure, string> = {
  Unknown: 'It could not be determined.',
  Closed: 'No TCP controller answers. The controller is reachable only through its Unix socket.',
  SecretProtected: 'A TCP controller answers, but only to callers that present its secret.',
  Open: 'A TCP controller answers any local process without a secret.',
}

const TransportMeanings: Record<ControllerTransport, string> = {
  Unknown: 'How SwitchBoard reaches the controller could not be determined.',
  UnixSocket: 'A Unix socket. Who may use it is decided by the permissions of the directory it lives in.',
  LoopbackTcp: 'A TCP port on the loopback interface. Every local process can connect to it.',
}

const NotKnown = 'The dashboard does not know this name. It is shown as the daemon gave it.'

export function meaningOfExposure(exposure: ControllerExposure): string {
  return Object.hasOwn(ExposureMeanings, exposure) ? ExposureMeanings[exposure] : NotKnown
}

export function meaningOfTransport(transport: ControllerTransport): string {
  return Object.hasOwn(TransportMeanings, transport) ? TransportMeanings[transport] : NotKnown
}

/**
 * The controller's status. It is as it should be only while SwitchBoard's own access control is the one way to
 * steer the engine. One that answers anybody is down as a safeguard; one behind a secret calls for attention.
 */
export function statusOfController(controller: EngineStatus['controller']): Status {
  if (controller.isExclusive) {
    return 'up'
  }

  if (controller.exposure === 'Open') {
    return 'down'
  }

  return controller.exposure === 'Unknown' ? 'unknown' : 'attention'
}

/** Said for as long as the controller can be reached without SwitchBoard. Empty while it cannot. */
export function warnOfController(controller: EngineStatus['controller']): string {
  return controller.isExclusive
    ? ''
    : `The engine’s own controller can be reached without SwitchBoard (exposure: ${controller.exposure}). Anything on this Mac can steer the engine directly.`
}

export type FactId = 'controller' | 'ui' | 'version' | 'mode' | 'tunnel' | 'inbound' | 'outboundInterface' | 'ipv6Enabled'

export interface Fact {
  id: FactId
  /** What the fact is called on screen. */
  name: string
  /** A status, where the fact is a state. A plain value has none. */
  status: Status | null
  /** The value, in the API's own words. */
  value: string
  /** What else there is to say in the row. */
  facts: string
}

/** The engine in rows: what decides who may steer it first, then what it reports about itself. */
export function factsOf(engine: EngineStatus, ui: EngineUi | null): Fact[] {
  const { controller, tunnel, inbound } = engine
  return [
    {
      id: 'controller',
      name: 'Controller',
      status: statusOfController(controller),
      value: controller.isExclusive ? 'exclusive' : 'not exclusive',
      facts: `${controller.transport} · exposure ${controller.exposure}`,
    },
    {
      id: 'ui',
      name: 'Engine UI',
      status: ui === null ? 'unknown' : ui.state === 'Open' ? 'attention' : 'idle',
      value: ui === null ? 'not read' : ui.state,
      facts: ui === null ? '' : ui.state === 'Open' ? `listens at ${ui.address ?? 'an address not reported'}` : 'nothing listens',
    },
    { id: 'version', name: 'Version', status: null, value: engine.version, facts: '' },
    { id: 'mode', name: 'Routing mode', status: engine.mode === 'Unknown' ? 'unknown' : null, value: engine.mode, facts: '' },
    {
      id: 'tunnel',
      name: 'Tunnel',
      status: tunnel.enabled ? 'up' : 'idle',
      value: tunnel.enabled ? 'enabled' : 'not enabled',
      facts: tunnel.enabled ? `${tunnel.device ?? 'no device reported'} · stack ${tunnel.stack ?? 'not reported'}` : '',
    },
    {
      id: 'inbound',
      name: 'Proxy port',
      status: inbound.allowLan ? 'attention' : null,
      value: String(inbound.proxyPort),
      facts: inbound.allowLan ? 'open to the LAN' : 'this Mac only',
    },
    { id: 'outboundInterface', name: 'Outbound interface', status: null, value: engine.outboundInterface ?? 'not reported', facts: '' },
    { id: 'ipv6Enabled', name: 'IPv6', status: null, value: engine.ipv6Enabled ? 'enabled' : 'not enabled', facts: '' },
  ]
}

/** The fact a page opens on: the first that is not as it should be, and otherwise the controller. */
export function mostTellingFact(facts: readonly Fact[]): FactId {
  return facts.find((fact) => fact.status !== null && needsAPerson(fact.status))?.id ?? 'controller'
}

export const DefaultLifetimeMinutes = 30
export const MaxLifetimeMinutes = 8 * 60

/** The lifetime typed for the engine UI, in whole minutes, or null when it is not one the daemon takes. */
export function lifetimeOf(typed: string): number | null {
  if (!/^[0-9]{1,3}$/.test(typed.trim())) {
    return null
  }

  const minutes = Number.parseInt(typed.trim(), 10)
  return minutes >= 1 && minutes <= MaxLifetimeMinutes ? minutes : null
}

/** A link is offered only to this Mac. Anything else the daemon might report is shown as plain text. */
export function isLocalUrl(url: string): boolean {
  try {
    const parsed = new URL(url)
    return parsed.protocol === 'http:' && ['127.0.0.1', 'localhost', '[::1]'].includes(parsed.hostname)
  } catch {
    return false
  }
}
