import type { SessionIdentity } from '../api.ts'

export const capabilities = [
  'network.status.read',
  'network.routing.read',
  'network.config.read_summary',
  'network.assets.read',
  'network.recovery.read',
  'network.guard.read_summary',
  'network.routes.read_summary',
  'network.leak_audit.run_summary',
  'machine.posture.read',
  'platform.audit.read_summary',
  'platform.transitions.read_summary',
  'platform.events.stream',
  'platform.update.read',
  'platform.preferences.read',
  'network.engine.control',
  'network.routing.select',
  'network.routing.delay',
  'network.guard.unseal',
  'machine.posture.scan',
  'network.routing.read_detail',
  'network.routing.trace',
  'network.config.read_detail',
  'network.config.validate',
  'network.config.write',
  'network.config.rollback',
  'network.config.export',
  'network.config.import',
  'network.assets.manage',
  'network.recovery.write',
  'network.guard.read_detail',
  'network.routes.read_detail',
  'network.leak_audit.read_detail',
  'machine.posture.read_admin_names',
  'machine.tampering.read',
  'machine.tampering.scan',
  'platform.audit.read_detail',
  'platform.audit.verify',
  'platform.transitions.read_detail',
  'platform.tokens.list',
  'platform.tokens.revoke',
  'platform.update.check',
  'platform.preferences.write',
] as const
export type Capability = typeof capabilities[number]

const known = new Set<string>(capabilities)

// SECURITY INVARIANT: only currently granted, recognized capabilities enable controls.
export function hasCapability(session: SessionIdentity | null, cap: string, now = Date.now()): cap is Capability {
  return !!session && known.has(cap) && Date.parse(session.expiresAtUtc) > now && session.capabilities.includes(cap)
}
