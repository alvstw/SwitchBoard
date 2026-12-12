import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { SessionIdentity } from '../api.ts'
import { capabilities, hasCapability } from './permissions.ts'

void test('only known, current, explicitly listed grants enable actions', () => {
  const session: SessionIdentity = {
    actor: { kind: 'LocalOperator', identifier: 'fixture', permission: 'Administer' },
    permission: 'Administer', authKind: 'BrowserSession', csrfToken: 'fixture',
    capabilities: ['network.leak_audit.run_summary', 'machine.posture.read_admin_names', 'platform.tokens.issue'],
    expiresAtUtc: '2026-01-01T00:00:00Z',
  }
  const expiry = Date.parse(session.expiresAtUtc)
  assert.equal(hasCapability(session, 'network.leak_audit.run_summary', expiry - 1), true)
  assert.equal(hasCapability(session, 'machine.posture.read_admin_names', expiry - 1), true)
  assert.equal(hasCapability(session, 'machine.posture.read_admin_names', expiry), false)
  assert.equal(hasCapability(session, 'platform.tokens.issue', expiry - 1), false)
  assert.equal(hasCapability(session, 'platform.tokens.revoke', expiry - 1), false)
  assert.equal(hasCapability(null, 'platform.events.stream'), false)
  assert.equal(new Set(capabilities).size, 40)
})
