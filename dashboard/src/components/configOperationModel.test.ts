import assert from 'node:assert/strict'
import test from 'node:test'
import type { ConfigApplyResultDto, ConfigOperationStatusDto } from '../api.ts'
import { deriveOperationView, operationPollIntervalMs } from './configOperationModel.ts'

const at = '2026-12-30T12:00:00Z'

function makeStatus(overrides: Partial<ConfigOperationStatusDto>): ConfigOperationStatusDto {
  return {
    operationId: '019c0000-0000-7000-8000-000000000001',
    operationVersion: 1,
    phase: 'Validating',
    outcome: 'Pending',
    candidateRevision: 2,
    committedRevision: 1,
    previousGoodRevision: null,
    effectiveRevision: 2,
    engineGeneration: 1,
    rollbackTargetRevision: null,
    failureCode: null,
    startedAtUtc: at,
    completedAtUtc: null,
    verificationDurationSeconds: 15,
    liveEvidenceReady: false,
    observedAtUtc: at,
    detail: null,
    streamWatermark: { epoch: '1', sequence: 1 },
    ...overrides,
  }
}

function makeAccepted(overrides: Partial<ConfigApplyResultDto> = {}): ConfigApplyResultDto {
  return {
    operationId: '019c0000-0000-7000-8000-000000000001',
    candidateRevision: 2,
    activeRevision: 1,
    outcome: 'Pending',
    requiresRestart: false,
    detail: null,
    warnings: [],
    ...overrides,
  }
}

void test('maps pre-status submission, acceptance, refusal, and unconfirmed errors', () => {
  const submitting = deriveOperationView({ kind: 'apply', requestKey: 'k1' })
  assert.equal(submitting.badgeLabel, 'Submitting')
  assert.equal(submitting.badgeTone, 'warn')
  assert.deepEqual(submitting.steps, { validate: 'active', apply: 'idle', verify: 'idle', active: 'idle' })

  const acceptedApply = deriveOperationView({ kind: 'apply', accepted: makeAccepted(), requestKey: 'k1' })
  assert.equal(acceptedApply.badgeLabel, 'Validating')
  assert.deepEqual(acceptedApply.steps, { validate: 'active', apply: 'idle', verify: 'idle', active: 'idle' })

  const acceptedRollback = deriveOperationView({ kind: 'rollback', accepted: makeAccepted(), requestKey: 'k1' })
  assert.equal(acceptedRollback.badgeLabel, 'Rolling back')
  assert.deepEqual(acceptedRollback.steps, { validate: 'done', apply: 'active', verify: 'idle', active: 'idle' })

  const refused = deriveOperationView({
    kind: 'apply',
    error: { kind: 'conflict', code: 'Conflict', message: 'Busy.', status: 409 },
  })
  assert.equal(refused.headline, 'Configuration request refused')
  assert.equal(refused.badgeLabel, 'Refused')
  assert.equal(refused.badgeTone, 'alert')
  assert.equal(refused.failed, true)
  assert.deepEqual(refused.steps, { validate: 'alert', apply: 'idle', verify: 'idle', active: 'idle' })

  const unconfirmed = deriveOperationView({
    kind: 'apply',
    requestKey: 'k1',
    error: { kind: 'network', code: 'Unavailable', message: 'Lost connection.', status: 0 },
  })
  assert.equal(unconfirmed.headline, 'Applying configuration…')
  assert.equal(unconfirmed.badgeLabel, 'Unconfirmed')
  assert.equal(unconfirmed.badgeTone, 'alert')
  assert.equal(unconfirmed.failed, true)
})

void test('maps Pending phases without prematurely advancing Validate or Verify', () => {
  const staging = deriveOperationView({ status: makeStatus({ phase: 'Staging' }), kind: 'apply' })
  assert.equal(staging.badgeLabel, 'Staging')
  assert.deepEqual(staging.steps, { validate: 'active', apply: 'idle', verify: 'idle', active: 'idle' })

  const validating = deriveOperationView({ status: makeStatus({ phase: 'Validating' }), kind: 'apply' })
  assert.equal(validating.badgeLabel, 'Validating')
  assert.deepEqual(validating.steps, { validate: 'active', apply: 'idle', verify: 'idle', active: 'idle' })

  const applying = deriveOperationView({ status: makeStatus({ phase: 'Applying' }), kind: 'apply' })
  assert.equal(applying.badgeLabel, 'Applying')
  assert.deepEqual(applying.steps, { validate: 'done', apply: 'active', verify: 'idle', active: 'idle' })

  const verifying = deriveOperationView({ status: makeStatus({ phase: 'Verifying' }), kind: 'apply' })
  assert.equal(verifying.headline, 'Verifying live engine health…')
  assert.equal(verifying.badgeLabel, 'Verifying')
  assert.deepEqual(verifying.steps, { validate: 'done', apply: 'done', verify: 'active', active: 'idle' })

  const autoRollingBack = deriveOperationView({ status: makeStatus({ phase: 'RollingBack', rollbackTargetRevision: 1 }), kind: 'apply' })
  assert.equal(autoRollingBack.headline, 'Rolling back to previous good revision…')
  assert.equal(autoRollingBack.badgeLabel, 'Rolling back')
  assert.equal(autoRollingBack.badgeTone, 'alert')
  assert.deepEqual(autoRollingBack.steps, { validate: 'done', apply: 'done', verify: 'alert', active: 'idle' })

  const explicitRollingBack = deriveOperationView({
    status: makeStatus({ phase: 'RollingBack', candidateRevision: 1, rollbackTargetRevision: 1 }),
    kind: 'rollback',
  })
  assert.equal(explicitRollingBack.headline, 'Rolling back configuration…')
  assert.equal(explicitRollingBack.badgeLabel, 'Rolling back')
  assert.equal(explicitRollingBack.badgeTone, 'warn')
  assert.deepEqual(explicitRollingBack.steps, { validate: 'done', apply: 'active', verify: 'idle', active: 'idle' })
})

void test('maps terminal outcomes accurately including explicit vs automatic rollback', () => {
  const committed = deriveOperationView({
    status: makeStatus({ phase: 'Idle', outcome: 'Committed', committedRevision: 2 }),
    kind: 'apply',
  })
  assert.equal(committed.compact, true)
  assert.equal(committed.done, true)
  assert.equal(committed.badgeLabel, 'Committed')
  assert.equal(committed.badgeTone, 'ok')
  assert.equal(committed.headline, 'Revision 2 is active')
  assert.deepEqual(committed.steps, { validate: 'done', apply: 'done', verify: 'done', active: 'done' })

  const committedWithWarning = deriveOperationView({
    status: makeStatus({ phase: 'Idle', outcome: 'Committed', committedRevision: 2 }),
    accepted: makeAccepted({ warnings: ['Check global target.'] }),
    kind: 'apply',
  })
  assert.equal(committedWithWarning.compact, false)

  const rejected = deriveOperationView({
    status: makeStatus({ phase: 'Idle', outcome: 'Rejected', failureCode: 'Rejected' }),
    kind: 'apply',
  })
  assert.equal(rejected.failed, true)
  assert.equal(rejected.badgeLabel, 'Rejected')
  assert.deepEqual(rejected.steps, { validate: 'alert', apply: 'idle', verify: 'idle', active: 'alert' })

  const autoRolledBack = deriveOperationView({
    status: makeStatus({ phase: 'Idle', outcome: 'RolledBack', candidateRevision: 2, rollbackTargetRevision: 1, committedRevision: 1 }),
    kind: 'apply',
  })
  assert.equal(autoRolledBack.compact, false)
  assert.equal(autoRolledBack.failed, true)
  assert.equal(autoRolledBack.badgeLabel, 'RolledBack')
  assert.equal(autoRolledBack.badgeTone, 'alert')
  assert.deepEqual(autoRolledBack.steps, { validate: 'done', apply: 'done', verify: 'alert', active: 'alert' })

  const explicitRolledBack = deriveOperationView({
    status: makeStatus({ phase: 'Idle', outcome: 'RolledBack', candidateRevision: 1, rollbackTargetRevision: 1, committedRevision: 1 }),
    kind: 'apply',
  })
  assert.equal(explicitRolledBack.compact, true)
  assert.equal(explicitRolledBack.done, true)
  assert.equal(explicitRolledBack.badgeLabel, 'Rolled back')
  assert.equal(explicitRolledBack.badgeTone, 'ok')
  assert.equal(explicitRolledBack.headline, 'Revision 1 is active')
  assert.deepEqual(explicitRolledBack.steps, { validate: 'done', apply: 'done', verify: 'done', active: 'done' })

  const rollbackFailed = deriveOperationView({
    status: makeStatus({ phase: 'Idle', outcome: 'RollbackFailed', candidateRevision: 2, rollbackTargetRevision: 1, committedRevision: 1 }),
    kind: 'apply',
  })
  assert.equal(rollbackFailed.compact, false)
  assert.equal(rollbackFailed.failed, true)
  assert.equal(rollbackFailed.headline, 'Rollback failed. Manual check required.')
  assert.equal(rollbackFailed.badgeLabel, 'RollbackFailed')
  assert.deepEqual(rollbackFailed.steps, { validate: 'done', apply: 'done', verify: 'alert', active: 'alert' })
})

void test('operationPollIntervalMs polls rapidly during short phases and relaxes during steady waits', () => {
  assert.equal(operationPollIntervalMs(), 500)
  assert.equal(operationPollIntervalMs(makeStatus({ phase: 'Staging' })), 500)
  assert.equal(operationPollIntervalMs(makeStatus({ phase: 'Validating' })), 500)
  assert.equal(operationPollIntervalMs(makeStatus({ phase: 'Applying' })), 500)
  assert.equal(operationPollIntervalMs(makeStatus({ phase: 'Verifying' })), 1500)
  assert.equal(operationPollIntervalMs(makeStatus({ phase: 'RollingBack' })), 1500)
  assert.equal(operationPollIntervalMs(makeStatus({ phase: 'Idle', outcome: 'Committed' })), 500)
})
