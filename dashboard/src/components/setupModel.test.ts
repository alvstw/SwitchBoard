import assert from 'node:assert/strict'
import { test } from 'node:test'
import { deriveFirstRunSetup, type FirstRunSetupInput } from './setupModel.ts'

function baseInput(overrides: Partial<FirstRunSetupInput> = {}): FirstRunSetupInput {
  return {
    activeRevision: 1,
    enginePhase: 'Running',
    guardPhase: 'GuardTunnelActive',
    canWriteConfig: true,
    canReadTampering: true,
    tamperingPhase: 'BaselineValid',
    tamperingSetCount: 8,
    recoveryMode: 'Watch',
    canWriteRecovery: true,
    setupSkipped: false,
    watchDismissed: false,
    ...overrides,
  }
}

void test('deriveFirstRunSetup selects focused Direction B before rev 1 and switches to Direction A checklist after rev 1', () => {
  const fresh = deriveFirstRunSetup(baseInput({
    activeRevision: 0,
    enginePhase: 'Stopped',
    guardPhase: 'Open',
    tamperingPhase: 'Unapproved',
    recoveryMode: 'Off',
  }))
  assert.equal(fresh.mode, 'focused')
  assert.equal(fresh.completedCount, 0)
  assert.equal(fresh.totalCount, 3)

  const skipped = deriveFirstRunSetup(baseInput({
    activeRevision: 0,
    enginePhase: 'Stopped',
    guardPhase: 'Open',
    tamperingPhase: 'Unapproved',
    recoveryMode: 'Off',
    setupSkipped: true,
  }))
  assert.equal(skipped.mode, 'skipped')

  const afterRev1 = deriveFirstRunSetup(baseInput({
    tamperingPhase: 'Unapproved',
    recoveryMode: 'Off',
  }))
  assert.equal(afterRev1.mode, 'checklist')
  assert.equal(afterRev1.tamperingUnapproved, true)
  assert.equal(afterRev1.completedCount, 1)
  assert.equal(afterRev1.progressTier, 1)

  const tamperingPinnedWatchDismissed = deriveFirstRunSetup(baseInput({
    recoveryMode: 'Off',
    watchDismissed: true,
  }))
  assert.equal(tamperingPinnedWatchDismissed.mode, 'complete')

  const allDone = deriveFirstRunSetup(baseInput())
  assert.equal(allDone.mode, 'complete')
  assert.equal(allDone.completedCount, 3)
  assert.equal(allDone.progressTier, 3)
})

void test('deriveFirstRunSetup never resurrects onboarding checklist for non-Unapproved tampering states', () => {
  for (const phase of ['Drifted', 'AnchorMismatch', 'Incomplete', 'Scanning', 'AnchorUnavailable', 'Uninitialized']) {
    const state = deriveFirstRunSetup(baseInput({ tamperingPhase: phase }))
    assert.equal(state.tamperingUnapproved, false, `phase ${phase} must not flag tamperingUnapproved`)
    assert.equal(state.showTamperingInChecklist, false, `phase ${phase} must not show tampering onboarding row`)
    assert.equal(state.mode, 'complete', `phase ${phase} must not reopen setup checklist on configured Mac`)

    const withWatchPending = deriveFirstRunSetup(baseInput({ tamperingPhase: phase, recoveryMode: 'Off' }))
    assert.equal(withWatchPending.mode, 'checklist')
    assert.equal(withWatchPending.showTamperingInChecklist, false)
    assert.equal(withWatchPending.totalCount, 2)
    assert.equal(withWatchPending.completedCount, 1)
  }
})

void test('deriveFirstRunSetup counts only visible checklist rows when watch is dismissed', () => {
  const onlyTamperingLeft = deriveFirstRunSetup(baseInput({
    tamperingPhase: 'Unapproved',
    recoveryMode: 'Off',
    watchDismissed: true,
  }))
  assert.equal(onlyTamperingLeft.mode, 'checklist')
  assert.equal(onlyTamperingLeft.showTamperingInChecklist, true)
  assert.equal(onlyTamperingLeft.totalCount, 2)
  assert.equal(onlyTamperingLeft.completedCount, 1)
})

void test('deriveFirstRunSetup does not trap read-only sessions in focused setup', () => {
  const observer = deriveFirstRunSetup(baseInput({
    activeRevision: 0,
    enginePhase: 'Stopped',
    guardPhase: 'Open',
    canWriteConfig: false,
    canReadTampering: false,
    tamperingPhase: undefined,
    tamperingSetCount: 0,
    recoveryMode: 'Off',
    canWriteRecovery: false,
  }))
  assert.equal(observer.mode, 'complete')
})
