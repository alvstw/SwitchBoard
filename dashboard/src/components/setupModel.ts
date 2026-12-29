import type { EngineState, GuardState, RecoveryMode } from '../api.ts'

export type SetupExperienceMode = 'focused' | 'skipped' | 'checklist' | 'complete'

export interface FirstRunSetupInput {
  activeRevision: number | undefined
  enginePhase: EngineState | undefined
  guardPhase: GuardState | undefined
  canWriteConfig: boolean
  canReadTampering: boolean
  tamperingPhase: string | undefined
  tamperingSetCount: number
  recoveryMode: RecoveryMode | undefined
  canWriteRecovery: boolean
  setupSkipped: boolean
  watchDismissed: boolean
}

export interface FirstRunSetupState {
  mode: SetupExperienceMode
  networkDone: boolean
  tamperingRequired: boolean
  tamperingDone: boolean
  tamperingUnapproved: boolean
  showTamperingInChecklist: boolean
  watchOffered: boolean
  watchDone: boolean
  completedCount: number
  totalCount: number
  progressTier: 0 | 1 | 2 | 3
}

export function deriveFirstRunSetup(input: FirstRunSetupInput): FirstRunSetupState {
  const networkDone = (input.activeRevision ?? 0) > 0
  const tamperingRequired = input.canReadTampering
  const tamperingDone = !tamperingRequired || input.tamperingPhase === 'BaselineValid'
  // Only an unapproved baseline belongs to first-time onboarding; Drifted, AnchorMismatch,
  // Incomplete, Scanning, and AnchorUnavailable must never prompt onboarding re-approval.
  const tamperingUnapproved = tamperingRequired && input.tamperingPhase === 'Unapproved'
  const showTamperingInChecklist = tamperingRequired && (tamperingUnapproved || tamperingDone)
  const watchOffered = input.canWriteRecovery
  const watchDone = !watchOffered || (input.recoveryMode !== undefined && input.recoveryMode !== 'Off')

  const includeTampering = !networkDone ? tamperingRequired : showTamperingInChecklist
  const includeWatch = !networkDone ? watchOffered : (watchOffered && !input.watchDismissed)

  const totalCount = 1 + Number(includeTampering) + Number(includeWatch)
  const completedCount = Number(networkDone)
    + (includeTampering ? Number(tamperingDone) : 0)
    + (includeWatch ? Number(watchDone) : 0)

  const progressTier: 0 | 1 | 2 | 3 = completedCount <= 0
    ? 0
    : completedCount >= totalCount
      ? 3
      : completedCount / totalCount >= 0.6
        ? 2
        : 1

  let mode: SetupExperienceMode
  if (input.activeRevision === undefined) {
    mode = 'complete'
  } else if (!networkDone) {
    if (!input.canWriteConfig) {
      mode = 'complete'
    } else {
      mode = input.setupSkipped ? 'skipped' : 'focused'
    }
  } else {
    const watchPending = watchOffered && input.recoveryMode === 'Off' && !input.watchDismissed
    mode = tamperingUnapproved || watchPending ? 'checklist' : 'complete'
  }

  return {
    mode,
    networkDone,
    tamperingRequired,
    tamperingDone,
    tamperingUnapproved,
    showTamperingInChecklist,
    watchOffered,
    watchDone,
    completedCount,
    totalCount,
    progressTier,
  }
}
