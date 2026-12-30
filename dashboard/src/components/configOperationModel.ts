import type { ApiFailure, ConfigApplyResultDto, ConfigOperationStatusDto } from '../api.ts'

export type OperationKind = 'apply' | 'rollback'
export type StepState = 'idle' | 'active' | 'done' | 'alert'
export type BadgeTone = 'ok' | 'warn' | 'alert'

export interface OperationSteps {
  validate: StepState
  apply: StepState
  verify: StepState
  active: StepState
}

export interface OperationView {
  compact: boolean
  headline: string
  compactDetail: string
  badgeLabel: string
  badgeTone: BadgeTone
  steps: OperationSteps
  failed: boolean
  done: boolean
  isExplicitRollback: boolean
}

export function operationPollIntervalMs(status?: ConfigOperationStatusDto): number {
  if (!status || status.outcome !== 'Pending') return 500
  return status.phase === 'Verifying' || status.phase === 'RollingBack' ? 1500 : 500
}

export function deriveOperationView({ status, accepted, error, requestKey, kind = 'apply' }: {
  status?: ConfigOperationStatusDto | undefined
  accepted?: ConfigApplyResultDto | undefined
  error?: ApiFailure | undefined
  requestKey?: string | undefined
  kind?: OperationKind | undefined
}): OperationView {
  const isExplicitRollback = kind === 'rollback'
    || (status !== undefined && status.rollbackTargetRevision !== null && status.rollbackTargetRevision === status.candidateRevision)
  const hasDetail = !!error || !!accepted?.warnings.length || !!status?.detail

  if (!status) {
    if (error) {
      return {
        compact: false,
        headline: requestKey
          ? (isExplicitRollback ? 'Rolling back configuration…' : 'Applying configuration…')
          : 'Configuration request refused',
        compactDetail: '',
        badgeLabel: requestKey ? 'Unconfirmed' : 'Refused',
        badgeTone: 'alert',
        steps: { validate: 'alert', apply: 'idle', verify: 'idle', active: 'idle' },
        failed: true,
        done: false,
        isExplicitRollback,
      }
    }

    if (accepted?.outcome === 'Committed') {
      return {
        compact: !accepted.warnings.length,
        headline: `Revision ${String(accepted.activeRevision || accepted.candidateRevision)} is active`,
        compactDetail: 'Validated · Applied · Health verified',
        badgeLabel: 'Committed',
        badgeTone: 'ok',
        steps: { validate: 'done', apply: 'done', verify: 'done', active: 'done' },
        failed: false,
        done: true,
        isExplicitRollback,
      }
    }

    if (accepted) {
      return {
        compact: false,
        headline: isExplicitRollback ? 'Rolling back configuration…' : 'Applying configuration…',
        compactDetail: '',
        badgeLabel: isExplicitRollback ? 'Rolling back' : 'Validating',
        badgeTone: 'warn',
        steps: isExplicitRollback
          ? { validate: 'done', apply: 'active', verify: 'idle', active: 'idle' }
          : { validate: 'active', apply: 'idle', verify: 'idle', active: 'idle' },
        failed: false,
        done: false,
        isExplicitRollback,
      }
    }

    return {
      compact: false,
      headline: isExplicitRollback ? 'Rolling back configuration…' : 'Applying configuration…',
      compactDetail: '',
      badgeLabel: 'Submitting',
      badgeTone: 'warn',
      steps: { validate: 'active', apply: 'idle', verify: 'idle', active: 'idle' },
      failed: false,
      done: false,
      isExplicitRollback,
    }
  }

  switch (status.outcome) {
    case 'Pending':
      if (status.phase === 'Staging') {
        return {
          compact: false,
          headline: isExplicitRollback ? 'Rolling back configuration…' : 'Applying configuration…',
          compactDetail: '',
          badgeLabel: 'Staging',
          badgeTone: 'warn',
          steps: { validate: 'active', apply: 'idle', verify: 'idle', active: 'idle' },
          failed: false,
          done: false,
          isExplicitRollback,
        }
      }
      if (status.phase === 'Applying') {
        return {
          compact: false,
          headline: isExplicitRollback ? 'Rolling back configuration…' : 'Applying configuration…',
          compactDetail: '',
          badgeLabel: 'Applying',
          badgeTone: 'warn',
          steps: { validate: 'done', apply: 'active', verify: 'idle', active: 'idle' },
          failed: false,
          done: false,
          isExplicitRollback,
        }
      }
      if (status.phase === 'Verifying') {
        return {
          compact: false,
          headline: 'Verifying live engine health…',
          compactDetail: '',
          badgeLabel: 'Verifying',
          badgeTone: 'warn',
          steps: { validate: 'done', apply: 'done', verify: 'active', active: 'idle' },
          failed: false,
          done: false,
          isExplicitRollback,
        }
      }
      if (status.phase === 'RollingBack') {
        return isExplicitRollback
          ? {
              compact: false,
              headline: 'Rolling back configuration…',
              compactDetail: '',
              badgeLabel: 'Rolling back',
              badgeTone: 'warn',
              steps: { validate: 'done', apply: 'active', verify: 'idle', active: 'idle' },
              failed: false,
              done: false,
              isExplicitRollback,
            }
          : {
              compact: false,
              headline: 'Rolling back to previous good revision…',
              compactDetail: '',
              badgeLabel: 'Rolling back',
              badgeTone: 'alert',
              steps: { validate: 'done', apply: 'done', verify: 'alert', active: 'idle' },
              failed: false,
              done: false,
              isExplicitRollback,
            }
      }
      return {
        compact: false,
        headline: isExplicitRollback ? 'Rolling back configuration…' : 'Applying configuration…',
        compactDetail: '',
        badgeLabel: 'Validating',
        badgeTone: 'warn',
        steps: { validate: 'active', apply: 'idle', verify: 'idle', active: 'idle' },
        failed: false,
        done: false,
        isExplicitRollback,
      }

    case 'Committed':
      return {
        compact: !hasDetail,
        headline: `Revision ${String(status.committedRevision ?? status.candidateRevision)} is active`,
        compactDetail: 'Validated · Applied · Health verified',
        badgeLabel: 'Committed',
        badgeTone: 'ok',
        steps: { validate: 'done', apply: 'done', verify: 'done', active: 'done' },
        failed: false,
        done: true,
        isExplicitRollback,
      }

    case 'Rejected':
      return {
        compact: false,
        headline: 'Configuration rejected',
        compactDetail: '',
        badgeLabel: 'Rejected',
        badgeTone: 'alert',
        steps: { validate: 'alert', apply: 'idle', verify: 'idle', active: 'alert' },
        failed: true,
        done: false,
        isExplicitRollback,
      }

    case 'RolledBack':
      return isExplicitRollback
        ? {
            compact: !hasDetail,
            headline: `Revision ${String(status.committedRevision ?? status.candidateRevision)} is active`,
            compactDetail: 'Rolled back · Health verified',
            badgeLabel: 'Rolled back',
            badgeTone: 'ok',
            steps: { validate: 'done', apply: 'done', verify: 'done', active: 'done' },
            failed: false,
            done: true,
            isExplicitRollback,
          }
        : {
            compact: false,
            headline: 'Automatically rolled back to previous good revision',
            compactDetail: '',
            badgeLabel: 'RolledBack',
            badgeTone: 'alert',
            steps: { validate: 'done', apply: 'done', verify: 'alert', active: 'alert' },
            failed: true,
            done: false,
            isExplicitRollback,
          }

    case 'RollbackFailed':
      return {
        compact: false,
        headline: 'Rollback failed. Manual check required.',
        compactDetail: '',
        badgeLabel: 'RollbackFailed',
        badgeTone: 'alert',
        steps: { validate: 'done', apply: 'done', verify: 'alert', active: 'alert' },
        failed: true,
        done: false,
        isExplicitRollback,
      }

    default: {
      const _exhaustive: never = status.outcome
      return _exhaustive
    }
  }
}
