import type { ReactNode } from 'react'
import type { Permission } from '../api.ts'
import { ApiError, describeFailure, isForbidden, isSilence, kindOfFailure } from '../api.ts'
import { cx } from '../lib/cx.ts'

/** What can be done about a failure, when there is something. It is advice, and names real commands only. */
function whatCanBeDone(error: unknown, needs: Permission, byHand: boolean): string | null {
  if (isForbidden(error)) {
    const lacks = error instanceof ApiError ? (error.requires ?? needs) : needs
    return `An administrator issues a token that has it: switchboard platform access token issue --name <name> --permission ${lacks}`
  }

  if (isSilence(error)) {
    return byHand ? 'The page keeps what it last read. Nothing asks for this on a timer: it is asked again when a person asks again.' : 'The page keeps what it last read and asks again every 5 s.'
  }

  switch (kindOfFailure(error)) {
    case 'EngineUnavailable':
      return 'The daemon answers and the engine does not. The managed network page says what the monitor knows.'
    case 'CrossOrigin':
      return 'Open the dashboard at the web gateway’s own address.'
    default:
      return null
  }
}

interface RefusalProps {
  error: unknown
  /** The permission the refused call needs. */
  needs: Permission
  /** Where it was met: the call that was refused. */
  call: string
  /** True where the call is made when a person asks and never on a timer, so that the advice does not promise another ask. */
  byHand?: boolean
  className?: string | undefined
}

/**
 * A failure, at the place it was met: its kind as the daemon names it, what was met, where, and what can be
 * done, in that order. Decided by the kind and never by the text.
 */
export function Refusal({ error, needs, call, byHand = false, className }: RefusalProps): ReactNode {
  const todo = whatCanBeDone(error, needs, byHand)
  const traceId = error instanceof ApiError ? error.traceId : null

  // A permission the session lacks is not a fault of anything, so it is said without alarm.
  const quiet = isForbidden(error)

  return (
    <div role="alert" className={cx('rounded-sm border px-3 py-2 text-[12.5px]', quiet ? 'border-line-2 bg-raised' : 'border-crit bg-crit-wash', className)}>
      <p className="flex flex-wrap items-baseline gap-x-2">
        <span className={cx('font-mono text-sm font-semibold', quiet ? 'text-ink' : 'text-crit-ink')}>{kindOfFailure(error)}</span>
        <span>{describeFailure(error, needs)}</span>
      </p>
      <p className="mt-0.5 font-mono text-xs wrap-anywhere text-ink-2">
        {call}
        {traceId !== null && ` · Trace-Id ${traceId}`}
      </p>
      {todo !== null && <p className="mt-1 text-ink-2">{todo}</p>}
    </div>
  )
}
