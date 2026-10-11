import type { ReactNode } from 'react'
import { useCalls } from '../frame/context.ts'
import { cx } from '../lib/cx.ts'
import type { Status } from '../lib/status.ts'
import { Lamp } from './lamp.tsx'

interface ReadBackProps {
  /** The call that made the change, as the API names it. Its trace id is shown when the daemon gave one. */
  call: string
  /** Up when what was read back is what was asked for, and attention when it is not. */
  status?: Status
  children: ReactNode
  className?: string | undefined
}

/**
 * What a change came to, at the place of the change: the thing as the daemon reports it afterwards. Done means
 * observed, so this is what was read back and not what was asked for.
 */
export function ReadBack({ call, status = 'up', children, className }: ReadBackProps) {
  const traceId = useCalls().get(call)?.traceId ?? null

  return (
    <p role="status" className={cx('flex flex-wrap items-baseline gap-x-3 gap-y-0.5 rounded-sm border border-line bg-surface px-3 py-1.5 font-mono text-sm', className)}>
      <Lamp status={status} className="whitespace-normal">
        <span>Read back: {children}</span>
      </Lamp>
      {traceId !== null && <span className="text-xs text-muted">Trace-Id {traceId}</span>}
    </p>
  )
}
