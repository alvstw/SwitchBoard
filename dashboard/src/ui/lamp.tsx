import type { ReactNode } from 'react'
import { cx } from '../lib/cx.ts'
import type { Status } from '../lib/status.ts'
import { shapeOf, wordOf } from '../lib/status.ts'

const Colours: Record<Status, string> = {
  up: 'text-good',
  attention: 'text-warn',
  down: 'text-crit',
  idle: 'text-muted',
  notAsked: 'text-muted',
  unknown: 'text-muted',
}

/**
 * A status: a shape, a word, and a colour, never one of them alone. The word is the API's own name for the
 * state where it has one, and the status's own word otherwise. The shape carries the status's word as its
 * name, so that it is read out where it is not seen.
 */
export function Lamp({ status, children, className }: { status: Status; children?: ReactNode; className?: string | undefined }) {
  const word = wordOf(status)
  const own = children === undefined || children === null

  return (
    <span className={cx('inline-flex items-baseline gap-1.5 whitespace-nowrap', className)}>
      <span role="img" aria-label={word} aria-hidden={own ? true : undefined} className={cx('inline-block w-[1.1em] shrink-0 text-center font-mono font-bold', Colours[status])}>
        {shapeOf(status)}
      </span>
      <span>{own ? word : children}</span>
    </span>
  )
}
