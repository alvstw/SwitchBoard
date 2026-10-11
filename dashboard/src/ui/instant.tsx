import { useNow } from '../frame/context.ts'
import { cx } from '../lib/cx.ts'
import { clockAt, fromNow, offsetOfThisMac, parseInstant, utcInList, utcInstant } from '../lib/time.ts'

interface InstantProps {
  /** The instant as the API gave it. */
  at: string | null | undefined
  /**
   * 'row' is the time of day in UTC, for a list, with its date when that is not today. 'whole' is the whole
   * instant in UTC, then this Mac's time, then how long ago: the relative time only ever beside its instant.
   */
  form?: 'row' | 'whole'
  /** To the millisecond, where order matters. */
  milliseconds?: boolean
  className?: string | undefined
}

/** An instant, always in UTC. What the API gave that is not an instant is shown as it came. */
export function Instant({ at, form = 'row', milliseconds = false, className }: InstantProps) {
  const now = useNow()
  if (at === null || at === undefined) {
    return null
  }

  const parsed = parseInstant(at)
  if (parsed === null) {
    return <span className={className}>{at}</span>
  }

  const whole = utcInstant(parsed, milliseconds)
  const here = clockAt(parsed, offsetOfThisMac(parsed))
  if (form === 'row') {
    return (
      <time dateTime={whole} title={`${whole} · ${here} on this Mac`} className={cx('whitespace-nowrap', className)}>
        {utcInList(parsed, now, milliseconds)}
      </time>
    )
  }

  return (
    <span className={className}>
      <time dateTime={whole} className="whitespace-nowrap">
        {whole}
      </time>
      <span className="text-muted">
        {' · '}
        <span className="whitespace-nowrap">{here}</span>
        {' · '}
        <span className="whitespace-nowrap">{fromNow(parsed, now)}</span>
      </span>
    </span>
  )
}
