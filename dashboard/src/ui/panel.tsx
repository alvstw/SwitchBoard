import { useContext, useId, useState } from 'react'
import type { ReactNode } from 'react'
import { SourcesContext } from '../frame/context.ts'
import { cx } from '../lib/cx.ts'
import { utcClock } from '../lib/time.ts'
import { SourceView } from './source.tsx'

interface PanelProps {
  title: ReactNode
  /** A line about it, beside the title. */
  sub?: ReactNode
  /** Its state or its controls, at the right of the header. */
  right?: ReactNode
  /** The calls that fill it, as the API names them: a method and a route. They are what `{ }` shows. */
  sources?: readonly string[]
  /**
   * Since when its values are no longer current, when the latest read failed: the instant they were true.
   * They stay, dimmed, and the header says as of when.
   */
  staleSince?: number | null
  children: ReactNode
  className?: string | undefined
}

/** A panel: a surface a shade off the page, a hairline, a header row, and the raw thing one step away. */
export function Panel({ title, sub, right, sources = [], staleSince = null, children, className }: PanelProps) {
  const everywhere = useContext(SourcesContext)
  const [own, setOwn] = useState<boolean | null>(null)
  const heading = useId()
  const source = useId()
  const open = own ?? everywhere
  const stale = staleSince !== null

  return (
    <section aria-labelledby={heading} className={cx('min-w-0 rounded-md border border-line bg-surface', className)}>
      <header className="flex min-w-0 items-center gap-2.5 border-b border-line px-3.5 py-[7px]">
        <h2 id={heading} className="text-base leading-[1.3] font-semibold whitespace-nowrap">
          {title}
        </h2>
        {sub !== undefined && <span className="min-w-0 truncate text-sm text-muted">{sub}</span>}
        <span className="ml-auto flex shrink-0 items-center gap-2 text-sm whitespace-nowrap text-ink-2">
          {stale && (
            <span className="font-mono text-xs text-warn-ink" title="The latest read failed. These values were true at this instant.">
              as of {utcClock(staleSince)}
            </span>
          )}
          {right}
          {sources.length > 0 && (
            <button
              type="button"
              aria-expanded={open}
              aria-controls={source}
              aria-label="The calls that filled this panel"
              title="The calls that filled this panel"
              onClick={() => {
                setOwn(!open)
              }}
              className={cx(
                'rounded-sm border px-[5px] py-[3px] font-mono text-2xs leading-none',
                open ? 'border-ink bg-ink text-page' : 'border-line-2 text-muted hover:border-muted hover:text-ink-2',
              )}
            >
              {'{ }'}
            </button>
          )}
        </span>
      </header>
      {open && sources.length > 0 && <SourceView names={sources} id={source} />}
      <div className={cx(stale && 'opacity-55')}>{children}</div>
    </section>
  )
}
