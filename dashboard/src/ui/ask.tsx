import { useContext, useEffect, useId, useRef } from 'react'
import type { ReactNode } from 'react'
import { DeskContext } from '../frame/context.ts'
import { cx } from '../lib/cx.ts'
import { Button } from './button.tsx'

interface AskProps {
  /** What would change, in a few words: "Recovery mode", "Selection of Streaming". */
  what: ReactNode
  /** What it is now. */
  now: ReactNode
  /** What it will be. */
  next: ReactNode
  /** What the change brings, in words, so that nobody confirms what they have not read. */
  explain?: ReactNode
  /** The command that does the same in a terminal, when there is one. Never built from a name the engine gave. */
  command?: string | undefined
  /** The call that does the same, when the daemon is asked anything at all. */
  call?: string | undefined
  /** What the confirming action says: "Switch to Watch". */
  confirm: string
  busy: boolean
  onConfirm: () => void
  onCancel: () => void
  tone?: 'plain' | 'warn'
}

/**
 * A change, asked for at the place of the change and not yet made: what is now, what will be, the command and
 * the call that do the same, and the two ways out. Nothing is sent until it is confirmed.
 */
export function Ask({ what, now, next, explain, command, call, confirm, busy, onConfirm, onCancel, tone = 'plain' }: AskProps) {
  const desk = useContext(DeskContext)
  const title = useId()
  const confirmer = useRef<HTMLButtonElement>(null)

  // Enter confirms and Escape cancels for as long as this waits, wherever the focus is.
  useEffect(() => desk.ask({ confirm: onConfirm, cancel: onCancel }))

  // The focus moves to the confirming action when the question appears, so that the next key is an answer.
  useEffect(() => {
    confirmer.current?.focus()
  }, [])

  return (
    <div
      role="group"
      aria-labelledby={title}
      className={cx('rounded-sm border border-dashed bg-raised px-3 py-2.5', tone === 'warn' ? 'border-warn' : 'border-line-2')}
    >
      <div className="flex flex-wrap items-start gap-x-4 gap-y-2.5">
        <div className="min-w-0 flex-1 basis-80">
          <p id={title} className="flex flex-wrap items-baseline gap-x-2 text-base">
            <span className="font-semibold">{what}</span>
            <span className="text-muted">now</span>
            <span className="font-mono text-sm">{now}</span>
            <span className="text-muted" aria-hidden="true">
              {'→'}
            </span>
            <span className="text-muted">will be</span>
            <span className="font-mono text-sm font-semibold">{next}</span>
          </p>
          {explain !== undefined && <p className="mt-1 max-w-[72ch] text-[12.5px] text-ink-2">{explain}</p>}
          <dl className="mt-1.5 grid grid-cols-[max-content_minmax(0,1fr)] gap-x-3 gap-y-0.5 font-mono text-xs text-ink-2">
            {command !== undefined && (
              <>
                <dt className="text-muted">command</dt>
                <dd className="wrap-anywhere select-all">{command}</dd>
              </>
            )}
            {call !== undefined && (
              <>
                <dt className="text-muted">call</dt>
                <dd className="wrap-anywhere select-all">{call}</dd>
              </>
            )}
          </dl>
        </div>
        <div className="flex shrink-0 items-center gap-2">
          <Button
            ref={confirmer}
            variant="primary"
            hint={'⏎'}
            disabled={busy}
            onClick={onConfirm}
            onKeyDown={(event) => {
              // A key that is being held down confirms nothing: the press that asked must not also answer.
              if (event.repeat) {
                event.preventDefault()
              }
            }}
          >
            {confirm}
          </Button>
          <Button hint="esc" disabled={busy} onClick={onCancel}>
            Cancel
          </Button>
        </div>
      </div>
    </div>
  )
}
