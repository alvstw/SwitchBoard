import { Input } from '@base-ui/react/input'
import type { ReactNode, RefObject } from 'react'
import { cx } from '../lib/cx.ts'

interface FilterProps {
  value: string
  onChange: (value: string) => void
  /** What can be typed, as an example. */
  hint: string
  /** What the field filters, for whoever does not see it. */
  label: string
  field: RefObject<HTMLInputElement | null>
}

/** The typed filter of a list. '/' reaches it from anywhere; Escape empties it, and then leaves it. */
export function Filter({ value, onChange, hint, label, field }: FilterProps) {
  return (
    <label className="flex min-w-0 flex-1 basis-64 items-center gap-2 rounded-sm border border-line-2 bg-page px-2.5 py-[5px] font-mono text-sm focus-within:border-accent">
      <span aria-hidden="true" className="text-muted">
        /
      </span>
      <Input
        ref={field}
        type="search"
        aria-label={label}
        autoComplete="off"
        spellCheck={false}
        placeholder={hint}
        value={value}
        onValueChange={onChange}
        onKeyDown={(event) => {
          if (event.key === 'Escape') {
            event.stopPropagation()
            if (value === '') {
              event.currentTarget.blur()
            } else {
              onChange('')
            }
          }
        }}
        className="min-w-0 flex-1 bg-transparent text-ink outline-none placeholder:text-muted [&::-webkit-search-cancel-button]:hidden"
      />
    </label>
  )
}

interface ChipProps {
  children: ReactNode
  /** How many rows it stands for. */
  count: number | string
  /** Whether it is the one in force. */
  on?: boolean
  onPress?: () => void
}

/** A chip that counts what is listed, and narrows the list to it when pressed. */
export function Chip({ children, count, on = false, onPress }: ChipProps) {
  const look = cx(
    'inline-flex shrink-0 items-baseline gap-1.5 rounded-sm border px-2 py-[5px] font-mono text-sm leading-none whitespace-nowrap',
    on ? 'border-ink bg-ink font-semibold text-page' : 'border-line-2 text-ink',
  )
  const inside = (
    <>
      {children}
      <span className={cx('text-xs font-normal', on ? 'opacity-70' : 'text-muted')}>{count}</span>
    </>
  )

  return onPress === undefined ? (
    <span className={look}>{inside}</span>
  ) : (
    <button type="button" aria-pressed={on} onClick={onPress} className={cx(look, !on && 'hover:border-muted')}>
      {inside}
    </button>
  )
}

/** The first row of a page: a filter and its chips, or the state and its actions. One line across the top. */
export function TopRow({ children }: { children: ReactNode }) {
  return <div className="flex flex-wrap items-center gap-2">{children}</div>
}

/** The state of the thing a page is about, in the API's own words, where another page has its filter. */
export function StateLine({ children, label }: { children: ReactNode; label: string }) {
  return (
    <div
      role="status"
      aria-label={label}
      className="flex min-w-0 flex-1 basis-96 flex-wrap items-baseline gap-x-2.5 gap-y-0.5 rounded-sm border border-line-2 bg-page px-2.5 py-[5px] font-mono text-sm md:[&>*+*]:before:mr-2.5 md:[&>*+*]:before:text-muted md:[&>*+*]:before:content-['\00b7']"
    >
      {children}
    </div>
  )
}
