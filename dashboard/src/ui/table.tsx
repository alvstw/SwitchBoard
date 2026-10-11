import type { ReactNode } from 'react'
import { cx } from '../lib/cx.ts'

type Align = 'left' | 'right'

/** A table of data, so monospaced. It scrolls sideways by itself on a narrow screen, and the page does not. */
export function Table({ children, label, className }: { children: ReactNode; label: string; className?: string | undefined }) {
  return (
    <div className="overflow-x-auto">
      <table aria-label={label} className={cx('w-full border-collapse font-mono text-sm', className)}>
        {children}
      </table>
    </div>
  )
}

export function Th({ children, align = 'left', className }: { children?: ReactNode; align?: Align; className?: string | undefined }) {
  return (
    <th
      scope="col"
      className={cx(
        'border-b border-line px-2 pt-2 pb-[7px] font-sans text-xs font-normal whitespace-nowrap text-muted first:pl-3.5 last:pr-3.5',
        align === 'right' ? 'text-right' : 'text-left',
        className,
      )}
    >
      {children}
    </th>
  )
}

interface TdProps {
  children?: ReactNode
  align?: Align
  /** Takes the room that is left and cuts what does not fit, with the whole of it one step away. */
  clip?: boolean
  className?: string | undefined
  colSpan?: number | undefined
  title?: string | undefined
}

export function Td({ children, align = 'left', clip = false, className, colSpan, title }: TdProps) {
  return (
    <td
      colSpan={colSpan}
      title={title}
      className={cx(
        'px-2 py-[6px] align-baseline first:pl-3.5 last:pr-3.5',
        align === 'right' && 'text-right whitespace-nowrap',
        clip && 'w-full max-w-0 truncate',
        className,
      )}
    >
      {children}
    </td>
  )
}

interface RowProps {
  children: ReactNode
  /** Whether this is the chosen row: raised, with a bar at its edge. */
  chosen?: boolean
  onChoose?: (() => void) | undefined
  className?: string | undefined
}

/** A row. Choosing it, by a press anywhere on it, shows its detail beside the list. */
export function Row({ children, chosen = false, onChoose, className }: RowProps) {
  return (
    <tr
      data-chosen={chosen ? '' : undefined}
      onClick={onChoose}
      className={cx(
        'border-b border-line last:border-b-0',
        onChoose !== undefined && 'cursor-default hover:bg-raised/60',
        chosen && 'bg-raised shadow-[inset_2px_0_0_var(--ink)] hover:bg-raised',
        className,
      )}
    >
      {children}
    </tr>
  )
}

/**
 * The name of a row, and the one place in it the keyboard stops. Only the chosen row's is in the tab order, so
 * Tab enters a list at its chosen row and the arrows move from there.
 */
export function RowName({ children, chosen, onChoose, className }: { children: ReactNode; chosen: boolean; onChoose: () => void; className?: string | undefined }) {
  return (
    <button
      type="button"
      data-row-name=""
      tabIndex={chosen ? 0 : -1}
      aria-current={chosen ? 'true' : undefined}
      onClick={(event) => {
        event.stopPropagation()
        onChoose()
      }}
      className={cx('max-w-full truncate text-left align-baseline font-semibold', className)}
    >
      {children}
    </button>
  )
}

/** A row that heads a group of rows: a stretch of the path, an owner. */
export function GroupRow({ children, colSpan }: { children: ReactNode; colSpan: number }) {
  return (
    <tr className="border-b border-line bg-page">
      <th scope="colgroup" colSpan={colSpan} className="px-3.5 py-[5px] text-left font-sans text-[12.5px] font-normal text-ink-2">
        {children}
      </th>
    </tr>
  )
}

/** A row that says why a list has nothing in it. */
export function EmptyRow({ children, colSpan }: { children: ReactNode; colSpan: number }) {
  return (
    <tr>
      <td colSpan={colSpan} className="px-3.5 py-3 font-sans text-base text-ink-2">
        {children}
      </td>
    </tr>
  )
}
