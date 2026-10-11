import type { ReactNode } from 'react'
import { cx } from '../lib/cx.ts'

/** A key, shown small and quiet on the thing it works. */
export function Kbd({ children, className }: { children: ReactNode; className?: string | undefined }) {
  return (
    <kbd className={cx('inline-block min-w-[1.5em] rounded-sm border border-line-2 px-1 py-0.5 text-center font-mono text-2xs leading-none text-muted', className)}>
      {children}
    </kbd>
  )
}
