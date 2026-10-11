import type { ReactNode } from 'react'
import { cx } from '../lib/cx.ts'

/** Keys and values, as a small section of a detail. A key the API names is written exactly, in monospace. */
export function Kv({ children, className }: { children: ReactNode; className?: string | undefined }) {
  return <dl className={cx('grid grid-cols-[max-content_minmax(0,1fr)] gap-x-5 gap-y-1.5 px-3.5 py-2.5', className)}>{children}</dl>
}

interface KvRowProps {
  /** What the value is called. */
  name: ReactNode
  /** True when the name is the API's own field, written as the API writes it. */
  exact?: boolean
  children: ReactNode
  /** What the value means, in a sentence, under it. */
  meaning?: ReactNode
}

export function KvRow({ name, exact = false, children, meaning }: KvRowProps) {
  return (
    <>
      <dt className={cx('whitespace-nowrap text-muted', exact ? 'font-mono text-sm' : 'text-[12.5px] leading-[1.5]')}>{name}</dt>
      <dd className="min-w-0 font-mono text-sm break-words">
        {children}
        {meaning !== undefined && <div className="mt-0.5 font-sans text-xs text-ink-2">{meaning}</div>}
      </dd>
    </>
  )
}

/** A small heading inside a detail, over a section of it. */
export function Section({ title, children, aside }: { title: ReactNode; children: ReactNode; aside?: ReactNode }) {
  return (
    <section className="border-t border-line first:border-t-0">
      <h3 className="flex items-baseline gap-2 px-3.5 pt-2.5 pb-0.5 text-xs font-normal text-muted">
        <span>{title}</span>
        {aside !== undefined && <span className="ml-auto">{aside}</span>}
      </h3>
      {children}
    </section>
  )
}
