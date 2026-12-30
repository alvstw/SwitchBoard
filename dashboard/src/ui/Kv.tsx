import type { ReactNode } from 'react'
import { tip } from '../lib/tooltips.ts'

export type KvRow = readonly [string, ReactNode] | readonly [string, ReactNode, string | undefined]

export function Kv({ rows }: { rows: readonly KvRow[] }) {
  return <dl className="kv">{rows.map(([label, value, tooltip]) =>
    <div key={label}>
      <dt className={tooltip ? 'tip-label' : undefined} {...tip(tooltip, 'top', 'start')}>{label}</dt>
      <dd>{value ?? '—'}</dd>
    </div>)}</dl>
}
