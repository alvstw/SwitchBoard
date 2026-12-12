import type { ReactNode } from 'react'

export function Kv({ rows }: { rows: readonly (readonly [string, ReactNode])[] }) {
  return <dl className="kv">{rows.map(([label, value]) =>
    <div key={label}><dt>{label}</dt><dd>{value ?? '—'}</dd></div>)}</dl>
}
