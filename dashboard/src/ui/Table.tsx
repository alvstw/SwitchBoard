import type { ReactNode } from 'react'
import { tip, type TipAlign } from '../lib/tooltips.ts'

export type TableHeader = string | { label: string; tooltip?: string; align?: TipAlign }

export function Table({ caption, headers, children }: {
  caption: string; headers: readonly TableHeader[]; children: ReactNode
}) {
  return <div className="table-wrap"><table>
    <caption className="sr-only">{caption}</caption>
    <thead><tr>{headers.map(header => {
      if (typeof header === 'string') return <th scope="col" key={header}>{header}</th>
      return <th scope="col" key={header.label}>
        {header.tooltip
          ? <span className="tip-label" {...tip(header.tooltip, 'bottom', header.align ?? 'start')}>{header.label}</span>
          : header.label}
      </th>
    })}</tr></thead>
    <tbody>{children}</tbody>
  </table></div>
}
