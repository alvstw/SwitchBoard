import type { ReactNode } from 'react'

export function Table({ caption, headers, children }: {
  caption: string; headers: readonly string[]; children: ReactNode
}) {
  return <div className="table-wrap"><table>
    <caption className="sr-only">{caption}</caption>
    <thead><tr>{headers.map(label => <th scope="col" key={label}>{label}</th>)}</tr></thead>
    <tbody>{children}</tbody>
  </table></div>
}
