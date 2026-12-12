import type { ReactNode } from 'react'

export function Card({ title, actions, children, className = '' }: {
  title?: ReactNode; actions?: ReactNode; children: ReactNode; className?: string
}) {
  return <section className={`card ${className}`}>
    {(title || actions) && <header className="between"><h2>{title}</h2>{actions}</header>}
    {children}
  </section>
}
