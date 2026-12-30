import type { ComponentProps } from 'react'
import { tip, type TipAlign, type TipPos } from '../lib/tooltips.ts'

export function ImmediateIcon({ size = 13 }: { size?: number }) {
  return <svg className="btn-immediate-icon" width={size} height={size} viewBox="0 0 24 24"
    fill="none" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
    <path d="M13 2 4 14h7l-1 8 9-12h-7z" />
  </svg>
}

export function EditIcon() {
  return <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="shrink-0">
    <path d="M12 20h9" />
    <path d="M16.5 3.5a2.12 2.12 0 1 1 3 3L7 19l-4 1 1-4Z" />
  </svg>
}

export function CodeIcon() {
  return <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="shrink-0">
    <polyline points="16 18 22 12 16 6" />
    <polyline points="8 6 2 12 8 18" />
  </svg>
}

export function SlidersIcon() {
  return <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor"
    strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className="shrink-0">
    <line x1="4" y1="6" x2="20" y2="6" />
    <circle cx="9" cy="6" r="2" />
    <line x1="4" y1="12" x2="20" y2="12" />
    <circle cx="15" cy="12" r="2" />
    <line x1="4" y1="18" x2="20" y2="18" />
    <circle cx="11" cy="18" r="2" />
  </svg>
}

export type ButtonProps = Omit<ComponentProps<'button'>, 'style'> & {
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger' | 'caution'
  immediate?: boolean
  busy?: boolean
  tooltip?: string
  tooltipPos?: TipPos
  tooltipAlign?: TipAlign
}

export function Button({
  variant = 'secondary', immediate = false, busy, disabled, className = '', type = 'button',
  tooltip, tooltipPos, tooltipAlign, children, ...props
}: ButtonProps) {
  return <button {...props} {...tip(tooltip, tooltipPos, tooltipAlign)} type={type}
    className={`btn btn-${variant}${immediate ? ' btn-immediate' : ''} ${className}`}
    {...(immediate ? { 'data-immediate': 'true' } : {})}
    disabled={disabled || busy} aria-busy={busy}>
    {immediate && <ImmediateIcon />}
    {children}
  </button>
}
