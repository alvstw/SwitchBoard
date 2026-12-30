import type { ReactNode } from 'react'
import { tip, tips, type TipAlign, type TipPos } from '../lib/tooltips.ts'
import { ImmediateIcon } from './Button.tsx'

export type Tone = 'neutral' | 'ok' | 'warn' | 'alert'
export function Badge({
  tone = 'neutral', tooltip, tooltipPos, tooltipAlign, children,
}: {
  tone?: Tone; tooltip?: string; tooltipPos?: TipPos; tooltipAlign?: TipAlign; children: ReactNode
}) {
  return <span className={`badge tone-${tone}`} {...tip(tooltip, tooltipPos, tooltipAlign)}>{children}</span>
}

export type ScopeKind = 'live' | 'draft' | 'staged'
export function ScopeTag({
  kind, tooltip, tooltipPos, tooltipAlign, children,
}: {
  kind: ScopeKind; tooltip?: string; tooltipPos?: TipPos; tooltipAlign?: TipAlign; children: ReactNode
}) {
  return <span className={`scope-tag scope-tag-${kind}`} {...tip(tooltip ?? tips.scope[kind], tooltipPos, tooltipAlign)}>
    {kind === 'live' && <ImmediateIcon size={11} />}
    {children}
  </span>
}
