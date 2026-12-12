import { destinations, type Destination } from './address.ts'

export type Shortcut = Destination | 'help' | 'close' | 'filter' | 'next' | 'previous'
type Key = Pick<KeyboardEvent, 'key'> & Partial<Pick<KeyboardEvent,
  'ctrlKey' | 'altKey' | 'metaKey' | 'shiftKey' | 'isComposing' | 'defaultPrevented'>>

export function matchShortcut(event: Key, typing = false): Shortcut | null {
  if (typing || event.isComposing || event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey) return null
  if (event.key === '?') return 'help'
  if (event.shiftKey) return null
  switch (event.key) {
    case 'Escape': return 'close'
    case '/': return 'filter'
    case 'j': case 'ArrowDown': return 'next'
    case 'k': case 'ArrowUp': return 'previous'
    default: return /^[1-5]$/.test(event.key) ? destinations[Number(event.key) - 1]?.id ?? null : null
  }
}

export function isTyping(target: EventTarget | null): boolean {
  return target instanceof Element && !!target.closest('input, textarea, select, [contenteditable]:not([contenteditable=false]), [role=textbox]')
}
