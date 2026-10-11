// The keys. Every action on the dashboard is reachable without a pointer, and every action shows its key. This
// is the one table of them: what a press means, and what the list behind '?' says, both come from here.

import type { PageId } from './address.ts'
import { Pages } from './address.ts'

/** What a page can be asked to do by a key of its own. Each asks first; none changes anything by itself. */
export type PageAction = 'recovery-mode' | 'select' | 'engine-ui-open' | 'engine-ui-close' | 'forget-token'

export type KeyAction =
  | { do: 'go'; page: PageId }
  | { do: 'move'; by: 1 | -1 }
  | { do: 'edge'; to: 'first' | 'last' }
  | { do: 'into' }
  | { do: 'out' }
  | { do: 'filter' }
  | { do: 'keys' }
  | { do: 'sources' }
  | { do: 'ask-again' }
  | { do: 'theme' }
  | { do: 'act'; action: PageAction }
  | { do: 'confirm' }
  | { do: 'cancel' }

export interface KeyPress {
  key: string
  meta: boolean
  ctrl: boolean
  alt: boolean
  /** Whether the key is being held down, and this is one of its repeats. */
  repeat: boolean
}

export interface KeyContext {
  page: PageId | null
  /** Focus is in a field that takes text. */
  typing: boolean
  /** Focus is on something that a press of Enter or Space already works: a button, a link. */
  onControl: boolean
  /** A change has been asked for and waits to be confirmed or cancelled. */
  asking: boolean
  /** A dialog is open and has the keys. */
  dialog: boolean
}

interface PageKey {
  key: string
  page: PageId
  action: PageAction
  says: string
}

const PageKeys: readonly PageKey[] = [
  { key: 'm', page: 'network', action: 'recovery-mode', says: 'Switch the recovery mode…' },
  { key: 's', page: 'network/routing', action: 'select', says: 'Select the chosen member…' },
  { key: 'o', page: 'network/engine', action: 'engine-ui-open', says: 'Open the engine UI…' },
  { key: 'c', page: 'network/engine', action: 'engine-ui-close', says: 'Close the engine UI…' },
  { key: 'f', page: 'platform/access', action: 'forget-token', says: 'Forget the token…' },
]

const Everywhere: Readonly<Record<string, KeyAction>> = {
  ArrowDown: { do: 'move', by: 1 },
  j: { do: 'move', by: 1 },
  ArrowUp: { do: 'move', by: -1 },
  k: { do: 'move', by: -1 },
  Home: { do: 'edge', to: 'first' },
  g: { do: 'edge', to: 'first' },
  End: { do: 'edge', to: 'last' },
  G: { do: 'edge', to: 'last' },
  ArrowRight: { do: 'into' },
  l: { do: 'into' },
  Enter: { do: 'into' },
  ArrowLeft: { do: 'out' },
  h: { do: 'out' },
  Escape: { do: 'out' },
  '/': { do: 'filter' },
  '?': { do: 'keys' },
  '{': { do: 'sources' },
  r: { do: 'ask-again' },
  t: { do: 'theme' },
}

/** The key a page's action is worked by, to show on the action. */
export function keyOf(action: PageAction): string {
  const found = PageKeys.find((entry) => entry.action === action)
  if (found === undefined) {
    throw new Error(`The action ${action} has no key.`)
  }

  return found.key
}

/**
 * What a press means here and now, or null when it means nothing and is the browser's.
 * A press with a modifier is never taken: the browser's and the system's own shortcuts stay theirs.
 */
export function resolveKey(press: KeyPress, context: KeyContext): KeyAction | null {
  if (press.meta || press.ctrl || press.alt || context.dialog) {
    return null
  }

  // In a field every key is text, except the one that leaves it.
  if (context.typing) {
    return press.key === 'Escape' ? { do: 'out' } : null
  }

  // A button or a link that has the focus already answers Enter and Space, and answers once.
  if (context.onControl && (press.key === 'Enter' || press.key === ' ')) {
    return null
  }

  // While a change waits for its answer there are two keys, and a held key confirms nothing.
  if (context.asking) {
    if (press.key === 'Enter') {
      return press.repeat ? null : { do: 'confirm' }
    }

    return press.key === 'Escape' ? { do: 'cancel' } : null
  }

  const page = Pages.find((candidate) => candidate.key === press.key)
  if (page !== undefined) {
    return { do: 'go', page: page.id }
  }

  const own = PageKeys.find((entry) => entry.key === press.key && entry.page === context.page)
  if (own !== undefined) {
    return press.repeat ? null : { do: 'act', action: own.action }
  }

  // Asking again is asked once for a press. A key that is held down repeats, and a repeat asks the daemon
  // nothing: one of the things asked again makes the daemon read the engine four times.
  const everywhere = Everywhere[press.key] ?? null
  return everywhere !== null && everywhere.do === 'ask-again' && press.repeat ? null : everywhere
}

export interface KeyLine {
  keys: readonly string[]
  says: string
}

export interface KeySection {
  title: string
  lines: readonly KeyLine[]
}

/** The list behind '?': every key there is, by where it works. */
export function listKeys(): KeySection[] {
  const sections: KeySection[] = [
    { title: 'Pages', lines: Pages.map((page) => ({ keys: [page.key], says: page.title })) },
    {
      title: 'On every page',
      lines: [
        { keys: ['↑', '↓', 'k', 'j'], says: 'Move the chosen row' },
        { keys: ['Home', 'End', 'g', 'G'], says: 'The first row, the last row' },
        { keys: ['→', 'l', '⏎'], says: 'Into the chosen row: its members, or its page' },
        { keys: ['←', 'h', 'esc'], says: 'Back out to the list' },
        { keys: ['/'], says: 'Filter the list' },
        { keys: ['{'], says: 'Show the calls that filled this page' },
        { keys: ['r'], says: 'Ask the daemon again now' },
        { keys: ['t'], says: 'Theme: system, dark, light' },
        { keys: ['?'], says: 'This list' },
      ],
    },
    {
      title: 'When a change is asked for',
      lines: [
        { keys: ['⏎'], says: 'Confirm it' },
        { keys: ['esc'], says: 'Cancel it' },
      ],
    },
  ]

  for (const page of Pages) {
    const own = PageKeys.filter((entry) => entry.page === page.id)
    if (own.length > 0) {
      sections.push({ title: page.title, lines: own.map((entry) => ({ keys: [entry.key], says: entry.says })) })
    }
  }

  return sections
}

/** Every key that is taken on a page, for the test that no two actions share one. */
export function keysTakenOn(page: PageId): string[] {
  return [...Pages.map((candidate) => candidate.key), ...PageKeys.filter((entry) => entry.page === page).map((entry) => entry.key), ...Object.keys(Everywhere)]
}
