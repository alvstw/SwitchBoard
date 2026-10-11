// The three things the page reads from the browser itself: the address after the '#', the time, and the theme.
// Each is a small store a component subscribes to, so that only what shows a value is drawn again when it
// changes.

import type { Address, PageId } from './address.ts'
import { formatAddress, parseAddress } from './address.ts'
import type { ThemeChoice } from './theme.ts'
import { isThemeChoice } from './theme.ts'

type Listener = () => void

class Listeners {
  readonly #all = new Set<Listener>()

  add(listener: Listener): () => void {
    this.#all.add(listener)
    return () => {
      this.#all.delete(listener)
    }
  }

  tell(): void {
    for (const listener of this.#all) {
      listener()
    }
  }

  get none(): boolean {
    return this.#all.size === 0
  }
}

// ---------- the address ----------

const addressListeners = new Listeners()
let address: Address = parseAddress(globalThis.location.hash)

function readAddress(): void {
  address = parseAddress(globalThis.location.hash)
  addressListeners.tell()
}

export function subscribeToAddress(listener: Listener): () => void {
  if (addressListeners.none) {
    // Nobody was listening, so the address may have changed unseen: it is read afresh before anyone is told.
    address = parseAddress(globalThis.location.hash)
    globalThis.addEventListener('hashchange', readAddress)
  }

  const remove = addressListeners.add(listener)
  return () => {
    remove()
    if (addressListeners.none) {
      globalThis.removeEventListener('hashchange', readAddress)
    }
  }
}

export function currentAddress(): Address {
  return address
}

/** Opens a page. It is a step in the browser's history, so Back returns from it. */
export function goTo(page: PageId, rest: readonly string[] = []): void {
  const next = formatAddress(page, rest)
  if (globalThis.location.hash !== next) {
    globalThis.location.hash = next
  }
}

/** Names the chosen row in the address without adding a step to the history: Back leaves the page, not the row. */
export function choose(page: PageId, rest: readonly string[]): void {
  const next = formatAddress(page, rest)
  if (globalThis.location.hash !== next) {
    globalThis.history.replaceState(null, '', next)
    readAddress()
  }
}

// ---------- the time ----------

const clockListeners = new Listeners()
let now = Date.now()
let ticking: ReturnType<typeof setInterval> | undefined

function tick(): void {
  now = Date.now()
  clockListeners.tell()
}

/** The time, told once a second for as long as something on the page shows it. */
export function subscribeToClock(listener: Listener): () => void {
  if (clockListeners.none) {
    now = Date.now()
    ticking = setInterval(tick, 1000)
  }

  const remove = clockListeners.add(listener)
  return () => {
    remove()
    if (clockListeners.none) {
      clearInterval(ticking)
    }
  }
}

export function currentTime(): number {
  return now
}

// ---------- the theme ----------

// The theme is the one thing the dashboard keeps beyond the tab: it is a preference about colours and says
// nothing about the system. The token is never kept this way.
const ThemeKey = 'switchboard.theme'
const themeListeners = new Listeners()

function storedTheme(): ThemeChoice {
  try {
    const stored = globalThis.localStorage.getItem(ThemeKey)
    return isThemeChoice(stored) ? stored : 'system'
  } catch {
    return 'system'
  }
}

let theme: ThemeChoice = storedTheme()

/** Puts the choice on the page. 'system' removes it, and the page then follows the system's appearance. */
export function applyTheme(choice: ThemeChoice): void {
  const root = globalThis.document.documentElement
  if (choice === 'system') {
    root.removeAttribute('data-theme')
  } else {
    root.setAttribute('data-theme', choice)
  }
}

export function subscribeToTheme(listener: Listener): () => void {
  return themeListeners.add(listener)
}

export function currentTheme(): ThemeChoice {
  return theme
}

export function setTheme(choice: ThemeChoice): void {
  theme = choice
  applyTheme(choice)
  try {
    globalThis.localStorage.setItem(ThemeKey, choice)
  } catch {
    // A browser that keeps nothing still shows the theme for as long as the page is open.
  }

  themeListeners.tell()
}
