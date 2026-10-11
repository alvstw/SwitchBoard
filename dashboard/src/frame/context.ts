// What the frame hands to every page: the calls behind it, the keys, the address, the time, and the theme.

import { createContext, useContext, useEffect, useSyncExternalStore } from 'react'
import type { Address } from '../lib/address.ts'
import type { CallBook } from '../lib/calls.ts'
import { CallLog } from '../lib/calls.ts'
import type { KeyHandler } from '../lib/desk.ts'
import { KeyDesk } from '../lib/desk.ts'
import { currentAddress, currentTheme, currentTime, subscribeToAddress, subscribeToClock, subscribeToTheme } from '../lib/stores.ts'
import type { ThemeChoice } from '../lib/theme.ts'

const NoCalls = new CallLog()
const NoDesk = new KeyDesk()

/** The record of every call this session has made. */
export const CallsContext = createContext<CallLog>(NoCalls)

/** Whether the calls behind every panel of the page are shown: what the '{' key switches. */
export const SourcesContext = createContext(false)

/** Where a key goes once it is known what it means. */
export const DeskContext = createContext<KeyDesk>(NoDesk)

/** The latest call of every route, drawn again whenever one is answered. */
export function useCalls(): CallBook {
  const log = useContext(CallsContext)
  return useSyncExternalStore(log.subscribe, log.read)
}

/** Takes the page's keys for as long as the page is shown. */
export function usePageKeys(handler: KeyHandler): void {
  const desk = useContext(DeskContext)
  useEffect(() => desk.claim(handler))
}

/** The time, by this browser's clock, told once a second. */
export function useNow(): number {
  return useSyncExternalStore(subscribeToClock, currentTime)
}

export function useAddress(): Address {
  return useSyncExternalStore(subscribeToAddress, currentAddress)
}

export function useThemeChoice(): ThemeChoice {
  return useSyncExternalStore(subscribeToTheme, currentTheme)
}
