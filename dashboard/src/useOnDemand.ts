import { useEffect, useState, useSyncExternalStore } from 'react'
import type { Asked } from './lib/ondemand.ts'
import { OnDemand } from './lib/ondemand.ts'

export interface AskedByHand<T> extends Asked<T> {
  /** Asks again, now. It does nothing while an ask is still on its way. */
  ask: () => void
}

/**
 * Reads something from the daemon when the page that shows it is opened, and again when a person asks, and at
 * no other time. Unlike `useResource` it takes no interval and has none: it does not ask again when the page
 * is drawn again, when the tab is shown again, or when anything else on the page is asked again.
 *
 * What is asked is the `load` the page was opened with.
 */
export function useOnDemand<T>(load: (signal: AbortSignal) => Promise<T>): AskedByHand<T> {
  const [asked] = useState(() => new OnDemand(load))

  useEffect(() => {
    asked.open()
    return asked.close
  }, [asked])

  const state = useSyncExternalStore(asked.subscribe, asked.read)
  return { ...state, ask: asked.ask }
}
