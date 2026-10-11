import { useCallback, useEffect, useState } from 'react'
import { isForbidden } from './api.ts'

export interface Resource<T> {
  /** The last answer the daemon gave, kept while a later attempt fails. */
  data: T | null
  /** Why the latest attempt failed, or null when it succeeded. */
  error: unknown
  /** When the last answer was read, by this browser's clock: the instant its values were true. */
  at: number | null
  refresh: () => void
}

/**
 * Reads something from the daemon now, again whenever asked, and again every interval when one is given.
 * `load` must keep its identity between renders.
 *
 * It does not ask while the page is hidden, and asks at once when it is shown again. And it stops asking on
 * its own after the daemon has said that the token lacks the permission: a token's permissions do not change,
 * so asking again every few seconds would only fill the daemon's log with refusals. Asking by hand still asks.
 */
export function useResource<T>(load: (signal: AbortSignal) => Promise<T>, intervalMs: number | null): Resource<T> {
  const [state, setState] = useState<{ data: T | null; error: unknown; at: number | null }>({ data: null, error: null, at: null })
  const [asked, setAsked] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    let timer: number | undefined
    let waiting = false

    const read = async (): Promise<void> => {
      let refused = false
      try {
        const data = await load(controller.signal)
        setState({ data, error: null, at: Date.now() })
      } catch (error) {
        if (controller.signal.aborted) {
          return
        }

        refused = isForbidden(error)
        setState((previous) => ({ data: previous.data, error, at: previous.at }))
      }

      if (intervalMs !== null && !refused && !controller.signal.aborted) {
        timer = window.setTimeout(again, intervalMs)
      }
    }

    const again = (): void => {
      if (document.visibilityState === 'hidden') {
        waiting = true
      } else {
        void read()
      }
    }

    const shown = (): void => {
      if (waiting && document.visibilityState !== 'hidden') {
        waiting = false
        void read()
      }
    }

    document.addEventListener('visibilitychange', shown)
    void read()
    return () => {
      controller.abort()
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', shown)
    }
  }, [load, intervalMs, asked])

  const refresh = useCallback(() => {
    setAsked((count) => count + 1)
  }, [])

  return { data: state.data, error: state.error, at: state.at, refresh }
}

/** Since when a resource's values are no longer current: the instant they were read, when the latest read failed. */
export function staleSince(resource: Pick<Resource<unknown>, 'data' | 'error' | 'at'>): number | null {
  return resource.data !== null && resource.error !== null ? resource.at : null
}
