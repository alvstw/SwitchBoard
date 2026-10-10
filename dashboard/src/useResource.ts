import { useCallback, useEffect, useState } from 'react'

export interface Resource<T> {
  /** The last answer the daemon gave, kept while a later attempt fails. */
  data: T | null
  /** Why the latest attempt failed, or null when it succeeded. */
  error: unknown
  refresh: () => void
}

/**
 * Reads something from the daemon now, again whenever asked, and again every interval when one is given.
 * `load` must keep its identity between renders.
 */
export function useResource<T>(load: (signal: AbortSignal) => Promise<T>, intervalMs: number | null): Resource<T> {
  const [state, setState] = useState<{ data: T | null; error: unknown }>({ data: null, error: null })
  const [asked, setAsked] = useState(0)

  useEffect(() => {
    const controller = new AbortController()
    let timer: number | undefined

    const read = async (): Promise<void> => {
      try {
        const data = await load(controller.signal)
        setState({ data, error: null })
      } catch (error) {
        if (controller.signal.aborted) {
          return
        }

        setState((previous) => ({ data: previous.data, error }))
      }

      if (intervalMs !== null && !controller.signal.aborted) {
        timer = window.setTimeout(() => void read(), intervalMs)
      }
    }

    void read()
    return () => {
      controller.abort()
      window.clearTimeout(timer)
    }
  }, [load, intervalMs, asked])

  const refresh = useCallback(() => {
    setAsked((count) => count + 1)
  }, [])

  return { data: state.data, error: state.error, refresh }
}
