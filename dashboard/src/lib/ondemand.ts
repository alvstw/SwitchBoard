// Something that is asked for by hand. It is asked when its page is opened and when a person asks again, and
// at no other time: nothing here sets a timer, looks at the clock to decide anything, or listens for the page
// being shown again. It is for an answer that costs the daemon something to make. The leak audit is the one
// today: each ask makes the daemon read the engine four times, and nothing is to ask for it on a timer.
//
// It is a small store a component subscribes to, and can be tried without one.

export interface Asked<Value> {
  /** The last answer the daemon gave, kept while a later ask fails. */
  data: Value | null
  /** Why the latest ask failed, or null when it succeeded or nothing has been asked. */
  error: unknown
  /** When the last answer was read, by this browser's clock. */
  at: number | null
  /** Whether an ask is on its way and has not been answered. */
  asking: boolean
}

type Load<Value> = (signal: AbortSignal) => Promise<Value>

export class OnDemand<Value> {
  readonly #load: Load<Value>
  readonly #now: () => number
  readonly #listeners = new Set<() => void>()
  #state: Asked<Value> = { data: null, error: null, at: null, asking: false }
  #flight: AbortController | null = null
  #open = false
  #due = false

  constructor(load: Load<Value>, now: () => number = Date.now) {
    this.#load = load
    this.#now = now
  }

  readonly subscribe = (listener: () => void): (() => void) => {
    this.#listeners.add(listener)
    return () => {
      this.#listeners.delete(listener)
    }
  }

  readonly read = (): Asked<Value> => this.#state

  /**
   * The page was opened: it is asked once. The ask waits for the end of the turn it was opened in, so that a
   * page that is opened, closed, and opened again within one turn, as React does while developing, asks once
   * and not twice.
   */
  readonly open = (): void => {
    this.#open = true
    if (this.#due) {
      return
    }

    this.#due = true
    queueMicrotask(() => {
      this.#due = false
      this.ask()
    })
  }

  /**
   * A person asked again. Nothing is asked while an ask is still on its way, or after the page was closed:
   * one press is one ask. Says whether it asked.
   */
  readonly ask = (): boolean => {
    if (!this.#open || this.#flight !== null) {
      return false
    }

    void this.#ask()
    return true
  }

  /** The page was closed. An ask on its way is given up, and nothing is asked until the page is opened again. */
  readonly close = (): void => {
    this.#open = false
    this.#flight?.abort()
    this.#flight = null
    if (this.#state.asking) {
      this.#set({ ...this.#state, asking: false })
    }
  }

  async #ask(): Promise<void> {
    const flight = new AbortController()
    this.#flight = flight
    this.#set({ ...this.#state, asking: true })

    let next: Asked<Value>
    try {
      next = { data: await this.#load(flight.signal), error: null, at: this.#now(), asking: false }
    } catch (error) {
      next = { data: this.#state.data, error, at: this.#state.at, asking: false }
    }

    // An ask that was given up says nothing: the page it was for is closed.
    if (this.#flight === flight) {
      this.#flight = null
      this.#set(next)
    }
  }

  #set(state: Asked<Value>): void {
    this.#state = state
    for (const listener of this.#listeners) {
      listener()
    }
  }
}
