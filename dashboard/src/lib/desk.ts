// Where a key goes once it is known what it means. The frame owns the keys; the page that is showing claims
// the ones it can answer, and a change that waits for its answer claims Enter and Escape for as long as it
// waits. Nothing here touches the document: it is a switchboard for actions, and can be tried without one.

import type { KeyAction } from './keys.ts'

/** Answers an action, and says whether it did. An action nobody answers is left to the browser. */
export type KeyHandler = (action: KeyAction) => boolean

export interface Asked {
  confirm: () => void
  cancel: () => void
}

export class KeyDesk {
  #page: KeyHandler | null = null
  readonly #asked: Asked[] = []

  /** The page that is showing takes the keys until what is returned is called. The latest claim holds. */
  claim(handler: KeyHandler): () => void {
    this.#page = handler
    return () => {
      if (this.#page === handler) {
        this.#page = null
      }
    }
  }

  /** A change that waits for its answer takes Enter and Escape until what is returned is called. */
  ask(asked: Asked): () => void {
    this.#asked.push(asked)
    return () => {
      const index = this.#asked.indexOf(asked)
      if (index >= 0) {
        this.#asked.splice(index, 1)
      }
    }
  }

  get asking(): boolean {
    return this.#asked.length > 0
  }

  /** Hands an action to whoever answers it. The change asked for last answers confirm and cancel. */
  send(action: KeyAction): boolean {
    const asked = this.#asked.at(-1)
    if (action.do === 'confirm' || action.do === 'cancel') {
      if (asked === undefined) {
        return false
      }

      if (action.do === 'confirm') {
        asked.confirm()
      } else {
        asked.cancel()
      }

      return true
    }

    return this.#page?.(action) ?? false
  }
}
