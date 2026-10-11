// The calls behind the page. Every call to the daemon leaves a record, and the latest for each route is kept:
// it is what `{ }` on a panel shows, what the line at the bottom reads its freshness from, and the evidence for
// what this session may do. Nothing here holds a token, and an answer that carries a secret is never kept.

import type { CallRecord } from '../api.ts'

/** How a panel names a call that fills it: the method and the route as the API writes it. */
export function nameOfCall(method: string, route: string): string {
  return `${method} ${route}`
}

export type CallBook = ReadonlyMap<string, CallRecord>

/**
 * The latest record for each call, and beside it the latest that the daemon itself answered. It tells its
 * listeners when it changes, and holds nothing else.
 */
export class CallLog {
  #latest: CallBook = new Map()
  #answered: CallBook = new Map()
  readonly #listeners = new Set<() => void>()

  readonly record = (record: CallRecord): void => {
    const name = nameOfCall(record.method, record.route)
    this.#latest = new Map(this.#latest).set(name, record)
    if (wasAnswered(record)) {
      this.#answered = new Map(this.#answered).set(name, record)
    }

    for (const listener of this.#listeners) {
      listener()
    }
  }

  readonly subscribe = (listener: () => void): (() => void) => {
    this.#listeners.add(listener)
    return () => {
      this.#listeners.delete(listener)
    }
  }

  /** The latest call of each route, however it ended. */
  readonly read = (): CallBook => this.#latest

  /**
   * The latest call of each route that the daemon itself answered. What the daemon said about a permission
   * stays said while it is silent: silence afterwards proves nothing either way.
   */
  readonly readAnswered = (): CallBook => this.#answered
}

/** Whether a call was answered by the daemon itself, whatever it said: a refusal is an answer too. */
export function wasAnswered(record: CallRecord): boolean {
  return record.status !== null && record.kind !== 'DaemonUnreachable' && !(record.kind === null && (record.status === 502 || record.status === 504))
}

export interface Freshness {
  /** The latest instant the daemon answered a read, by this browser's clock. Null before the first answer. */
  lastAnswerAt: number | null
  /** Since when nothing has answered: the earliest unanswered call among the latest of every route. */
  silentSince: number | null
}

/**
 * How fresh the page is, from the latest call of every route. The daemon is silent when the most recent of
 * them all went unanswered; it is then silent since the first of the latest calls that did.
 */
export function freshnessOf(calls: CallBook): Freshness {
  const records = [...calls.values()]
  const answered = records.filter(wasAnswered)
  const unanswered = records.filter((record) => !wasAnswered(record))
  const lastAnswerAt = answered.length === 0 ? null : Math.max(...answered.map((record) => record.askedAt))
  const lastAskedAt = records.length === 0 ? null : Math.max(...records.map((record) => record.askedAt))
  const latest = records.find((record) => record.askedAt === lastAskedAt)
  const silent = latest !== undefined && !wasAnswered(latest)

  return { lastAnswerAt, silentSince: silent ? Math.min(...unanswered.map((record) => record.askedAt)) : null }
}

/** The answer as text to read or to copy, exactly as it was given. */
export function writeBody(record: CallRecord): string {
  if (record.withheld) {
    return 'This answer carries a secret. It was handed to the page that asked and is kept nowhere else.'
  }

  return record.body === null || record.body === undefined ? 'No answer was read.' : JSON.stringify(record.body, null, 2)
}
