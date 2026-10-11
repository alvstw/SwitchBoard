import { useEffect, useRef } from 'react'
import type { RefObject } from 'react'
import { edgeOf, stepFrom } from '../lib/chosen.ts'
import type { KeyAction } from '../lib/keys.ts'

/**
 * Keeps the chosen row in view, and keeps the keyboard's focus on it when the focus was already in the list:
 * the arrows move the chosen row from anywhere, and a focus that stood on a row moves with it.
 */
export function useFollowChosen(chosen: string | null): RefObject<HTMLDivElement | null> {
  const list = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const within = list.current
    if (within === null || chosen === null) {
      return
    }

    within.querySelector('tr[data-chosen]')?.scrollIntoView({ block: 'nearest' })
    if (within.contains(document.activeElement)) {
      within.querySelector<HTMLElement>('tr[data-chosen] [data-row-name]')?.focus()
    }
  }, [chosen])

  return list
}

/** Answers the keys that move the chosen row of a list. Says whether the action was one of them. */
export function moveChosen(action: KeyAction, ids: readonly string[], chosen: string | null, choose: (id: string) => void): boolean {
  if (action.do !== 'move' && action.do !== 'edge') {
    return false
  }

  const next = action.do === 'move' ? stepFrom(ids, chosen, action.by) : edgeOf(ids, action.to)
  if (next !== null && next !== chosen) {
    choose(next)
  }

  return ids.length > 0
}
