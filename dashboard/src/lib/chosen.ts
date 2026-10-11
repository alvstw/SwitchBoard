// The chosen row of a list. A page opens with its most telling row chosen; an address may name another; the
// arrows move from there. What is chosen is always a row that is listed, or nothing when there are none.

/**
 * An id for each row of a list, from the name the API gives the row. A name that comes a second time gets its
 * count beside it, so that no two rows are ever one: a row that shared an id would be drawn once, or not at all.
 */
export function idsOf(names: readonly string[]): string[] {
  const seen = new Map<string, number>()
  return names.map((name) => {
    const count = (seen.get(name) ?? 0) + 1
    seen.set(name, count)
    return count === 1 ? name : `${name} (${String(count)})`
  })
}

/** The row an address names when it is listed, otherwise the most telling one, otherwise the first. */
export function chosenAmong(ids: readonly string[], named: string | null, telling: string | null): string | null {
  if (named !== null && ids.includes(named)) {
    return named
  }

  return telling !== null && ids.includes(telling) ? telling : (ids[0] ?? null)
}

/** The row a number of steps from the chosen one. It stops at the ends: a list does not wrap around. */
export function stepFrom(ids: readonly string[], chosen: string | null, by: number): string | null {
  if (ids.length === 0) {
    return null
  }

  const at = chosen === null ? -1 : ids.indexOf(chosen)
  if (at < 0) {
    return ids[0] ?? null
  }

  return ids[Math.min(ids.length - 1, Math.max(0, at + by))] ?? null
}

/** The first or the last row. */
export function edgeOf(ids: readonly string[], to: 'first' | 'last'): string | null {
  return (to === 'first' ? ids[0] : ids.at(-1)) ?? null
}
