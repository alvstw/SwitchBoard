// The typed filter of a list. Every word typed must be found in the row, in any of its fields, whatever its
// case. A word written as field:value is looked for in that field alone.

export type Fields = Readonly<Record<string, string | null | undefined>>

function holds(text: string | null | undefined, word: string): boolean {
  return typeof text === 'string' && text.toLowerCase().includes(word)
}

/** Whether a row passes a filter. An empty filter passes everything. */
export function passes(filter: string, fields: Fields): boolean {
  const words = filter.toLowerCase().split(/\s+/).filter((word) => word !== '')
  return words.every((word) => {
    const cut = word.indexOf(':')
    if (cut > 0) {
      const name = word.slice(0, cut)
      const field = Object.keys(fields).find((key) => key.toLowerCase() === name)
      if (field !== undefined) {
        return holds(fields[field], word.slice(cut + 1))
      }
    }

    return Object.values(fields).some((text) => holds(text, word))
  })
}

/** How many rows pass, said against how many there are: "3 of 12", or "12" when nothing is filtered out. */
export function countOf(shown: number, all: number): string {
  return shown === all ? String(all) : `${String(shown)} of ${String(all)}`
}
