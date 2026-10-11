// A status is always three things together: a shape, a word, and a colour. The shape and the word tell it apart
// for a reader who does not see the colour, and the word is what a screen reader says for the shape.

export type Status = 'up' | 'attention' | 'down' | 'idle' | 'notAsked' | 'unknown'

export const Statuses: readonly Status[] = ['up', 'attention', 'down', 'idle', 'notAsked', 'unknown']

const Shapes: Record<Status, string> = {
  up: '●',
  attention: '▲',
  down: '✕',
  idle: '○',
  notAsked: '–',
  unknown: '?',
}

const Words: Record<Status, string> = {
  up: 'up',
  attention: 'attention',
  down: 'down',
  idle: 'idle',
  notAsked: 'not asked',
  unknown: 'unknown',
}

// Which of several statuses speaks for all of them: the one that most needs a person. Unknown ranks above up,
// because a thing that cannot be read is not known to work.
const Weight: Record<Status, number> = { down: 5, attention: 4, unknown: 3, up: 2, idle: 1, notAsked: 0 }

export function shapeOf(status: Status): string {
  return Shapes[status]
}

export function wordOf(status: Status): string {
  return Words[status]
}

/** The status that speaks for a set: the one that most needs a person. Nothing at all is not asked. */
export function worstOf(statuses: readonly Status[]): Status {
  return statuses.reduce<Status>((worst, status) => (Weight[status] > Weight[worst] ? status : worst), 'notAsked')
}

/** Whether a status is one a person should look at: the row a page opens on, when there is one. */
export function needsAPerson(status: Status): boolean {
  return status === 'down' || status === 'attention'
}
