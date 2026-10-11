// Instants on screen. The API speaks UTC, and so does every instant shown here. This Mac's own time stands
// beside it where there is room, and a relative time only ever beside its instant.

function two(value: number): string {
  return String(value).padStart(2, '0')
}

function three(value: number): string {
  return String(value).padStart(3, '0')
}

/** Reads an instant as the API writes it. What is not an instant is null, never a guess. */
export function parseInstant(text: string | null | undefined): number | null {
  if (typeof text !== 'string' || text === '') {
    return null
  }

  const at = Date.parse(text)
  return Number.isNaN(at) ? null : at
}

function utcDate(at: Date): string {
  return `${String(at.getUTCFullYear())}-${two(at.getUTCMonth() + 1)}-${two(at.getUTCDate())}`
}

function utcTime(at: Date, milliseconds: boolean): string {
  const time = `${two(at.getUTCHours())}:${two(at.getUTCMinutes())}:${two(at.getUTCSeconds())}`
  return milliseconds ? `${time}.${three(at.getUTCMilliseconds())}` : time
}

/** The whole instant in UTC: 2026-10-11T06:52:07Z, to the millisecond where order matters. */
export function utcInstant(at: number, milliseconds = false): string {
  const date = new Date(at)
  return `${utcDate(date)}T${utcTime(date, milliseconds)}Z`
}

/** The time of day in UTC: 06:52:07Z. */
export function utcClock(at: number, milliseconds = false): string {
  return `${utcTime(new Date(at), milliseconds)}Z`
}

/**
 * An instant for a row of a list: the time of day in UTC, with its date in front when that is not today's in
 * UTC, so that two rows a day apart never read alike.
 */
export function utcInList(at: number, now: number, milliseconds = false): string {
  const date = new Date(at)
  const time = `${utcTime(date, milliseconds)}Z`
  return utcDate(date) === utcDate(new Date(now)) ? time : `${utcDate(date)} ${time}`
}

/** An offset from UTC as a clock writes it: +08, -03, +05:30. Minutes are east of UTC. */
export function offsetLabel(offsetMinutes: number): string {
  const sign = offsetMinutes < 0 ? '-' : '+'
  const size = Math.abs(Math.round(offsetMinutes))
  const minutes = size % 60
  return `${sign}${two(Math.floor(size / 60))}${minutes === 0 ? '' : `:${two(minutes)}`}`
}

/** The time of day on a clock that runs the given minutes east of UTC, with that offset: 14:52:07 +08. */
export function clockAt(at: number, offsetMinutes: number): string {
  return `${utcTime(new Date(at + offsetMinutes * 60_000), false)} ${offsetLabel(offsetMinutes)}`
}

/** How far this Mac's clock stands east of UTC at an instant, in minutes. It moves with daylight saving. */
export function offsetOfThisMac(at: number): number {
  return -new Date(at).getTimezoneOffset()
}

/**
 * A length of time in its two largest units: 12 s, 21 m, 5 h 40 m, 3 d 2 h. Never a sentence, and never
 * rounded up into the next unit.
 */
export function span(milliseconds: number): string {
  const seconds = Math.floor(Math.abs(milliseconds) / 1000)
  if (seconds < 60) {
    return `${String(seconds)} s`
  }

  const minutes = Math.floor(seconds / 60)
  if (minutes < 60) {
    return `${String(minutes)} m`
  }

  const hours = Math.floor(minutes / 60)
  if (hours < 24) {
    return minutes % 60 === 0 ? `${String(hours)} h` : `${String(hours)} h ${String(minutes % 60)} m`
  }

  const days = Math.floor(hours / 24)
  return hours % 24 === 0 ? `${String(days)} d` : `${String(days)} d ${String(hours % 24)} h`
}

/** How long ago an instant was, or how far ahead it is: "21 m ago", "in 29 m". */
export function fromNow(at: number, now: number): string {
  return at > now ? `in ${span(at - now)}` : `${span(now - at)} ago`
}

/** A call's duration: whole milliseconds below a second, and seconds to a hundredth above. */
export function duration(milliseconds: number): string {
  return milliseconds < 1000 ? `${String(Math.round(milliseconds))} ms` : `${(milliseconds / 1000).toFixed(2)} s`
}
