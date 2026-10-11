import assert from 'node:assert/strict'
import { test } from 'node:test'
import { clockAt, duration, fromNow, offsetLabel, parseInstant, span, utcClock, utcInList, utcInstant } from './time.ts'

const At = Date.UTC(2026, 9, 11, 6, 52, 7, 118)

await test('an instant is read as the API writes it, and what is not an instant is not guessed at', () => {
  assert.equal(parseInstant('2026-10-11T06:52:07.118+00:00'), At)
  assert.equal(parseInstant('2026-10-11T14:52:07.118+08:00'), At)
  assert.equal(parseInstant('2026-10-11T06:52:07.118Z'), At)
  for (const not of [null, undefined, '', 'soon', '2026-13-45T00:00:00Z']) {
    assert.equal(parseInstant(not), null)
  }
})

// Always UTC: an instant is written the same whatever zone the browser is in.
await test('an instant is written in UTC, to the second, and to the millisecond where order matters', () => {
  assert.equal(utcInstant(At), '2026-10-11T06:52:07Z')
  assert.equal(utcInstant(At, true), '2026-10-11T06:52:07.118Z')
  assert.equal(utcClock(At), '06:52:07Z')
  assert.equal(utcClock(At, true), '06:52:07.118Z')
  assert.equal(utcInstant(Date.UTC(2027, 0, 2, 3, 4, 5, 6), true), '2027-01-02T03:04:05.006Z')
})

await test('a row shows the time of day, and the date too when that is not today in UTC', () => {
  const now = Date.UTC(2026, 9, 11, 23, 59, 59)

  assert.equal(utcInList(At, now), '06:52:07Z')
  assert.equal(utcInList(At, now, true), '06:52:07.118Z')
  assert.equal(utcInList(Date.UTC(2026, 9, 10, 23, 59, 59), now), '2026-10-10 23:59:59Z')
  assert.equal(utcInList(At, Date.UTC(2026, 9, 12, 0, 0, 0)), '2026-10-11 06:52:07Z')
})

await test('this Mac’s time is the same instant on a clock with its offset written beside it', () => {
  assert.equal(clockAt(At, 480), '14:52:07 +08')
  assert.equal(clockAt(At, 0), '06:52:07 +00')
  assert.equal(clockAt(At, -420), '23:52:07 -07')
  assert.equal(clockAt(At, 330), '12:22:07 +05:30')
  assert.deepEqual([480, -180, 345, -570, 0].map(offsetLabel), ['+08', '-03', '+05:45', '-09:30', '+00'])
})

// A length of time is never rounded up into the next unit: 59 s is not a minute.
await test('a length of time is said in its two largest units, and not rounded up', () => {
  assert.deepEqual(
    [0, 999, 59_999, 60_000, 21 * 60_000 + 59_000, 3_600_000, 5 * 3_600_000 + 40 * 60_000, 26 * 3_600_000, 48 * 3_600_000].map(span),
    ['0 s', '0 s', '59 s', '1 m', '21 m', '1 h', '5 h 40 m', '1 d 2 h', '2 d'],
  )
})

await test('a relative time says which side of now it is on', () => {
  assert.equal(fromNow(At - 21 * 60_000, At), '21 m ago')
  assert.equal(fromNow(At + 29 * 60_000, At), 'in 29 m')
  assert.equal(fromNow(At, At), '0 s ago')
})

await test('a call’s duration is whole milliseconds below a second and seconds above', () => {
  assert.deepEqual([0.4, 12.5, 999.4, 1000, 4114].map(duration), ['0 ms', '13 ms', '999 ms', '1.00 s', '4.11 s'])
})
