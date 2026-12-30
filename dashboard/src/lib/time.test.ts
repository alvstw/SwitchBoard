import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  effectiveTimeZone, formatTimestamp, formatUtc, formatZoneOffset,
  listSupportedTimeZones, LOCAL_TIME_ZONE, relativeAge, timestampUtcTooltip, UTC_TIME_ZONE,
} from './time.ts'

void test('formatUtc formats valid instants and returns em dash for missing or invalid values', () => {
  assert.equal(formatUtc('2026-01-02T01:23:00+08:00'), '2026-01-01 17:23:00 UTC')
  assert.equal(formatUtc('2026-01-02T01:23:00.000Z'), '2026-01-02 01:23:00 UTC')
  assert.equal(formatUtc(null), '—')
  assert.equal(formatUtc(undefined), '—')
  assert.equal(formatUtc('not-a-date'), '—')
})

void test('effectiveTimeZone resolves Local using supplied system zone', () => {
  assert.equal(effectiveTimeZone(LOCAL_TIME_ZONE, 'Asia/Taipei'), 'Asia/Taipei')
  assert.equal(effectiveTimeZone(UTC_TIME_ZONE, 'Asia/Taipei'), 'UTC')
  assert.equal(effectiveTimeZone('Europe/Berlin', 'Asia/Taipei'), 'Europe/Berlin')
})

void test('formatTimestamp handles offsets, midnight hour normalization, and invalid fallbacks', () => {
  assert.equal(formatTimestamp('2026-12-30T00:00:00Z', 'UTC', 'Asia/Taipei'), '2026-12-30 00:00:00 UTC')
  assert.equal(formatTimestamp('2026-12-30T00:00:00Z', 'Local', 'Asia/Taipei'), '2026-12-30 08:00:00 UTC+08:00')
  assert.equal(formatTimestamp('2026-07-15T16:00:00Z', 'Asia/Taipei'), '2026-07-16 00:00:00 UTC+08:00')
  assert.equal(formatTimestamp('2026-12-30T00:00:00Z', 'America/Los_Angeles'), '2026-12-29 16:00:00 UTC-08:00')
  assert.equal(formatTimestamp('2026-07-15T16:00:00Z', 'America/Los_Angeles'), '2026-07-15 09:00:00 UTC-07:00')
  assert.equal(formatTimestamp('2026-12-30T00:00:00Z', 'Asia/Kolkata'), '2026-12-30 05:30:00 UTC+05:30')
  assert.equal(formatTimestamp('2026-12-30T00:00:00Z', 'Etc/UTC'), '2026-12-30 00:00:00 UTC+00:00')
  assert.equal(formatTimestamp('2026-12-30T00:00:00Z', 'Invalid/Zone'), '2026-12-30 00:00:00 UTC')
  assert.equal(formatTimestamp(null, 'Asia/Taipei'), '—')
  assert.equal(formatTimestamp('bad-date', 'Asia/Taipei'), '—')
})

void test('timestampUtcTooltip shows raw UTC and zone only when not already UTC', () => {
  assert.equal(timestampUtcTooltip('2026-12-30T00:00:00Z', 'UTC', 'Asia/Taipei'), undefined)
  assert.equal(timestampUtcTooltip('2026-12-30T00:00:00Z', 'Local', 'UTC'), undefined)
  assert.equal(timestampUtcTooltip('2026-12-30T00:00:00Z', 'Local', 'Asia/Taipei'), '2026-12-30 00:00:00 UTC · Asia/Taipei')
  assert.equal(timestampUtcTooltip('2026-12-30T00:00:00Z', 'America/New_York', 'UTC'), '2026-12-30 00:00:00 UTC · America/New_York')
  assert.equal(timestampUtcTooltip(null, 'Asia/Taipei'), undefined)
  assert.equal(timestampUtcTooltip('invalid', 'Asia/Taipei'), undefined)
})

void test('formatZoneOffset normalizes ASCII offsets and falls back to UTC for invalid zones', () => {
  const instant = new Date('2026-12-30T00:00:00Z')
  assert.equal(formatZoneOffset('UTC', instant), 'UTC')
  assert.equal(formatZoneOffset('Etc/UTC', instant), 'UTC+00:00')
  assert.equal(formatZoneOffset('Asia/Taipei', instant), 'UTC+08:00')
  assert.equal(formatZoneOffset('America/Los_Angeles', instant), 'UTC-08:00')
  assert.equal(formatZoneOffset('America/Los_Angeles', new Date('2026-07-15T16:00:00Z')), 'UTC-07:00')
  assert.equal(formatZoneOffset('Asia/Kolkata', instant), 'UTC+05:30')
  assert.equal(formatZoneOffset('Invalid/Zone', instant), 'UTC')
})

void test('listSupportedTimeZones returns sorted non-empty IANA list without Local or UTC', () => {
  const zones = listSupportedTimeZones()
  assert.ok(zones.length > 0)
  assert.ok(!zones.includes(LOCAL_TIME_ZONE))
  assert.ok(!zones.includes(UTC_TIME_ZONE))
  const sorted = [...zones].sort()
  assert.deepEqual(zones, sorted)
})

void test('relativeAge formats past, future, and invalid instants', () => {
  const base = Date.parse('2026-01-01T00:00:00Z')
  assert.equal(relativeAge('2025-12-31T23:59:15Z', base), '45s ago')
  assert.equal(relativeAge('2025-12-31T23:57:00Z', base), '3m ago')
  assert.equal(relativeAge('2025-12-31T22:00:00Z', base), '2h ago')
  assert.equal(relativeAge('2025-12-29T00:00:00Z', base), '3d ago')
  assert.equal(relativeAge('2026-01-01T00:05:00Z', base), 'in 5m')
  assert.equal(relativeAge(null, base), '—')
  assert.equal(relativeAge('not-a-date', base), '—')
})
