import assert from 'node:assert/strict'
import { test } from 'node:test'
import { actionLabels, destinationPath, destinations, parseDestination, protocolLabels, standingLabels } from './address.ts'
import { effectiveTimeZone, formatTimestamp, formatUtc, formatZoneOffset, relativeAge, timestampUtcTooltip } from './time.ts'

void test('seven public destinations round-trip without exposing service routes', () => {
  assert.deepEqual(destinations.map(item => destinationPath(item.id)), ['/', '/engine', '/routing', '/recovery', '/security', '/audit', '/settings'])
  for (const { id, path } of destinations) assert.equal(parseDestination(path), id)
  assert.equal(parseDestination('/security/?tab=posture'), 'security')
  assert.equal(parseDestination('/v1/platform/tokens'), 'overview')
  assert.equal(actionLabels.ConfigurationRolledBack, 'Roll back configuration')
  assert.equal(actionLabels.PreferencesUpdated, 'Update preferences')
  assert.equal(standingLabels.NotRead, 'Not read')
  assert.equal(protocolLabels.Socks5, 'SOCKS5')
})

void test('UTC, timezone display, tooltips, and relative time use the supplied instant', () => {
  assert.equal(formatUtc('2026-01-02T01:23:00+08:00'), '2026-01-01 17:23:00 UTC')
  assert.equal(relativeAge('2026-01-01T00:00Z', Date.parse('2026-01-01T00:03Z')), '3m ago')
  assert.equal(formatUtc(null), '—')
  assert.equal(effectiveTimeZone('Local', 'Asia/Taipei'), 'Asia/Taipei')
  assert.equal(effectiveTimeZone('UTC', 'Asia/Taipei'), 'UTC')
  assert.equal(formatTimestamp('2026-12-30T00:00:00Z', 'UTC', 'Asia/Taipei'), '2026-12-30 00:00:00 UTC')
  assert.equal(formatTimestamp('2026-12-30T00:00:00Z', 'Local', 'Asia/Taipei'), '2026-12-30 08:00:00 UTC+08:00')
  assert.equal(formatTimestamp('2026-07-15T16:00:00Z', 'Asia/Taipei'), '2026-07-16 00:00:00 UTC+08:00')
  assert.equal(formatTimestamp('2026-12-30T00:00:00Z', 'America/Los_Angeles'), '2026-12-29 16:00:00 UTC-08:00')
  assert.equal(formatTimestamp('2026-12-30T00:00:00Z', 'Asia/Kolkata'), '2026-12-30 05:30:00 UTC+05:30')
  assert.equal(formatTimestamp('2026-12-30T00:00:00Z', 'Invalid/Zone'), '2026-12-30 00:00:00 UTC')
  assert.equal(formatTimestamp(null, 'Asia/Taipei'), '—')
  assert.equal(timestampUtcTooltip('2026-12-30T00:00:00Z', 'UTC', 'Asia/Taipei'), undefined)
  assert.equal(timestampUtcTooltip('2026-12-30T00:00:00Z', 'Local', 'Asia/Taipei'), '2026-12-30 00:00:00 UTC · Asia/Taipei')
  assert.equal(formatZoneOffset('UTC', new Date('2026-12-30T00:00:00Z')), 'UTC')
  assert.equal(formatZoneOffset('Asia/Taipei', new Date('2026-12-30T00:00:00Z')), 'UTC+08:00')
  assert.equal(formatZoneOffset('Invalid/Zone', new Date('2026-12-30T00:00:00Z')), 'UTC')
})
