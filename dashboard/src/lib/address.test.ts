import assert from 'node:assert/strict'
import { test } from 'node:test'
import { actionLabels, destinationPath, destinations, parseDestination, protocolLabels, standingLabels } from './address.ts'
import { formatUtc, relativeAge } from './time.ts'

void test('six public destinations round-trip without exposing service routes', () => {
  assert.deepEqual(destinations.map(item => destinationPath(item.id)), ['/', '/engine', '/config', '/recovery', '/security', '/audit'])
  for (const { id, path } of destinations) assert.equal(parseDestination(path), id)
  assert.equal(parseDestination('/security/?tab=posture'), 'security')
  assert.equal(parseDestination('/v1/platform/tokens'), 'overview')
  assert.equal(actionLabels.ConfigurationRolledBack, 'Roll back configuration')
  assert.equal(standingLabels.NotRead, 'Not read')
  assert.equal(protocolLabels.Socks5, 'SOCKS5')
})

void test('UTC and relative time use the supplied instant', () => {
  assert.equal(formatUtc('2026-01-02T01:23:00+08:00'), '2026-01-01 17:23:00 UTC')
  assert.equal(relativeAge('2026-01-01T00:00Z', Date.parse('2026-01-01T00:03Z')), '3m ago')
  assert.equal(formatUtc(null), '—')
})
