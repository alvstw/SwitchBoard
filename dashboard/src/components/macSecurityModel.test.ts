import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { WatchedSetComparisonDto } from '../api.ts'
import { approvalCommand, postureSummary, readingValue } from './macSecurityModel.ts'

void test('counts by standing and puts exposure first, then uncertainty and information, without changing the source', () => {
  const readings = [
    { standing: 'Protected', name: 'Gatekeeper' },
    { standing: 'NotRead', name: 'Remote Management' },
    { standing: 'NotJudged', name: 'Administrators' },
    { standing: 'Exposed', name: 'Remote Login' },
    { standing: 'Unverified', name: 'Sealed system volume' },
    { standing: 'Exposed', name: 'File Sharing' },
  ] as const
  const summary = postureSummary(readings)
  assert.deepEqual(summary.counts, { Exposed: 2, NotRead: 1, Unverified: 1, Protected: 1, NotJudged: 1 })
  assert.deepEqual(summary.ordered.map(row => row.name), [
    'File Sharing', 'Remote Login', 'Sealed system volume', 'Remote Management', 'Administrators', 'Gatekeeper',
  ])
  assert.equal(readings[0].name, 'Gatekeeper')
})

void test('ring segments advance by the full share, with a gap and no overlap for empty standings', () => {
  const { segments } = postureSummary([
    { name: 'Remote Login', standing: 'Exposed' }, { name: 'Gatekeeper', standing: 'Protected' },
    { name: 'Screen Sharing', standing: 'Protected' }, { name: 'Administrators', standing: 'NotJudged' },
  ])
  assert.deepEqual(segments.map(s => [s.standing, s.offset, s.dashArray]), [
    ['Exposed', 0, '24.25 75.75'], ['NotRead', -25, '0 100'], ['Unverified', -25, '0 100'],
    ['Protected', -25, '49.25 50.75'], ['NotJudged', -75, '24.25 75.75'],
  ])
  assert.equal(postureSummary([{ name: 'Gatekeeper', standing: 'Protected' }]).segments[3]?.dashArray, '100 0')
  assert.deepEqual(postureSummary([]).segments.map(s => [s.count, s.offset, s.dashArray]), Array(5).fill([0, 0, '0 100']))
})

void test('readings omit names without the grant and keep an unread reason distinct from Off', () => {
  const members = { state: 'Members' as const, version: null, notReadBecause: null, members: ['example'], memberCount: 1 }
  assert.equal(readingValue(members, false), '1 member')
  assert.equal(readingValue(members, true), 'example')
  assert.equal(readingValue({ ...members, state: 'NotRead', notReadBecause: 'Refused' }, false), 'Not read · Refused')
  assert.equal(readingValue({ ...members, state: 'Version', version: '123.4' }, false), '123.4')
})

void test('only changed or unapproved sets with a complete hexadecimal digest produce a CLI handoff', () => {
  const item: WatchedSetComparisonDto = {
    set: 'LaunchItems', state: 'Changed', source: 'Fixture', observedAtUtc: '2026-01-01T00:00:00Z',
    verified: true, verifiedOnRange: null, notReadReason: null, approvedAtUtc: null, approvedBy: null,
    approvedOnMacOsVersion: null, observedMemberCount: 1, withNewMacOs: false, changes: [],
  }
  const digest = 'aB09'.repeat(16)
  for (const state of ['Changed', 'NotApproved'] as const) {
    assert.equal(approvalCommand({ sets: [{ ...item, state }], observedInventoryDigest: digest }),
      'switchboard machine tampering approve --seen-digest ' + digest)
  }
  assert.equal(approvalCommand({ sets: [{ ...item, state: 'AsApproved' }], observedInventoryDigest: digest }), null)
  for (const observedInventoryDigest of [null, '', digest.slice(1), digest + '\n', digest + ' extra', 'z'.repeat(64)])
    assert.equal(approvalCommand({ sets: [item], observedInventoryDigest }), null)
})
