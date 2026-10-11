import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { Posture, ProtectionReading, ReadingStanding, ReadingState } from '../../api.ts'
import type { Status } from '../../lib/status.ts'
import {
  countStandings,
  exposedNames,
  meaningOfReason,
  meaningOfSense,
  meaningOfStanding,
  meaningOfState,
  meaningOfVerified,
  membersOf,
  mostTellingRow,
  orderReadings,
  rowsOf,
  stateOf,
  statusOfStanding,
  summaryOf,
  whyNotRead,
} from './posture.ts'

// Every name and value here is made up. None is read from a Mac.
function reading(protection: string, standing: ReadingStanding, more: Partial<ProtectionReading> = {}): ProtectionReading {
  const state: ReadingState = standing === 'NotRead' ? 'NotRead' : standing === 'NotJudged' ? 'Version' : 'On'
  return {
    protection,
    name: `${protection} in words`,
    sense: standing === 'NotJudged' ? 'NotASwitch' : 'OnProtects',
    state,
    standing,
    source: `made-up:${protection}`,
    readAt: '2026-10-11T06:45:02Z',
    detail: 'A made-up answer.',
    notReadBecause: standing === 'NotRead' ? 'Refused' : null,
    version: state === 'Version' ? '5300' : null,
    members: null,
    memberNames: null,
    verified: standing !== 'Unverified',
    verifiedOn: 'macOS 0.0 made up',
    ...more,
  }
}

function posture(...protections: ProtectionReading[]): Posture {
  return { asOf: '2026-10-11T06:45:00Z', protections }
}

const States: readonly ReadingState[] = ['On', 'Off', 'Version', 'Members', 'NotRead']
const Standings: readonly ReadingStanding[] = ['Protected', 'Exposed', 'NotJudged', 'NotRead', 'Unverified']

// SECURITY INVARIANT (the daemon's, held here on the page's side): what is shown as good or bad goes by how
// the reading stands, never by "on" or "off". A sharing service that is on is drawn as a fault.
await test('good or bad goes by how a reading stands, and never by what it says', () => {
  const sharingOn = reading('RemoteLogin', 'Exposed', { sense: 'OnExposes', state: 'On' })
  const sharingOff = reading('RemoteLogin', 'Protected', { sense: 'OnExposes', state: 'Off' })
  const guardOn = reading('Gatekeeper', 'Protected', { sense: 'OnProtects', state: 'On' })
  const guardOff = reading('Gatekeeper', 'Exposed', { sense: 'OnProtects', state: 'Off' })
  const drawn = rowsOf(posture(sharingOn, sharingOff, guardOn, guardOff)).map((row) => [row.reading.state, row.reading.standing, row.status])

  assert.deepEqual(drawn, [
    ['On', 'Exposed', 'down'],
    ['Off', 'Exposed', 'down'],
    ['Off', 'Protected', 'up'],
    ['On', 'Protected', 'up'],
  ])

  // Whatever the state and the sense, the status is the standing's and nothing else's.
  const expected: Record<ReadingStanding, Status | null> = { Protected: 'up', Exposed: 'down', NotJudged: null, NotRead: 'unknown', Unverified: 'unknown' }
  for (const standing of Standings) {
    for (const state of States) {
      for (const sense of ['OnProtects', 'OnExposes', 'NotASwitch'] as const) {
        const [row] = rowsOf(posture(reading('Anything', standing, { state, sense })))
        assert.equal(row?.status, expected[standing], `${state} ${sense} ${standing}`)
      }
    }
  }
})

await test('what was not read is neither good nor bad, and is never counted as protected', () => {
  assert.equal(statusOfStanding('NotRead'), 'unknown')

  // Even a reading that says On: without a standing of Protected it is not protected.
  const odd = reading('Gatekeeper', 'NotRead', { state: 'On' })
  const counts = countStandings([odd, reading('Sealed', 'NotRead'), reading('Sip', 'Protected')])

  assert.deepEqual(counts, { exposed: 0, protected: 1, notRead: 2, unverified: 0, notJudged: 0, notKnown: 0 })
  assert.equal(rowsOf(posture(odd))[0]?.status, 'unknown')
})

// SECURITY INVARIANT (the daemon's, held here on the page's side): a switch read the protecting way on a
// version of macOS its source was not verified on is shown for what it is, and is never drawn or counted as
// protected. After an update of macOS every switch may stand so, and the page must not then say all is well.
await test('what is unverified is never drawn, counted, or summed up as protected', () => {
  const unverified = reading('Gatekeeper', 'Unverified', { state: 'On' })

  assert.equal(statusOfStanding('Unverified'), 'unknown')
  assert.equal(rowsOf(posture(unverified))[0]?.status, 'unknown')
  assert.match(meaningOfStanding('Unverified'), /never counted as protected/)
  assert.deepEqual(countStandings([unverified, reading('Sip', 'Protected')]), { exposed: 0, protected: 1, notRead: 0, unverified: 1, notJudged: 0, notKnown: 0 })

  // Every switch unverified: nothing is known to be protected, and the line says why.
  const afterAnUpdate = summaryOf(posture(unverified, reading('Sip', 'Unverified'), reading('MalwareDefinitions', 'NotJudged')))
  assert.deepEqual([afterAnUpdate.status, afterAnUpdate.state], ['unknown', 'unverified'])
  assert.ok(afterAnUpdate.facts.includes('2 unverified'))
  assert.ok(afterAnUpdate.facts.includes('0 protected'))

  // One protected and one unverified: up, since nothing stands exposed, and never "all protected".
  const one = summaryOf(posture(reading('Sip', 'Protected'), unverified))
  assert.deepEqual([one.status, one.state], ['up', 'none exposed'])

  // An exposure is an exposure on any version, and comes first.
  const exposed = summaryOf(posture(unverified, reading('RemoteLogin', 'Exposed', { verified: false })))
  assert.deepEqual([exposed.status, exposed.state], ['down', '1 exposed'])

  // Listed after what was not read and before what is protected, and the page opens on it when nothing is worse.
  const rows = rowsOf(posture(reading('A', 'Protected'), unverified, reading('B', 'NotRead')))
  assert.deepEqual(rows.map((row) => row.id), ['B', 'Gatekeeper', 'A'])
  assert.equal(mostTellingRow(rowsOf(posture(reading('A', 'Protected'), unverified))), 'Gatekeeper')

  assert.match(meaningOfVerified(false), /never stands Protected/)
  assert.match(meaningOfVerified(true), /was verified on/)
})

await test('what is not judged, a version or the members of a group, is plain and has no status', () => {
  assert.equal(statusOfStanding('NotJudged'), null)
  assert.equal(rowsOf(posture(reading('MalwareDefinitions', 'NotJudged')))[0]?.status, null)
})

// A newer daemon may have a standing this dashboard has no name for. It is never taken for protected.
await test('a standing the dashboard has no name for is unknown, is listed before what is protected, and is counted apart', () => {
  const strange = reading('Something', 'Hardened' as ReadingStanding)
  const rows = rowsOf(posture(reading('Sip', 'Protected'), strange))

  assert.equal(statusOfStanding('Hardened'), 'unknown')
  assert.deepEqual(rows.map((row) => row.id), ['Something', 'Sip'])
  assert.deepEqual(countStandings([strange]), { exposed: 0, protected: 0, notRead: 0, unverified: 0, notJudged: 0, notKnown: 1 })
  assert.match(meaningOfStanding('Hardened'), /does not know this name/)
  assert.equal(summaryOf(posture(reading('Sip', 'Protected'), strange)).state, 'none exposed')
})

await test('the summary says how many stand exposed, how many protected, and how many were not read', () => {
  const mixed = summaryOf(
    posture(reading('Sip', 'Protected'), reading('RemoteLogin', 'Exposed'), reading('Gatekeeper', 'Protected'), reading('FileSharing', 'Exposed'), reading('GuestAccount', 'NotRead'), reading('MalwareDefinitions', 'NotJudged')),
  )

  assert.deepEqual([mixed.status, mixed.state], ['down', '2 exposed'])
  assert.deepEqual(mixed.counts, { exposed: 2, protected: 2, notRead: 1, unverified: 0, notJudged: 1, notKnown: 0 })
  assert.deepEqual(mixed.facts, ['2 exposed', '2 protected', '1 not read', '1 not judged'])
})

await test('posture is down while anything stands exposed, unknown while nothing is known to be protected, and up otherwise', () => {
  const allProtected = summaryOf(posture(reading('Sip', 'Protected'), reading('Gatekeeper', 'Protected'), reading('MalwareDefinitions', 'NotJudged')))
  const someNotRead = summaryOf(posture(reading('Sip', 'Protected'), reading('GuestAccount', 'NotRead')))
  const noneRead = summaryOf(posture(reading('Sip', 'NotRead'), reading('Gatekeeper', 'NotRead')))
  const onlyTold = summaryOf(posture(reading('Sip', 'NotRead'), reading('MalwareDefinitions', 'NotJudged')))
  const nothing = summaryOf(posture())
  const oneExposed = summaryOf(posture(reading('Sip', 'Protected'), reading('RemoteLogin', 'Exposed'), reading('Gatekeeper', 'NotRead')))

  assert.deepEqual([allProtected.status, allProtected.state], ['up', 'all protected'])

  // Up, since nothing stands exposed, and not "all protected": one was not read, and it is not counted as protected.
  assert.deepEqual([someNotRead.status, someNotRead.state], ['up', 'none exposed'])
  assert.ok(someNotRead.facts.includes('1 not read'))
  assert.ok(someNotRead.facts.includes('1 protected'))

  assert.deepEqual([noneRead.status, noneRead.state], ['unknown', 'not read'])
  assert.deepEqual([onlyTold.status, onlyTold.state], ['unknown', 'not read'])
  assert.deepEqual([nothing.status, nothing.state], ['unknown', 'not read'])
  assert.deepEqual([oneExposed.status, oneExposed.state], ['down', '1 exposed'])
})

await test('what stands exposed is listed first, then what was not read, then what is protected, then what is not judged, each in the daemon’s order', () => {
  const given = [
    reading('A', 'Protected'),
    reading('B', 'NotJudged'),
    reading('C', 'Exposed'),
    reading('D', 'NotRead'),
    reading('E', 'Protected'),
    reading('F', 'Exposed'),
    reading('G', 'NotRead'),
    reading('H', 'NotJudged'),
  ]

  assert.deepEqual(orderReadings(given).map((entry) => entry.protection), ['C', 'F', 'D', 'G', 'A', 'E', 'B', 'H'])
  assert.deepEqual(rowsOf(posture(...given)).map((row) => row.id), ['C', 'F', 'D', 'G', 'A', 'E', 'B', 'H'])

  // The daemon's own list is left as it was.
  assert.deepEqual(given.map((entry) => entry.protection), ['A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'])
  assert.deepEqual(exposedNames(posture(...given)), ['C in words', 'F in words'])
})

await test('a reading says its state in a word: a version shows the version, and members the count', () => {
  assert.equal(stateOf({ state: 'On', version: null, members: null }), 'On')
  assert.equal(stateOf({ state: 'Off', version: null, members: null }), 'Off')
  assert.equal(stateOf({ state: 'NotRead', version: null, members: null }), 'NotRead')
  assert.equal(stateOf({ state: 'Version', version: '5300', members: null }), '5300')
  assert.equal(stateOf({ state: 'Members', version: null, members: 3 }), '3 members')
  assert.equal(stateOf({ state: 'Members', version: null, members: 1 }), '1 member')
  assert.equal(stateOf({ state: 'Members', version: null, members: 0 }), '0 members')

  // What the answer does not hold is said, and not made up.
  assert.equal(stateOf({ state: 'Version', version: null, members: null }), 'version not given')
  assert.equal(stateOf({ state: 'Members', version: null, members: null }), 'members not given')
  assert.equal(stateOf({ state: 'Sealed' as ReadingState, version: null, members: null }), 'Sealed')
})

await test('each row shows the reading’s name, state, standing, detail, source, and when it was read', () => {
  const given = reading('MalwareDefinitions', 'NotJudged', { name: 'Malware definitions', detail: 'A made-up bundle.', source: 'made-up:bundles', readAt: '2026-10-11T06:45:03Z' })
  const [row] = rowsOf(posture(given))

  assert.ok(row !== undefined)
  assert.equal(row.reading, given)
  assert.deepEqual([row.reading.name, row.state, row.reading.standing, row.reading.detail, row.reading.source, row.reading.readAt], ['Malware definitions', '5300', 'NotJudged', 'A made-up bundle.', 'made-up:bundles', '2026-10-11T06:45:03Z'])
  assert.equal(row.why, null)
})

await test('a reading that was not read says why in words, and a reason the dashboard does not know says so', () => {
  const reasons = ['OutsideVerifiedBuilds', 'Refused', 'NotThere', 'NotUnderstood', 'NoAnswerInTime', 'Failed', 'NoSource']

  assert.equal(new Set(reasons.map(meaningOfReason)).size, reasons.length)
  assert.ok(reasons.every((reason) => !/does not know this name/.test(meaningOfReason(reason))))
  assert.equal(rowsOf(posture(reading('GuestAccount', 'NotRead', { notReadBecause: 'Refused' })))[0]?.why, 'macOS refused the account SwitchBoard runs as.')
  assert.match(whyNotRead({ state: 'NotRead', standing: 'NotRead', notReadBecause: 'MovedByApple' }) ?? '', /does not know this name/)

  // A reading that was not read and gives no reason says that, and a reading that was read says nothing.
  assert.equal(whyNotRead({ state: 'NotRead', standing: 'NotRead', notReadBecause: null }), 'The daemon did not say why.')
  assert.equal(whyNotRead({ state: 'On', standing: 'Protected', notReadBecause: null }), null)
})

// SECURITY INVARIANT (the daemon's): who administers this Mac is named only to a caller that holds Administer.
// The page shows the names the answer has and no others, and says what the names take when it has none.
await test('member names are shown only when the answer has them; a count without names says they need Administer', () => {
  const named = membersOf({ state: 'Members', members: 2, memberNames: ['made-up-one', 'made-up-two'] })
  const counted = membersOf({ state: 'Members', members: 3, memberNames: null })
  const nobody = membersOf({ state: 'Members', members: 0, memberNames: [] })

  assert.deepEqual(named, { count: 2, names: ['made-up-one', 'made-up-two'], namesNeed: null })
  assert.deepEqual(counted, { count: 3, names: null, namesNeed: 'Administer' })
  assert.deepEqual(nobody, { count: 0, names: [], namesNeed: null })
  assert.equal(stateOf({ state: 'Members', version: null, members: 3 }), '3 members')

  // Nothing is derived either way: no name from a count, no count from the names, and nothing from the detail.
  assert.deepEqual(membersOf({ state: 'Members', members: null, memberNames: ['made-up-one'] }), { count: null, names: ['made-up-one'], namesNeed: null })
  assert.deepEqual(membersOf({ state: 'Members', members: 5, memberNames: ['made-up-one'] }), { count: 5, names: ['made-up-one'], namesNeed: null })
  assert.ok(!JSON.stringify(counted).includes('made-up'))

  // A reading that is not of a group has no members to show, whatever else it carries.
  assert.equal(membersOf({ state: 'On', members: 3, memberNames: ['made-up-one'] }), null)
  assert.equal(membersOf({ state: 'NotRead', members: null, memberNames: null }), null)
})

await test('the page opens on the first protection that stands exposed, then the first not read, then the first there is', () => {
  const exposed = rowsOf(posture(reading('A', 'Protected'), reading('B', 'NotRead'), reading('C', 'Exposed')))
  const notRead = rowsOf(posture(reading('A', 'Protected'), reading('B', 'NotRead')))
  const fine = rowsOf(posture(reading('V', 'NotJudged'), reading('A', 'Protected')))

  assert.equal(mostTellingRow(exposed), 'C')
  assert.equal(mostTellingRow(notRead), 'B')
  assert.equal(mostTellingRow(fine), 'A')
  assert.equal(mostTellingRow([]), null)
})

// The list of protections is the daemon's, and it grows. Nothing here knows which there are.
await test('a protection the dashboard has never heard of is a row like any other, and two of one name stay two rows', () => {
  const rows = rowsOf(posture(reading('LockdownMode', 'Protected'), reading('LockdownMode', 'Exposed'), reading('SomethingNew', 'NotJudged')))

  assert.deepEqual(rows.map((row) => row.id), ['LockdownMode', 'LockdownMode (2)', 'SomethingNew'])
  assert.equal(new Set(rows.map((row) => row.id)).size, rows.length)
})

await test('every standing, sense, and state the contracts have has a meaning of its own', () => {
  assert.equal(new Set(Standings.map(meaningOfStanding)).size, Standings.length)
  assert.equal(new Set(States.map(meaningOfState)).size, States.length)
  assert.equal(new Set(['OnProtects', 'OnExposes', 'NotASwitch'].map(meaningOfSense)).size, 3)
  for (const meaning of [...Standings.map(meaningOfStanding), ...States.map(meaningOfState), ...['OnProtects', 'OnExposes', 'NotASwitch'].map(meaningOfSense)]) {
    assert.doesNotMatch(meaning, /does not know this name/)
  }

  assert.match(meaningOfSense('Sideways'), /does not know this name/)
})
