import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { test } from 'node:test'
import type { Gateway, MachineRoute, MachineRoutes, RouteCheckInOrder, RouteCheckNotTold, RouteFinding } from '../../api.ts'
import { ApiError, UnreachableError } from '../../api.ts'
import {
  OverdueAfterSeconds,
  ReadEverySeconds,
  RouteParts,
  aboutChange,
  changeRowsOf,
  countsOf,
  findingNames,
  meaningOfChangeKind,
  meaningOfReason,
  meaningOfSeverity,
  meaningOfSource,
  meaningOfVerified,
  mostTellingRow,
  noticesOf,
  partsOf,
  rangeOf,
  rowsOf,
  statusOfSeverity,
  subjectOf,
  summaryOf,
  viewOf,
  wayOf,
  waysToLook,
  weakerEvidenceOf,
  whatItLooksAt,
  worthOf,
} from './routes.ts'

// Every value here is made up, in the shapes the daemon gives: addresses from the documentation ranges, and
// hardware addresses that begin 02:00:00. None is read from any machine.
const Checks = ['TunnelHoldsDefault', 'AroundTunnel', 'PushedByNetwork', 'OwnRange', 'Gateway'] as const
const ReadAt = '2026-10-11T06:52:00Z'
const Now = Date.parse(ReadAt) + 12_000

const Around: MachineRoute = { destination: '203.0.113.0', prefixLength: 24, interface: 'en0', gateway: '192.0.2.1' }
const OnLink: MachineRoute = { destination: '198.51.100.0', prefixLength: 24, interface: 'en0', gateway: null }
const InLease: MachineRoute = { destination: '2001:db8:40::', prefixLength: 48, interface: null, gateway: '2001:db8::1' }

function finding(check: string, severity: string, more: Partial<RouteFinding> = {}): RouteFinding {
  return { check, severity, seen: `${check} was seen.`, means: `${check} means something.`, routes: [], routesNotListed: 0, gateway: null, ...more }
}

function inOrder(check: string): RouteCheckInOrder {
  return { check, seen: `${check} is in order.` }
}

function notTold(check: string, reason = 'FirstSeenNow'): RouteCheckNotTold {
  return { check, reason, because: `${check} cannot be told.` }
}

function gateway(more: Partial<Gateway> = {}): Gateway {
  return { address: '192.0.2.1', interface: 'en0', range: '192.0.2.0/24', hardwareAddress: '02:00:00:00:00:01', hardwareAddressFirstSeen: '02:00:00:00:00:01', firstSeenAt: '2026-10-11T06:31:44Z', hardwareAddressSource: 'KernelNeighbourEntry', ...more }
}

function routes(more: Partial<MachineRoutes> = {}): MachineRoutes {
  return { asOf: ReadAt, verified: true, verifiedOn: 'macOS 0.0 made up', findings: [], inOrder: [], cannotBeTold: [], gateway: gateway(), changes: [], ...more }
}

/** Every check looked, on a verified version, and found what it looks at in order. */
const AllInOrder = routes({ inOrder: Checks.map(inOrder) })

/** Before the first reading, as the daemon answers then: nothing read, and every check not told. */
const NotReadYet = routes({ asOf: null, verified: null, cannotBeTold: Checks.map((check) => notTold(check, 'NotReadYet')), gateway: null })

/** Read on a version of macOS the source was not verified on: what looked in order is not told. */
const Unverified = routes({ verified: false, cannotBeTold: Checks.map((check) => notTold(check, 'UnverifiedVersion')) })

await test('all three parts are always there, each with its count, and an empty part says that it is empty', () => {
  const full = routes({ findings: [finding('AroundTunnel', 'Now')], inOrder: [inOrder('TunnelHoldsDefault'), inOrder('OwnRange'), inOrder('PushedByNetwork')], cannotBeTold: [notTold('Gateway')] })

  for (const given of [routes(), full, AllInOrder, NotReadYet, Unverified]) {
    const parts = partsOf(given, Now)
    assert.deepEqual(parts.map((part) => part.part), ['findings', 'inOrder', 'cannotBeTold'])
    assert.deepEqual(parts.map((part) => part.title), ['Findings', 'In order', 'Cannot be told'])
    assert.ok(parts.every((part) => part.count === part.rows.length))
    assert.ok(parts.every((part) => (part.count === 0) === (part.empty !== null)))
    assert.ok(parts.every((part) => part.empty === null || part.empty.length > 0))
  }

  assert.deepEqual(partsOf(full, Now).map((part) => [part.count, part.of]), [[1, 5], [3, 5], [1, 5]])
  assert.deepEqual(partsOf(AllInOrder, Now).map((part) => [part.count, part.of]), [[0, 5], [5, 5], [0, 5]])
  assert.deepEqual([...RouteParts], ['findings', 'inOrder', 'cannotBeTold'])
  assert.match(partsOf(routes(), Now)[0]?.empty ?? '', /nothing was looked at/)
})

// Good is the one thing that has to be earned: every check in order, on a reading that was taken, on a version
// of macOS its source was verified on, and taken lately.
await test('it is drawn as good only when every check was found in order on a reading that is counted', () => {
  const summary = summaryOf(AllInOrder, Now)

  assert.deepEqual(summary, { status: 'up', state: 'all in order', severities: null, facts: ['5 of 5 checks'], flags: [] })
  assert.ok(rowsOf(AllInOrder, Now).every((row) => row.status === 'up' && row.word === 'in order' && row.part === 'inOrder'))
  assert.deepEqual(worthOf(AllInOrder, Now), { read: true, verified: true, ageMs: 12_000, overdue: false, counted: true })
  assert.deepEqual(noticesOf(AllInOrder, Now), [])

  // One check that could not tell keeps the whole from it, and so does no check in order at all.
  const oneNotTold = routes({ inOrder: Checks.slice(0, 4).map(inOrder), cannotBeTold: [notTold('Gateway')] })
  assert.deepEqual(summaryOf(oneNotTold, Now), { status: 'unknown', state: 'no finding', severities: null, facts: ['4 in order', '1 cannot be told'], flags: [] })
  assert.deepEqual([summaryOf(routes({ cannotBeTold: Checks.map((check) => notTold(check, 'Failed')) }), Now).status, summaryOf(routes({ cannotBeTold: Checks.map((check) => notTold(check, 'Failed')) }), Now).state], ['unknown', 'cannot be told'])
  assert.deepEqual([summaryOf(routes(), Now).status, summaryOf(routes(), Now).state], ['unknown', 'cannot be told'])
})

// The contract: on a version of macOS the source was not verified on, a finding stands and nothing is in order.
// The page holds that for itself too: whatever the answer lists as in order is not drawn as good there.
await test('an unverified reading is never drawn as good: a finding stands, and nothing is in order', () => {
  const summary = summaryOf(Unverified, Now)

  assert.deepEqual(summary, { status: 'unknown', state: 'unverified', severities: null, facts: ['0 in order', '5 cannot be told'], flags: [] })
  assert.ok(rowsOf(Unverified, Now).every((row) => row.status === 'unknown' && row.word === 'UnverifiedVersion'))
  assert.equal(worthOf(Unverified, Now).counted, false)
  assert.deepEqual(noticesOf(Unverified, Now).map((notice) => [notice.kind, notice.value]), [['unverified', 'verified false']])
  assert.match(noticesOf(Unverified, Now)[0]?.says ?? '', /It was verified on macOS 0\.0 made up\. A finding still stands\. Nothing is counted as in order/)
  assert.match(partsOf(Unverified, Now)[1]?.empty ?? '', /Nothing is counted as in order/)

  // A finding is drawn as it is, with that it is unverified beside it.
  const found = routes({ verified: false, findings: [finding('AroundTunnel', 'Now')], cannotBeTold: [notTold('Gateway', 'UnverifiedVersion')] })
  assert.deepEqual([summaryOf(found, Now).status, summaryOf(found, Now).state, summaryOf(found, Now).flags], ['down', '1 finding', ['unverified']])
  assert.equal(rowsOf(found, Now)[0]?.status, 'down')

  // An answer that lists checks as in order all the same, or does not say whether it was verified, gains nothing by it.
  for (const verified of [false, null]) {
    const claimed = routes({ verified, inOrder: Checks.map(inOrder) })
    assert.ok(rowsOf(claimed, Now).every((row) => row.status === 'unknown'), String(verified))
    assert.deepEqual([summaryOf(claimed, Now).status, summaryOf(claimed, Now).state], ['unknown', 'unverified'], String(verified))
    assert.equal(noticesOf(claimed, Now)[0]?.value, `verified ${String(verified)}`)
  }

  assert.notEqual(meaningOfVerified(true), meaningOfVerified(false))
  assert.match(meaningOfVerified(null), /not taken for verified/)
})

await test('before the first reading the page says so, and no check reads as in order', () => {
  const summary = summaryOf(NotReadYet, Now)

  assert.deepEqual([summary.status, summary.state], ['unknown', 'not read yet'])
  assert.deepEqual(summary.facts, [`the daemon reads as it starts, and then every ${String(ReadEverySeconds)} s`])
  assert.ok(rowsOf(NotReadYet, Now).every((row) => row.status === 'unknown' && row.reason === 'NotReadYet'))
  assert.deepEqual(worthOf(NotReadYet, Now), { read: false, verified: false, ageMs: null, overdue: false, counted: false })
  assert.match(partsOf(NotReadYet, Now)[0]?.empty ?? '', /nothing has been read yet/)

  // The state and every check already say it, so nothing more is put above the list.
  assert.deepEqual(noticesOf(NotReadYet, Now), [])

  // An answer with no instant that lists checks as in order is still no reading.
  const claimed = routes({ asOf: null, inOrder: Checks.map(inOrder) })
  assert.ok(rowsOf(claimed, Now).every((row) => row.status === 'unknown'))
  assert.notEqual(summaryOf(claimed, Now).status, 'up')
})

// The daemon reads every half minute. A reading from before this Mac slept says what was, on the page a person
// opens to learn what is: it is said to be overdue, and it is not drawn as good.
await test('a reading that is overdue says what was: a finding stands, and nothing is drawn as in order', () => {
  const at = Date.parse(ReadAt)
  const late = at + 3 * 3600_000 + 14 * 60_000

  assert.equal(OverdueAfterSeconds, 3 * ReadEverySeconds)
  assert.equal(worthOf(AllInOrder, at + OverdueAfterSeconds * 1000).overdue, false)
  assert.equal(worthOf(AllInOrder, at + OverdueAfterSeconds * 1000 + 1).overdue, true)
  assert.deepEqual(summaryOf(AllInOrder, at + OverdueAfterSeconds * 1000).status, 'up')

  assert.deepEqual(summaryOf(AllInOrder, late), { status: 'unknown', state: 'overdue', severities: null, facts: ['5 in order', '0 cannot be told'], flags: [] })
  assert.ok(rowsOf(AllInOrder, late).every((row) => row.status === 'unknown' && row.word === 'in order'))
  assert.deepEqual(noticesOf(AllInOrder, late).map((notice) => [notice.kind, notice.value]), [['overdue', `asOf ${ReadAt}`]])
  assert.match(noticesOf(AllInOrder, late)[0]?.says ?? '', /every 30 s, and this reading is 3 h 14 m old/)

  const found = routes({ findings: [finding('Gateway', 'Now')], inOrder: [inOrder('OwnRange')] })
  assert.deepEqual([summaryOf(found, late).status, summaryOf(found, late).state, summaryOf(found, late).flags], ['down', '1 finding', ['reading overdue']])
  assert.deepEqual(rowsOf(found, late).map((row) => row.status), ['down', 'unknown'])
  assert.deepEqual(summaryOf(routes({ verified: false, findings: [finding('Gateway', 'Now')] }), late).flags, ['unverified', 'reading overdue'])

  // A clock that stands before the reading does not make it late, and an instant that is not one is not counted.
  assert.deepEqual([worthOf(AllInOrder, at - 5000).ageMs, worthOf(AllInOrder, at - 5000).counted], [0, true])
  const noInstant = routes({ asOf: 'a while ago', inOrder: Checks.map(inOrder) })
  assert.deepEqual(worthOf(noInstant, Now), { read: true, verified: true, ageMs: null, overdue: false, counted: false })
  assert.deepEqual([summaryOf(noInstant, Now).status, summaryOf(noInstant, Now).flags], ['unknown', ['when it was read is not known']])
})

await test('findings that matter now come first and are drawn as a fault, and the rest as caution', () => {
  const given = routes({
    findings: [finding('PushedByNetwork', 'WorthKnowing'), finding('AroundTunnel', 'Now'), finding('OwnRange', 'WorthKnowing'), finding('Gateway', 'Now'), finding('Odd', 'Later')],
    inOrder: [inOrder('TunnelHoldsDefault')],
  })
  const rows = rowsOf(given, Now).filter((row) => row.part === 'findings')

  assert.deepEqual(rows.map((row) => [row.check, row.word, row.status]), [
    ['AroundTunnel', 'Now', 'down'],
    ['Gateway', 'Now', 'down'],
    ['Odd', 'Later', 'attention'],
    ['PushedByNetwork', 'WorthKnowing', 'attention'],
    ['OwnRange', 'WorthKnowing', 'attention'],
  ])
  assert.deepEqual([statusOfSeverity('Now'), statusOfSeverity('WorthKnowing')], ['down', 'attention'])
  assert.deepEqual(countsOf(given), { findings: 5, now: 2, worthKnowing: 2, inOrder: 1, cannotBeTold: 0 })
  assert.deepEqual(summaryOf(given, Now), { status: 'down', state: '5 findings', severities: '2 Now · 2 WorthKnowing · 1 of a severity not known', facts: ['1 in order', '0 cannot be told'], flags: [] })
  assert.deepEqual(findingNames(given), ['AroundTunnel Now', 'Gateway Now', 'Odd Later', 'PushedByNetwork WorthKnowing', 'OwnRange WorthKnowing'])

  // The daemon's own list is left as it was, and one finding worth knowing is caution for the whole.
  assert.deepEqual(given.findings.map((entry) => entry.check), ['PushedByNetwork', 'AroundTunnel', 'OwnRange', 'Gateway', 'Odd'])
  const worth = routes({ findings: [finding('AroundTunnel', 'WorthKnowing')], inOrder: Checks.filter((check) => check !== 'AroundTunnel').map(inOrder) })
  assert.deepEqual([summaryOf(worth, Now).status, summaryOf(worth, Now).state, summaryOf(worth, Now).severities], ['attention', '1 finding', '0 Now · 1 WorthKnowing'])
})

await test('what cannot be told is never drawn in the good colour, and keeps the whole from it', () => {
  const reasons = ['NotReadYet', 'OutsideVerifiedBuilds', 'Refused', 'Failed', 'NotUnderstood', 'TooMuch', 'NoAnswerInTime', 'EngineDidNotSay', 'DoesNotApply', 'NoPrimaryLink', 'NoNeighbourEntry', 'FirstSeenNow', 'UnverifiedVersion', 'SomethingNew']
  const given = routes({ inOrder: [inOrder('OwnRange')], cannotBeTold: reasons.map((reason, index) => notTold(`Check${String(index)}`, reason)) })
  const rows = rowsOf(given, Now).filter((row) => row.part === 'cannotBeTold')

  assert.equal(rows.length, reasons.length)
  assert.ok(rows.every((row) => row.status === 'unknown' && row.means === null))
  assert.deepEqual(rows.map((row) => row.word), reasons)
  assert.equal(summaryOf(given, Now).status, 'unknown')

  // Nothing that is said of a reading with no finding claims more than was seen.
  for (const given of [AllInOrder, NotReadYet, Unverified, routes({ inOrder: [inOrder('OwnRange')], cannotBeTold: [notTold('Gateway')] })]) {
    const summary = summaryOf(given, Now)
    for (const said of [summary.state, ...summary.facts, ...summary.flags, ...partsOf(given, Now).flatMap((part) => [part.title, part.about, part.empty ?? ''])]) {
      assert.doesNotMatch(said, /all clear|nothing leaks|no leak|safe|secure|protected/i, said)
    }
  }
})

// A page that is asked again every few seconds must not lose its chosen row when a check moves from one part
// to another, so a row is named by its check and not by where it stands.
await test('a row is named by its check, and keeps that name whichever part the check is in', () => {
  const before = rowsOf(AllInOrder, Now)
  const after = rowsOf(routes({ findings: [finding('Gateway', 'Now')], inOrder: Checks.slice(0, 3).map(inOrder), cannotBeTold: [notTold('OwnRange')] }), Now)

  assert.deepEqual(before.map((row) => row.id), Checks.map((check) => `checks/${check}`))
  assert.deepEqual(after.map((row) => [row.id, row.part]), [
    ['checks/Gateway', 'findings'],
    ['checks/TunnelHoldsDefault', 'inOrder'],
    ['checks/AroundTunnel', 'inOrder'],
    ['checks/PushedByNetwork', 'inOrder'],
    ['checks/OwnRange', 'cannotBeTold'],
  ])

  // A check that came twice is still two rows.
  const twice = rowsOf(routes({ findings: [finding('Gateway', 'Now')], cannotBeTold: [notTold('Gateway'), notTold('Gateway')] }), Now)
  assert.deepEqual(twice.map((row) => row.id), ['checks/Gateway', 'checks/Gateway (2)', 'checks/Gateway (3)'])
})

await test('the page opens on the first finding, then on the first check that cannot be told, then on the first there is', () => {
  const found = rowsOf(routes({ findings: [finding('OwnRange', 'WorthKnowing'), finding('Gateway', 'Now')], inOrder: [inOrder('TunnelHoldsDefault')], cannotBeTold: [notTold('AroundTunnel')] }), Now)

  assert.equal(mostTellingRow(found), 'checks/Gateway')
  assert.equal(mostTellingRow(rowsOf(routes({ inOrder: [inOrder('OwnRange')], cannotBeTold: [notTold('Gateway')] }), Now)), 'checks/Gateway')
  assert.equal(mostTellingRow(rowsOf(AllInOrder, Now)), 'checks/TunnelHoldsDefault')
  assert.equal(mostTellingRow([]), null)
})

await test('a finding shows what was seen, what it means, and the routes and the gateway it is about, as they came', () => {
  const change = { address: '192.0.2.1', hardwareAddress: '02:00:00:00:00:99', hardwareAddressBefore: '02:00:00:00:00:01' }
  const given = routes({
    findings: [finding('PushedByNetwork', 'Now', { routes: [Around, OnLink, InLease], routesNotListed: 4 }), finding('Gateway', 'Now', { gateway: change })],
    inOrder: [inOrder('OwnRange')],
    cannotBeTold: [notTold('AroundTunnel')],
  })
  const [pushed, moved, ...others] = rowsOf(given, Now)

  assert.ok(pushed !== undefined && moved !== undefined)
  assert.deepEqual([pushed.said, pushed.means, pushed.severity, pushed.reason], ['PushedByNetwork was seen.', 'PushedByNetwork means something.', 'Now', null])
  assert.deepEqual([pushed.routes, pushed.routesNotListed, pushed.gateway], [[Around, OnLink, InLease], 4, null])
  assert.deepEqual([moved.routes, moved.gateway], [[], change])

  // The other two parts have what was seen, or why not; and nothing that it means, and no route.
  assert.deepEqual(others.map((row) => [row.said, row.means, row.routes.length, row.gateway]), [
    ['OwnRange is in order.', null, 0, null],
    ['AroundTunnel cannot be told.', null, 0, null],
  ])

  // A range is its two parts with a slash between them, and a way is told as the daemon tells one.
  assert.deepEqual([Around, OnLink, InLease].map(rangeOf), ['203.0.113.0/24', '198.51.100.0/24', '2001:db8:40::/48'])
  assert.deepEqual([Around, OnLink, InLease].map(wayOf), ['by en0 through 192.0.2.1', 'by en0, directly on the link', 'through 2001:db8::1'])
  assert.equal(wayOf({ ...InLease, gateway: null }), 'directly on the link')
})

// The system's configuration is what the system resolved when it configured the link. It is weaker evidence
// than the kernel's own neighbour entry, and wherever the source is shown the page says so in a sentence.
await test('a gateway known only by what the system resolved is said to be weaker evidence, where it is shown', () => {
  const resolved = gateway({ hardwareAddressSource: 'SystemConfiguration' })

  assert.equal(
    meaningOfSource('SystemConfiguration'),
    'Weaker evidence than the kernel’s own entry: it is the hardware address the system resolved when it configured the link, and it may not move when only this Mac’s neighbour cache is deceived.',
  )
  assert.deepEqual(weakerEvidenceOf('Gateway', resolved), { source: 'SystemConfiguration', note: 'weaker evidence than the kernel’s own entry.' })

  // The kernel's own entry is the evidence the check is made for: there is nothing to add to it.
  assert.equal(weakerEvidenceOf('Gateway', gateway()), null)
  assert.doesNotMatch(meaningOfSource('KernelNeighbourEntry'), /weaker/i)
  assert.equal(weakerEvidenceOf('Gateway', gateway({ hardwareAddressSource: null })), null)
  assert.equal(weakerEvidenceOf('Gateway', null), null)
  assert.match(meaningOfSource(null), /Neither/)

  // It is the Gateway check's evidence and no other's, and a source this dashboard does not know is not taken for the kernel's.
  assert.ok(Checks.filter((check) => check !== 'Gateway').every((check) => weakerEvidenceOf(check, resolved) === null))
  assert.match(weakerEvidenceOf('Gateway', gateway({ hardwareAddressSource: 'Guessed' }))?.note ?? '', /does not know this name/)
  assert.match(meaningOfSource('Guessed'), /does not know this name/)

  // How the check ended is the daemon's to say: the page adds to it and decides nothing.
  const given = routes({ inOrder: Checks.map(inOrder), gateway: resolved })
  assert.deepEqual([summaryOf(given, Now).status, rowsOf(given, Now).at(-1)?.status], ['up', 'up'])
})

// The table is a small map of the network this Mac is on. A row's name goes into the page's address, and so
// into the browser's history: it is the instant of the reading, and never an address of the network.
await test('changes are rows in the daemon’s order, each named by its instant and by no address', () => {
  const change = { address: '192.0.2.1', hardwareAddress: '02:00:00:00:00:99', hardwareAddressBefore: '02:00:00:00:00:01' }
  const given = routes({
    changes: [
      { at: '2026-10-11T06:52:00Z', kind: 'FindingAppeared', check: 'AroundTunnel', route: Around, gateway: null },
      { at: '2026-10-11T06:52:00Z', kind: 'GatewayChanged', check: 'Gateway', route: null, gateway: change },
      { at: '2026-10-11T06:40:30Z', kind: 'FindingWent', check: 'OwnRange', route: OnLink, gateway: null },
      { at: '2026-10-11T06:31:44Z', kind: 'FindingAppeared', check: 'TunnelHoldsDefault', route: null, gateway: null },
    ],
  })
  const rows = changeRowsOf(given)

  assert.deepEqual(rows.map((row) => row.id), ['changes/2026-10-11T06:52:00Z', 'changes/2026-10-11T06:52:00Z (2)', 'changes/2026-10-11T06:40:30Z', 'changes/2026-10-11T06:31:44Z'])
  assert.deepEqual(rows.map((row) => row.about), ['203.0.113.0/24 by en0 through 192.0.2.1', '192.0.2.1 · 02:00:00:00:00:01 → 02:00:00:00:00:99', '198.51.100.0/24 by en0, directly on the link', ''])
  assert.deepEqual(rows.map((row) => row.change), given.changes)
  assert.equal(aboutChange({ route: null, gateway: null }), '')
  for (const row of [...rows, ...rowsOf(routes({ findings: [finding('AroundTunnel', 'Now', { routes: [Around] })] }), Now)]) {
    assert.doesNotMatch(row.id, /192\.0\.2|203\.0\.113|198\.51\.100|02:00:00|en0/, row.id)
  }

  assert.deepEqual(changeRowsOf(routes()), [])
})

// The checks, the severities, the reasons, the kinds of change, and the sources are the daemon's, and a set grows.
await test('a name the dashboard does not know is shown as it came, and says so', () => {
  const reasons = ['NotReadYet', 'OutsideVerifiedBuilds', 'Refused', 'Failed', 'NotUnderstood', 'TooMuch', 'NoAnswerInTime', 'EngineDidNotSay', 'DoesNotApply', 'NoPrimaryLink', 'NoNeighbourEntry', 'FirstSeenNow', 'UnverifiedVersion']
  const kinds = ['FindingAppeared', 'FindingWent', 'GatewayChanged']

  assert.equal(new Set(Checks.map(whatItLooksAt)).size, Checks.length)
  assert.equal(new Set(Checks.map(subjectOf)).size, Checks.length)
  assert.equal(new Set(reasons.map(meaningOfReason)).size, reasons.length)
  assert.equal(new Set(kinds.map(meaningOfChangeKind)).size, kinds.length)
  assert.notEqual(meaningOfSeverity('Now'), meaningOfSeverity('WorthKnowing'))
  for (const meaning of [...Checks.map(whatItLooksAt), ...reasons.map(meaningOfReason), ...kinds.map(meaningOfChangeKind), meaningOfSeverity('Now'), meaningOfSeverity('WorthKnowing')]) {
    assert.doesNotMatch(meaning, /does not know this name/)
  }

  assert.match(whatItLooksAt('Dns'), /does not know this name/)
  assert.match(meaningOfReason('Hidden'), /does not know this name/)
  assert.match(meaningOfSeverity('Later'), /does not know this name/)
  assert.match(meaningOfChangeKind('RouteMoved'), /does not know this name/)
  assert.match(whatItLooksAt('constructor'), /does not know this name/)
  assert.deepEqual([subjectOf('Dns'), subjectOf('toString'), waysToLook('Dns'), waysToLook('constructor')], ['', '', [], []])

  const rows = rowsOf(routes({ findings: [finding('Dns', 'Later')], cannotBeTold: [notTold('Quic', 'Hidden')] }), Now)
  assert.deepEqual(rows.map((row) => [row.id, row.word, row.status]), [
    ['checks/Dns', 'Later', 'attention'],
    ['checks/Quic', 'Hidden', 'unknown'],
  ])
})

// What a person may paste into a shell is written here whole. An interface's name comes from the kernel and a
// route's from a lease, which is to say from the network: neither is ever put into a command.
await test('the commands a person can look with are macOS’s own, written whole, and hold nothing the daemon gave', () => {
  assert.deepEqual(Checks.map(waysToLook), [['netstat -rn'], ['netstat -rn'], ['ipconfig getpacket <interface>'], ['netstat -rn'], ['arp -an', 'ndp -an']])

  // The table is words and nothing else: nothing is put together in it, and what reads it is handed a check's name alone.
  const source = readFileSync(new URL('./routes.ts', import.meta.url), 'utf8')
  const table = /const WaysToLook[^=]*= \{([^}]*)\}/.exec(source)?.[1] ?? ''
  assert.ok(table.includes('netstat -rn'))
  assert.doesNotMatch(table, /\$\{|\+|`/)
  assert.doesNotMatch(source, /waysToLook\([^)]*,/)
  assert.match(readFileSync(new URL('./RoutesPage.tsx', import.meta.url), 'utf8'), /const look = waysToLook\(row\.check\)/)
})

// SECURITY INVARIANT (the dashboard's): nothing the daemon reports is ever rendered as markup, or put where it
// could become an address or a style. What it says of a route came, in part, from the network this Mac is on.
await test('what the daemon reports is text: it is carried as it came, and the page draws it as text and nothing else', () => {
  const hostile = '<img src=x onerror=alert(1)> javascript:alert(1) " onmouseover="x'
  const route: MachineRoute = { destination: hostile, prefixLength: 24, interface: hostile, gateway: hostile }
  const change = { address: hostile, hardwareAddress: hostile, hardwareAddressBefore: hostile }
  const given = routes({
    verifiedOn: hostile,
    findings: [finding(hostile, 'Now', { seen: hostile, means: hostile, routes: [route], gateway: change })],
    inOrder: [{ check: 'OwnRange', seen: hostile }],
    cannotBeTold: [{ check: 'Gateway', reason: hostile, because: hostile }],
    gateway: gateway({ address: hostile, interface: hostile, range: hostile, hardwareAddress: hostile, hardwareAddressSource: hostile }),
    changes: [{ at: hostile, kind: hostile, check: hostile, route, gateway: null }],
  })
  const rows = rowsOf(given, Now)

  assert.deepEqual(rows.map((row) => row.said), [hostile, hostile, hostile])
  assert.deepEqual([rows[0]?.check, rows[0]?.means, rows[0]?.routes[0], rows[0]?.gateway, rows[2]?.word], [hostile, hostile, route, change, hostile])
  assert.equal(changeRowsOf(given)[0]?.about, `${hostile}/24 by ${hostile} through ${hostile}`)
  assert.equal(weakerEvidenceOf('Gateway', given.gateway)?.source, hostile)

  // The page puts none of it in an address, a class, a style, or an id; it draws no link at all; and it never
  // sets markup. The daemon's text reaches the screen as the children of an element, which React draws as text.
  const page = readFileSync(new URL('./RoutesPage.tsx', import.meta.url), 'utf8')
  const fromTheDaemon = /\b(said|says|means|seen|because|about|check|word|severity|reason|kind|value|note|source|address|interface|range|destination|gateway|hardwareAddress\w*|verifiedOn|asOf)\b/
  const attributes = [...page.matchAll(/\b(className|href|style|src|id)=\{([^{}]*)\}/g)]
  assert.ok(attributes.length > 0)
  for (const [written, , value] of attributes) {
    assert.doesNotMatch(value ?? '', fromTheDaemon, written)
  }

  assert.doesNotMatch(page, /dangerouslySetInnerHTML|innerHTML|<a\s|\bhref\b|\bstyle=/)
})

const Source = new URL('../../', import.meta.url)

/** Every source file of the dashboard that is not a test, by its path under src, with what it holds. */
function sources(): Map<string, string> {
  const files = new Map<string, string>()
  for (const entry of readdirSync(Source, { recursive: true, encoding: 'utf8' })) {
    const path = entry.replaceAll('\\', '/')
    if (/\.tsx?$/.test(path) && !path.endsWith('.test.ts')) {
      files.set(path, readFileSync(new URL(path, Source), 'utf8'))
    }
  }

  return files
}

// The daemon reads this Mac on its own clock and answers from what it keeps, so asking costs no reading. The
// page is asked like any other: once for the session, which the bar, home, and the page all draw from.
await test('this Mac’s routes are read once for the session, and the page asks for nothing by itself', () => {
  const files = sources()
  const mentioning = (word: RegExp): string[] => [...files].filter(([, text]) => word.test(text)).map(([path]) => path).sort()

  assert.ok(files.size > 40, 'the dashboard’s sources were not found')
  assert.deepEqual(mentioning(/\bgetRoutes\b/), ['App.tsx', 'api.ts'])
  assert.deepEqual(mentioning(/\bRoutes\.routes\b/), ['api.ts', 'home/HomePage.tsx', 'lib/permissions.ts', 'network/routes/RoutesPage.tsx'])
  assert.match(files.get('App.tsx') ?? '', /useResource\(useCallback\(\(signal: AbortSignal\) => api\.getRoutes\(signal\), \[api\]\), RefreshEvery\)/)

  const page = files.get('network/routes/RoutesPage.tsx') ?? ''
  assert.match(page, /const \{ routes \} = readings/)
  assert.match(page, /const \{ readings \} = useSession\(\)/)
  assert.doesNotMatch(page, /\buseResource\s*\(|\buseOnDemand\b|\bsetTimeout\b|\bsetInterval\b|\buseEffect\b|\bapi\.\w+\(/)
})

await test('until an answer has been read the page says that it is asking, or shows the refusal, and never three empty parts', () => {
  const forbidden = new ApiError(403, 'Forbidden', null)

  assert.deepEqual(viewOf({ data: null, error: null }), { shows: 'asking' })
  assert.deepEqual(viewOf({ data: null, error: undefined }), { shows: 'asking' })
  for (const error of [forbidden, new UnreachableError(), new ApiError(500, 'Something failed.', null), new ApiError(200, 'The answer is not what was asked for.', null, { kind: 'UnreadableAnswer' })]) {
    assert.deepEqual(viewOf({ data: null, error }), { shows: 'refusal', error })
  }

  // When a later ask fails, the earlier answer stays and the failure is said beside it.
  assert.deepEqual(viewOf({ data: AllInOrder, error: forbidden }), { shows: 'routes', routes: AllInOrder, failed: forbidden })
  assert.deepEqual(viewOf({ data: AllInOrder, error: null }), { shows: 'routes', routes: AllInOrder, failed: null })
})
