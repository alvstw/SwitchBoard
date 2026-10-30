import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ControlAuditEntry, EngineStatus, EngineUi, MachineRoutes, NetworkSignal, NetworkWatch, Posture, ProtectionReading, ProxyGroup, ReadingStanding } from '../api.ts'
import { ApiError, UnreachableError } from '../api.ts'
import { Pages } from '../lib/address.ts'
import { CallLog } from '../lib/calls.ts'
import { viewSession } from '../lib/permissions.ts'
import { WhyLeaksHasNoLine, accessLine, auditLine, countAttention, engineLine, mostTellingLine, networkLine, postureLine, routesLine, routingLine, sayUnread } from './features.ts'

const Token = 'sb_0123456789abcdef0123456789abcdef_secretsecretsecretsecretsecretsecretsecret1'
const Nothing = { data: null, error: null }

function signal(probe: NetworkSignal['probe'], reading: NetworkSignal['reading']): NetworkSignal {
  return { probe, reading, since: null, failingForSeconds: 0, failing: false }
}

function watch(more: Partial<NetworkWatch> = {}): NetworkWatch {
  return { recoveryMode: 'Watch', diagnosis: 'Online', wouldFollow: 'Nothing', since: '2026-10-11T06:31:44Z', settling: false, bursting: false, network: 'NotAsked', signals: [signal('ClientProxy', 'Up'), signal('ExitAny', 'NotAsked')], recent: [], ...more }
}

function engine(more: Partial<EngineStatus> = {}): EngineStatus {
  return {
    version: '1.19.31',
    mode: 'Rule',
    tunnel: { enabled: true, device: 'utun4', stack: 'system' },
    inbound: { proxyPort: 17890, allowLan: false },
    controller: { transport: 'UnixSocket', exposure: 'Closed', isExclusive: true },
    outboundInterface: 'en0',
    ipv6Enabled: false,
    ...more,
  }
}

function group(name: string, selected: string | null, acceptsManualSelection = true): ProxyGroup {
  return { name, kind: acceptsManualSelection ? 'Selector' : 'UrlTest', acceptsManualSelection, selected, members: ['tokyo-01', 'DIRECT'] }
}

function entry(outcome: ControlAuditEntry['outcome'], occurredAt: string): ControlAuditEntry {
  return { id: occurredAt, occurredAt, actor: { kind: 'LocalOperator', tokenId: null, name: 'operator' }, action: 'SetRecoveryMode', target: 'recovery mode', previousValue: 'Off', requestedValue: 'Watch', outcome, reason: null, requestId: null, operationId: null, encodingVersion: 1 }
}

const Closed: EngineUi = { state: 'Closed', address: null, url: null, expiresAt: null }

function protection(name: string, standing: ReadingStanding): ProtectionReading {
  return { protection: name.replaceAll(' ', ''), name, sense: 'OnProtects', state: standing === 'NotRead' ? 'NotRead' : 'On', standing, source: 'made-up:source', readAt: '2026-10-11T06:45:00Z', detail: 'A made-up answer.', notReadBecause: standing === 'NotRead' ? 'Refused' : null, version: null, members: null, memberNames: null, verified: standing !== 'Unverified', verifiedOn: 'macOS 0.0 made up' }
}

function posture(...protections: ProtectionReading[]): Posture {
  return { asOf: '2026-10-11T06:45:00Z', protections }
}

// Made up, in the shapes the daemon gives: addresses from the documentation ranges, hardware addresses that begin 02:00:00.
const RouteChecks = ['TunnelHoldsDefault', 'AroundTunnel', 'PushedByNetwork', 'OwnRange', 'Gateway']

function routes(more: Partial<MachineRoutes> = {}): MachineRoutes {
  return {
    asOf: '2026-10-11T06:52:00Z',
    verified: true,
    verifiedOn: 'macOS 0.0 made up',
    findings: [],
    inOrder: RouteChecks.map((check) => ({ check, seen: `${check} is in order.` })),
    cannotBeTold: [],
    gateway: { address: '192.0.2.1', interface: 'en0', range: '192.0.2.0/24', hardwareAddress: '02:00:00:00:00:01', hardwareAddressFirstSeen: '02:00:00:00:00:01', firstSeenAt: '2026-10-11T06:31:44Z', hardwareAddressSource: 'KernelNeighbourEntry' },
    changes: [],
    ...more,
  }
}

function routeFinding(check: string, severity: string): MachineRoutes['findings'][number] {
  return { check, severity, seen: `${check} was seen.`, means: `${check} means something.`, routes: [], routesNotListed: 0, gateway: null }
}

// A state is shown by the name the API gives it. Nothing softens EngineDown into a sentence.
await test('the managed network’s line says the diagnosis by its own name, with the status that goes with it', () => {
  const online = networkLine({ data: watch(), error: null }, Nothing)
  const down = networkLine({ data: watch({ diagnosis: 'EngineDown', wouldFollow: 'Recovery' }), error: null }, Nothing)

  assert.deepEqual([online.status, online.state], ['up', 'Online'])
  assert.deepEqual(online.facts, ['recovery mode Watch', '1 of 1 asked Up'])
  assert.deepEqual([down.status, down.state], ['down', 'EngineDown'])
  assert.ok(down.facts.includes('would follow Recovery'))
})

await test('while the recovery mode is Off the line is idle and says that no probe is asked', () => {
  const off = networkLine({ data: watch({ recoveryMode: 'Off', diagnosis: null, wouldFollow: null, signals: [] }), error: null }, { data: { mode: 'Off', changedAt: null }, error: null })

  assert.deepEqual([off.status, off.state, off.facts], ['idle', 'Off', ['no probe is asked']])
})

await test('a stored mode the monitor does not go by is a fact of the line', () => {
  const differing = networkLine({ data: watch({ recoveryMode: 'Off', diagnosis: null, wouldFollow: null }), error: null }, { data: { mode: 'Watch', changedAt: null }, error: null })

  assert.ok(differing.facts.includes('stored mode Watch'))
})

await test('before the monitor has come to a diagnosis the line is unknown, not up', () => {
  const none = networkLine({ data: watch({ diagnosis: null }), error: null }, Nothing)

  assert.deepEqual([none.status, none.state], ['unknown', 'no diagnosis yet'])
})

// A refusal is not a fault of the feature: it is never drawn as down, and it names the permission it lacks.
await test('a feature the session may not read says which permission it lacks, and is not shown as down', () => {
  const refused = auditLine({ data: null, error: new ApiError(403, 'Forbidden', null) }, 0)
  const named = auditLine({ data: null, error: new ApiError(403, 'Forbidden', null, { kind: 'Forbidden', requires: 'Administer' }) }, 0)

  assert.deepEqual([refused.status, refused.state], ['notAsked', 'needs Administer'])
  assert.deepEqual([named.status, named.state], ['notAsked', 'needs Administer'])
  assert.equal(networkLine({ data: null, error: new ApiError(403, 'Forbidden', null) }, Nothing).state, 'needs Observe')
})

await test('while nothing has been read a line says why: asking, no answer, or the engine away', () => {
  assert.deepEqual(sayUnread(null, 'Observe'), { status: 'unknown', state: 'asking', facts: [] })
  assert.deepEqual([sayUnread(new UnreachableError(), 'Observe').status, sayUnread(new UnreachableError(), 'Observe').state], ['unknown', 'no answer'])
  assert.equal(sayUnread(new ApiError(502, 'The daemon did not answer.', null), 'Observe').state, 'no answer')
  assert.deepEqual([sayUnread(new ApiError(503, 'The engine is unavailable.', null), 'Observe').status, sayUnread(new ApiError(503, 'The engine is unavailable.', null), 'Observe').state], ['down', 'EngineUnavailable'])
})

// The last values stay when a read fails, and the line says that they are no longer current.
await test('a line made from an earlier read, after a later one failed, is marked stale', () => {
  const stale = engineLine({ data: engine(), error: new UnreachableError() }, Nothing)
  const fresh = engineLine({ data: engine(), error: null }, Nothing)

  assert.equal(stale.stale, true)
  assert.equal(stale.state, '1.19.31')
  assert.equal(fresh.stale, false)
})

// SwitchBoard's tokens guard the engine only while nothing else can reach its controller.
await test('the engine’s line is up only while its controller is exclusive', () => {
  const exclusive = engineLine({ data: engine(), error: null }, { data: Closed, error: null })
  const open = engineLine({ data: engine({ controller: { transport: 'LoopbackTcp', exposure: 'Open', isExclusive: false } }), error: null }, Nothing)
  const guarded = engineLine({ data: engine({ controller: { transport: 'LoopbackTcp', exposure: 'SecretProtected', isExclusive: false } }), error: null }, Nothing)

  assert.equal(exclusive.status, 'up')
  assert.deepEqual(exclusive.facts, ['controller exclusive', 'tunnel utun4', 'proxy port 17890'])
  assert.equal(open.status, 'down')
  assert.ok(open.facts.includes('controller not exclusive (Open)'))
  assert.equal(guarded.status, 'attention')
})

await test('an open engine ui is a fact of the engine’s line', () => {
  const open = engineLine({ data: engine(), error: null }, { data: { state: 'Open', address: '127.0.0.1:9091', url: null, expiresAt: null }, error: null })

  assert.ok(open.facts.includes('engine UI Open'))
})

await test('routing’s line counts the proxy groups, and calls for attention when one selects nothing', () => {
  const fine = routingLine({ data: engine(), error: null }, { data: [group('Default', 'tokyo-01'), group('Auto', 'tokyo-01', false)], error: null })
  const lost = routingLine(Nothing, { data: [group('Default', null)], error: null })

  assert.deepEqual([fine.status, fine.state], ['up', 'mode Rule'])
  assert.deepEqual(fine.facts, ['2 proxy groups', '1 take a selection'])
  assert.deepEqual([lost.status, lost.state], ['attention', 'read'])
  assert.ok(lost.facts.includes('1 select nothing'))
})

// A token kept for the tab was accepted when it was entered. Whether it is accepted now is known once the
// daemon has answered it, and is not claimed before.
await test('the session\u2019s line says accepted only once the daemon has answered the token', () => {
  const before = accessLine(viewSession(Token, null, new CallLog().read()))
  const log = new CallLog()
  log.record({ method: 'GET', route: '/v1/network', path: '/v1/network', askedAt: 1, durationMs: 1, status: 200, kind: null, title: null, traceId: null, asOf: null, body: null, withheld: false })
  const after = accessLine(viewSession(Token, null, log.readAnswered()))

  assert.deepEqual([before.status, before.state], ['unknown', 'not confirmed'])
  assert.deepEqual(before.facts, ['token 01234567\u2026cdef', 'the daemon has not answered this token since the page opened'])
  assert.deepEqual([after.status, after.state], ['up', 'accepted'])
  assert.deepEqual(after.facts, ['token 01234567\u2026cdef', 'Observe', 'Control Administer not known'])
  assert.ok(!JSON.stringify([before, after]).includes('secretsecret'))
})

await test('the audit trail’s line counts what was read and what did not succeed', () => {
  const now = Date.UTC(2026, 9, 11, 12)
  const read = [entry('Rejected', '2026-10-11T06:52:07Z'), entry('Succeeded', '2026-10-10T06:00:00Z'), entry('Failed', '2026-10-09T06:00:00Z')]
  const intact = { intact: true, asOf: '2026-10-11T08:00:00Z', entriesChecked: 3, firstBreak: null }
  const line = auditLine({ data: { entries: read, dropped: 0, oldestKeptAt: '2026-10-09T06:00:00Z', integrity: intact }, error: null }, now)
  const empty = auditLine({ data: { entries: [], dropped: 0, oldestKeptAt: null, integrity: null }, error: null }, now)
  const trimmed = auditLine({ data: { entries: read, dropped: 1240, oldestKeptAt: '2026-10-09T06:00:00Z', integrity: null }, error: null }, now)

  // A trail that does not verify is the first thing the line says, and it is drawn as down.
  const broken = auditLine(
    { data: { entries: read, dropped: 0, oldestKeptAt: null, integrity: { intact: false, asOf: null, entriesChecked: 2, firstBreak: { sequence: 7, kind: 'Altered' } } }, error: null },
    now,
  )
  assert.equal(broken.status, 'down')
  assert.equal(broken.state, 'does not verify')
  assert.equal(broken.facts[0], 'entry 7 is Altered')
  assert.equal(line.status, 'up')
  assert.ok(trimmed.facts.includes('1240 older dropped'))
  assert.ok(!line.facts.some((fact) => fact.includes('dropped')))

  assert.deepEqual([line.status, line.state], ['up', '3 entries'])
  assert.deepEqual(line.facts, ['newest 06:52:07Z', '1 Rejected · 1 Failed'])
  assert.deepEqual(empty.facts, ['nothing has been changed through SwitchBoard yet'])
})

// Good or bad goes by how a reading stands. The line is the page's own summary, so the two cannot disagree.
await test('posture’s line is down while anything stands exposed, and names what does before the counts', () => {
  const now = Date.UTC(2026, 9, 11, 7)
  const line = postureLine({ data: posture(protection('Gatekeeper', 'Protected'), protection('Remote Login', 'Exposed'), protection('File Sharing', 'Exposed'), protection('Guest account', 'NotRead')), error: null }, now)
  const many = postureLine({ data: posture(...['A', 'B', 'C', 'D', 'E'].map((name) => protection(name, 'Exposed'))), error: null }, now)

  assert.deepEqual([line.page, line.status, line.state], ['machine/posture', 'down', '2 exposed'])
  assert.deepEqual(line.facts, ['Remote Login, File Sharing', '2 exposed', '1 protected', '1 not read', '0 not judged', 'read 06:45:00Z'])
  assert.equal(many.state, '5 exposed')
  assert.equal(many.facts[0], 'A, B, C and 2 more')
})

await test('posture’s line is up when nothing stands exposed, and says all protected only when nothing was left unread', () => {
  const now = Date.UTC(2026, 9, 12, 7)
  const all = postureLine({ data: posture(protection('Gatekeeper', 'Protected'), protection('Remote Login', 'Protected')), error: null }, now)
  const some = postureLine({ data: posture(protection('Gatekeeper', 'Protected'), protection('Guest account', 'NotRead')), error: null }, now)

  assert.deepEqual([all.status, all.state], ['up', 'all protected'])
  assert.deepEqual(all.facts, ['0 exposed', '2 protected', '0 not read', '0 not judged', 'read 2026-10-11 06:45:00Z'])
  assert.deepEqual([some.status, some.state], ['up', 'none exposed'])
  assert.ok(some.facts.includes('1 not read'))
})

// Not read is never taken for protected, and a read that failed says nothing of this Mac.
await test('posture’s line is unknown when everything is not read or the read failed, and never down for that', () => {
  const unread = postureLine({ data: posture(protection('Gatekeeper', 'NotRead'), protection('Remote Login', 'NotRead')), error: null }, 0)
  const asking = postureLine(Nothing, 0)
  const silent = postureLine({ data: null, error: new UnreachableError() }, 0)
  const failed = postureLine({ data: null, error: new ApiError(500, 'Something failed.', null) }, 0)
  const unavailable = postureLine({ data: null, error: new ApiError(503, 'Unavailable.', null) }, 0)
  const unreadable = postureLine({ data: null, error: new ApiError(200, 'The answer is not what was asked for.', null, { kind: 'UnreadableAnswer' }) }, 0)

  assert.deepEqual([unread.status, unread.state], ['unknown', 'not read'])
  assert.deepEqual([asking.status, asking.state], ['unknown', 'asking'])
  assert.deepEqual([silent.status, silent.state], ['unknown', 'no answer'])
  assert.equal(failed.status, 'unknown')
  assert.equal(unavailable.status, 'unknown')
  assert.deepEqual([unreadable.status, unreadable.state], ['unknown', 'UnreadableAnswer'])
})

await test('a session without Observe sees on posture’s line what it sees on every other: the permission it lacks', () => {
  const refused = postureLine({ data: null, error: new ApiError(403, 'Forbidden', null) }, 0)

  assert.deepEqual([refused.status, refused.state, refused.facts], ['notAsked', 'needs Observe', ['this session lacks the permission']])
})

await test('posture read before a later read failed stays on its line, marked stale', () => {
  const stale = postureLine({ data: posture(protection('Remote Login', 'Exposed')), error: new UnreachableError() }, 0)

  assert.deepEqual([stale.status, stale.state, stale.stale], ['down', '1 exposed', true])
})

// The line is the page's own summary, so the lamp in the bar, home, and the page cannot disagree.
await test('routes’ line is down while a finding matters now, and names the findings before the counts', () => {
  const now = Date.parse('2026-10-11T06:52:12Z')
  const found = routes({
    findings: [routeFinding('PushedByNetwork', 'WorthKnowing'), routeFinding('AroundTunnel', 'Now')],
    inOrder: ['TunnelHoldsDefault', 'OwnRange', 'Gateway'].map((check) => ({ check, seen: `${check} is in order.` })),
  })
  const line = routesLine({ data: found, error: null }, now)
  const worth = routesLine({ data: routes({ findings: [routeFinding('AroundTunnel', 'WorthKnowing')], inOrder: [] }), error: null }, now)
  const many = routesLine({ data: routes({ findings: RouteChecks.map((check) => routeFinding(check, 'Now')), inOrder: [] }), error: null }, now)

  assert.deepEqual([line.page, line.status, line.state, line.stale], ['network/routes', 'down', '2 findings', false])
  assert.deepEqual(line.facts, ['AroundTunnel Now', 'PushedByNetwork WorthKnowing', '3 in order', '0 cannot be told', 'read 06:52:00Z'])
  assert.deepEqual([worth.status, worth.state], ['attention', '1 finding'])
  assert.deepEqual(many.facts.slice(0, 4), ['TunnelHoldsDefault Now', 'AroundTunnel Now', 'PushedByNetwork Now', 'and 2 more'])
})

await test('routes’ line is up only when every check was found in order, on a reading that is verified and not overdue', () => {
  const now = Date.parse('2026-10-11T06:52:12Z')
  const all = routesLine({ data: routes(), error: null }, now)
  const some = routesLine({ data: routes({ inOrder: [{ check: 'OwnRange', seen: 'In order.' }], cannotBeTold: [{ check: 'Gateway', reason: 'FirstSeenNow', because: 'Seen for the first time.' }] }), error: null }, now)
  const unverified = routesLine({ data: routes({ verified: false, inOrder: [], cannotBeTold: RouteChecks.map((check) => ({ check, reason: 'UnverifiedVersion', because: 'Not counted.' })) }), error: null }, now)
  const unverifiedFinding = routesLine({ data: routes({ verified: false, findings: [routeFinding('Gateway', 'Now')], inOrder: [] }), error: null }, now)
  const notRead = routesLine({ data: routes({ asOf: null, verified: null, inOrder: [], cannotBeTold: RouteChecks.map((check) => ({ check, reason: 'NotReadYet', because: 'Not read yet.' })), gateway: null }), error: null }, now)
  const overdue = routesLine({ data: routes(), error: null }, now + 3 * 3600_000)

  assert.deepEqual([all.status, all.state, all.facts], ['up', 'all in order', ['5 of 5 checks', 'read 06:52:00Z']])
  assert.deepEqual([some.status, some.state, some.facts], ['unknown', 'no finding', ['1 in order', '1 cannot be told', 'read 06:52:00Z']])
  assert.deepEqual([unverified.status, unverified.state], ['unknown', 'unverified'])
  assert.deepEqual([unverifiedFinding.status, unverifiedFinding.state], ['down', '1 finding'])
  assert.ok(unverifiedFinding.facts.includes('unverified'))
  assert.deepEqual([notRead.status, notRead.state, notRead.facts], ['unknown', 'not read yet', ['the daemon reads as it starts, and then every 30 s']])
  assert.deepEqual([overdue.status, overdue.state], ['unknown', 'overdue'])
  for (const line of [some, unverified, unverifiedFinding, notRead, overdue]) {
    assert.notEqual(line.status, 'up')
  }
})

// This Mac's routes are read from the Mac and not from the engine: a read that failed says nothing of them.
await test('routes’ line is unknown when the read failed, never down for that, and stale after a later failure', () => {
  const refused = routesLine({ data: null, error: new ApiError(403, 'Forbidden', null) }, 0)
  const unavailable = routesLine({ data: null, error: new ApiError(503, 'Unavailable.', null) }, 0)
  const stale = routesLine({ data: routes({ findings: [routeFinding('AroundTunnel', 'Now')] }), error: new UnreachableError() }, Date.parse('2026-10-11T06:52:12Z'))

  assert.deepEqual([routesLine(Nothing, 0).status, routesLine(Nothing, 0).state], ['unknown', 'asking'])
  assert.deepEqual([refused.status, refused.state, refused.facts], ['notAsked', 'needs Observe', ['this session lacks the permission']])
  assert.deepEqual([routesLine({ data: null, error: new UnreachableError() }, 0).status, routesLine({ data: null, error: new UnreachableError() }, 0).state], ['unknown', 'no answer'])
  assert.equal(unavailable.status, 'unknown')
  assert.deepEqual([stale.status, stale.state, stale.stale], ['down', '1 finding', true])
})

// A line is made again from what was just read, every few seconds, and a lamp follows from it. The leak audit
// is asked only by hand, so it has neither: nothing here can make home or the bar ask for one.
await test('the leak audit brings no line to home, and home says why', () => {
  const lines = [networkLine(Nothing, Nothing), routingLine(Nothing, Nothing), engineLine(Nothing, Nothing), routesLine(Nothing, 0), postureLine(Nothing, 0), accessLine(viewSession(Token, null, new CallLog().read())), auditLine(Nothing, 0)]
  const withLine = new Set<string>(lines.map((line) => line.page))

  assert.deepEqual(Pages.map((page) => page.id).filter((id) => !withLine.has(id)), ['home', 'network/leaks'])
  assert.deepEqual(lines.map((line) => line.page), Pages.map((page) => page.id).filter((id) => withLine.has(id)))
  assert.match(WhyLeaksHasNoLine, /never on a timer/)
  assert.match(WhyLeaksHasNoLine, /leak audit/)
})

await test('home opens on the first feature that is down, then on one that calls for attention, then on the first', () => {
  const up = engineLine({ data: engine(), error: null }, Nothing)
  const down = networkLine({ data: watch({ diagnosis: 'EngineDown' }), error: null }, Nothing)
  const attention = routingLine(Nothing, { data: [group('Default', null)], error: null })

  assert.equal(mostTellingLine([up, attention, down]), 'network')
  assert.equal(mostTellingLine([up, attention]), 'network/routing')
  assert.equal(mostTellingLine([up]), 'network/engine')
  assert.equal(mostTellingLine([]), null)
  assert.equal(countAttention([up, attention, down]), 2)
})
