import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { LeakAudit, LeakCheckInOrder, LeakCheckNotTold, LeakFinding, LeakSeverity } from '../../api.ts'
import { ApiError, UnreachableError } from '../../api.ts'
import { LeakParts, countsOf, meaningOfReason, meaningOfSeverity, mostTellingRow, partsOf, rowsOf, statusOfLeakAudit, statusOfSeverity, summaryOf, viewOf, whatItLooksAt } from './leaks.ts'

// Every value here is made up, in the shapes the daemon gives. None is read from an engine.
function finding(check: string, severity: LeakSeverity, more: Partial<LeakFinding> = {}): LeakFinding {
  return { kind: `${check}Kind`, check, severity, seen: `${check} was seen.`, engineSays: `${check.toLowerCase()}: made-up`, means: `${check} means something.`, ...more }
}

function inOrder(check: string): LeakCheckInOrder {
  return { check, seen: `${check} is in order.`, engineSays: `${check.toLowerCase()}: fine` }
}

function notTold(check: string, reason = 'OnlyInConfiguration'): LeakCheckNotTold {
  return { check, reason, because: `${check} cannot be told.`, engineSays: '' }
}

function audit(more: Partial<LeakAudit> = {}): LeakAudit {
  return { engineVersion: 'v0.0.0-made-up', findings: [], inOrder: [], cannotBeTold: [], ...more }
}

/** An engine in order, as the daemon answers for one: no finding, eleven checks in order, and two that only the configuration shows. */
const InOrder = audit({
  inOrder: ['RoutingMode', 'Tunnel', 'InboundPorts', 'InboundServers', 'Ipv6', 'Udp', 'IcmpEcho', 'EmptyProxyGroups', 'FinalMatch', 'RulesInForce', 'LogLevel'].map(inOrder),
  cannotBeTold: [notTold('Listeners'), notTold('Dns')],
})

const Source = fileURLToPath(new URL('../../', import.meta.url))

/** Every source file of the dashboard that is not a test, by its path under src, with what it holds. */
function sources(): Map<string, string> {
  const files = new Map<string, string>()
  for (const entry of readdirSync(Source, { recursive: true, encoding: 'utf8' })) {
    const path = entry.replaceAll('\\', '/')
    if (/\.tsx?$/.test(path) && !path.endsWith('.test.ts')) {
      files.set(path, readFileSync(new URL(path, new URL('../../', import.meta.url)), 'utf8'))
    }
  }

  return files
}

const Page = 'network/leaks/LeaksPage.tsx'

// Each ask makes the daemon read the engine four times, and the product promises that nothing asks for the
// leak audit on a timer. The session's readings are asked again every few seconds, so the leak audit must not
// be one of them; home and the bar are drawn from those readings, so they have no line and no lamp for it.
await test('the leak audit is asked from its own page and from nowhere else, and that page asks by hand', () => {
  const files = sources()
  const mentioning = (word: RegExp): string[] => [...files].filter(([, text]) => word.test(text)).map(([path]) => path).sort()

  assert.ok(files.size > 40, 'the dashboard’s sources were not found')
  assert.deepEqual(mentioning(/\bgetLeakAudit\b/), ['api.ts', Page])
  assert.deepEqual(mentioning(/\bRoutes\.leaks\b/), ['api.ts', 'lib/permissions.ts', Page])

  // The page reads it with the hook that has no interval, and with nothing that has one.
  const page = files.get(Page) ?? ''
  assert.match(page, /useOnDemand\(useCallback\(\(signal: AbortSignal\) => api\.getLeakAudit\(signal\), \[api\]\)\)/)
  assert.doesNotMatch(page, /\buseResource\s*\(|\bRefreshEvery\b|\bsetTimeout\b|\bsetInterval\b|\buseEffect\b/)

  // And what the hook stands on plants no timer and listens for nothing.
  for (const path of ['useOnDemand.ts', 'lib/ondemand.ts']) {
    const text = files.get(path)
    assert.ok(text !== undefined, path)
    assert.doesNotMatch(text, /\bsetTimeout\b|\bsetInterval\b|requestAnimationFrame|requestIdleCallback|addEventListener|visibilitychange|\bRefreshEvery\b|\buseResource\s*\(|from '[^']*useResource/, path)
  }

  // The one effect the hook has runs when the page is opened and when it is closed: it depends on nothing that changes.
  assert.match(files.get('useOnDemand.ts') ?? '', /useEffect\(\(\) => \{\s*asked\.open\(\)\s*return asked\.close\s*\}, \[asked\]\)/)
})

await test('all three parts are always there, each with its count, and an empty part says that it is empty', () => {
  const empty = partsOf(audit())
  const full = partsOf(audit({ findings: [finding('Udp', 'Now')], inOrder: [inOrder('Tunnel'), inOrder('Ipv6')], cannotBeTold: [notTold('Dns')] }))
  const noFinding = partsOf(InOrder)

  for (const parts of [empty, full, noFinding]) {
    assert.deepEqual(parts.map((part) => part.part), ['findings', 'inOrder', 'cannotBeTold'])
    assert.deepEqual(parts.map((part) => part.title), ['Findings', 'In order', 'Cannot be told'])
    assert.ok(parts.every((part) => part.count === part.rows.length))
    assert.ok(parts.every((part) => (part.count === 0) === (part.empty !== null)))
    assert.ok(parts.every((part) => part.empty === null || part.empty.length > 0))
  }

  assert.deepEqual(full.map((part) => [part.count, part.of]), [[1, 4], [2, 4], [1, 4]])
  assert.deepEqual(noFinding.map((part) => [part.count, part.of]), [[0, 13], [11, 13], [2, 13]])
  assert.deepEqual(empty.map((part) => part.count), [0, 0, 0])
  assert.deepEqual([...LeakParts], ['findings', 'inOrder', 'cannotBeTold'])
})

// "No finding" alone would read as a statement that nothing leaks. It is always said with how many checks
// were found in order and how many could not be told, and what could not be told keeps it from being good.
await test('a leak audit with no finding never reads as all clear: it says how many are in order and how many cannot be told', () => {
  const summary = summaryOf(InOrder)
  const findings = partsOf(InOrder).find((part) => part.part === 'findings')

  assert.equal(summary.state, 'no finding')
  assert.deepEqual(summary.facts, ['11 in order', '2 cannot be told'])
  assert.notEqual(summary.status, 'up')
  assert.equal(summary.status, 'unknown')
  assert.equal(findings?.empty, 'No finding among the checks that could look: 11 in order, 2 cannot be told. What cannot be told says nothing either way.')

  // Nothing that is said of it claims that nothing leaks.
  for (const said of [summary.state, ...summary.facts, ...partsOf(InOrder).flatMap((part) => [part.title, part.about, part.empty ?? ''])]) {
    assert.doesNotMatch(said, /all clear|nothing leaks|no leak|safe|secure|protected/i, said)
  }

  // A leak audit that holds nothing at all looked at nothing, and that is not good news either.
  assert.equal(statusOfLeakAudit(audit()), 'unknown')
  assert.match(partsOf(audit())[0]?.empty ?? '', /nothing was looked at/)

  // The counts stand beside the findings too, whatever was found.
  assert.deepEqual(summaryOf(audit({ findings: [finding('Udp', 'Now'), finding('LogLevel', 'WorthKnowing')], inOrder: [inOrder('Tunnel')], cannotBeTold: [notTold('Dns')] })).facts, [
    '1 Now · 1 WorthKnowing',
    '1 in order',
    '1 cannot be told',
  ])
})

await test('what cannot be told is never drawn in the good colour, and keeps the whole leak audit from it', () => {
  const reasons = ['NotAnswered', 'NotUnderstood', 'TooMuch', 'EngineNotVerified', 'OnlyInConfiguration', 'DoesNotApply', 'SomethingNew']
  const given = audit({ inOrder: [inOrder('Tunnel')], cannotBeTold: reasons.map((reason, index) => notTold(`Check${String(index)}`, reason)) })
  const rows = rowsOf(given).filter((row) => row.part === 'cannotBeTold')

  assert.equal(rows.length, reasons.length)
  assert.ok(rows.every((row) => row.status === 'unknown'))
  assert.deepEqual(rows.map((row) => row.word), reasons)
  assert.equal(statusOfLeakAudit(given), 'unknown')
  assert.equal(statusOfLeakAudit(audit({ inOrder: [inOrder('Tunnel')], cannotBeTold: [notTold('Dns')] })), 'unknown')

  // Only when every check looked, and found what it looks at in order, is the whole leak audit up.
  assert.equal(statusOfLeakAudit(audit({ inOrder: [inOrder('Tunnel'), inOrder('Udp')] })), 'up')
  assert.ok(rowsOf(given).filter((row) => row.part === 'inOrder').every((row) => row.status === 'up' && row.word === 'in order'))
})

await test('findings that are a leak or an exposure now come first and are drawn as a fault, and the rest as caution', () => {
  const given = audit({
    findings: [finding('LogLevel', 'WorthKnowing'), finding('Udp', 'Now'), finding('FinalMatch', 'WorthKnowing'), finding('Tunnel', 'Now'), finding('Odd', 'Later' as LeakSeverity)],
    inOrder: [inOrder('Ipv6')],
    cannotBeTold: [notTold('Dns')],
  })
  const rows = rowsOf(given).filter((row) => row.part === 'findings')

  assert.deepEqual(rows.map((row) => [row.check, row.word, row.status]), [
    ['Udp', 'Now', 'down'],
    ['Tunnel', 'Now', 'down'],
    ['Odd', 'Later', 'attention'],
    ['LogLevel', 'WorthKnowing', 'attention'],
    ['FinalMatch', 'WorthKnowing', 'attention'],
  ])
  assert.deepEqual([statusOfSeverity('Now'), statusOfSeverity('WorthKnowing')], ['down', 'attention'])
  assert.deepEqual(countsOf(given), { findings: 5, now: 2, worthKnowing: 2, inOrder: 1, cannotBeTold: 1 })
  assert.deepEqual([summaryOf(given).status, summaryOf(given).state], ['down', '5 findings'])
  assert.equal(summaryOf(given).facts[0], '2 Now · 2 WorthKnowing · 1 of a severity not known')

  // The daemon's own list is left as it was, and one finding worth knowing is caution for the whole leak audit.
  assert.deepEqual(given.findings.map((entry) => entry.check), ['LogLevel', 'Udp', 'FinalMatch', 'Tunnel', 'Odd'])
  const worth = audit({ findings: [finding('LogLevel', 'WorthKnowing')], inOrder: [inOrder('Tunnel')] })
  assert.deepEqual([summaryOf(worth).status, summaryOf(worth).state], ['attention', '1 finding'])
})

await test('each finding shows what was seen, the engine’s own words apart from it, and what it means', () => {
  const given = finding('Tunnel', 'Now', { kind: 'TunnelRoutesOff', seen: 'The tunnel is on, and the engine does not set this Mac’s routes to it.', engineSays: 'tun.enable: true; tun.auto-route: false', means: 'Traffic leaves directly, outside every rule.' })
  const [row] = rowsOf(audit({ findings: [given] }))

  assert.ok(row !== undefined)
  assert.deepEqual([row.said, row.engineSays, row.means], [given.seen, given.engineSays, given.means])
  assert.deepEqual([row.kind, row.severity, row.check, row.reason], ['TunnelRoutesOff', 'Now', 'Tunnel', null])

  // The engine's words are in a place of their own: SwitchBoard's words never hold them.
  assert.ok(!row.said.includes(given.engineSays))
  assert.ok(!(row.means ?? '').includes(given.engineSays))

  // The other two parts have what was seen, or why not, and the engine's words; and nothing that it means.
  const others = rowsOf(audit({ inOrder: [inOrder('Ipv6')], cannotBeTold: [notTold('Dns')] }))
  assert.deepEqual(others.map((other) => [other.said, other.engineSays, other.means]), [
    ['Ipv6 is in order.', 'ipv6: fine', null],
    ['Dns cannot be told.', '', null],
  ])
})

// SECURITY INVARIANT (the dashboard's): nothing the daemon or the engine reports is ever rendered as markup,
// or put where it could become an address or a style. What the engine says is carried exactly as it came.
await test('what the engine says is text: it is carried as it came, and the page draws it as text and nothing else', () => {
  const hostile = '<img src=x onerror=alert(1)> javascript:alert(1) " onmouseover="x'
  const rows = rowsOf(
    audit({
      findings: [finding('Udp', 'Now', { seen: hostile, engineSays: hostile, means: hostile })],
      inOrder: [{ check: 'Tunnel', seen: hostile, engineSays: hostile }],
      cannotBeTold: [{ check: 'Dns', reason: 'NotUnderstood', because: hostile, engineSays: hostile }],
    }),
  )

  for (const row of rows) {
    assert.equal(row.said, hostile)
    assert.equal(row.engineSays, hostile)
  }

  assert.equal(rows[0]?.means, hostile)
  assert.deepEqual(rows.map((row) => row.id), ['findings/Udp', 'inOrder/Tunnel', 'cannotBeTold/Dns'])

  // The page puts none of it in an address, a class, a style, or an id; it draws no link at all; and it never
  // sets markup. The engine's text reaches the screen as the children of an element, which React draws as text.
  const page = readFileSync(new URL('./LeaksPage.tsx', import.meta.url), 'utf8')
  const fromTheEngine = /\b(said|engineSays|says|means|seen|because|engineVersion)\b/
  const attributes = [...page.matchAll(/\b(className|href|style|src|id)=\{([^{}]*)\}/g)]
  assert.ok(attributes.length > 0)
  for (const [written, , value] of attributes) {
    assert.doesNotMatch(value ?? '', fromTheEngine, written)
  }

  assert.doesNotMatch(page, /dangerouslySetInnerHTML|innerHTML|<a\s|\bhref\b|\bstyle=/)
  assert.match(page, /<blockquote[^>]*>\{says\}<\/blockquote>/)
})

// The engine not answering is 503. It is shown as that refusal, as on the engine's page, and never as three
// empty parts: a leak audit that was not made found nothing because it looked at nothing.
await test('an engine that does not answer is shown as a refusal, never as a leak audit with nothing found', () => {
  const away = new ApiError(503, 'The engine is unavailable.', null, { kind: 'EngineUnavailable' })
  const refused = viewOf({ data: null, error: away })

  assert.deepEqual(refused, { shows: 'refusal', error: away })
  assert.ok(!('audit' in refused))

  // The same for every other way an ask can fail before anything was read.
  for (const error of [new UnreachableError(), new ApiError(403, 'Forbidden', null), new ApiError(200, 'The answer is not what was asked for.', null, { kind: 'UnreadableAnswer' })]) {
    assert.deepEqual(viewOf({ data: null, error }), { shows: 'refusal', error })
  }

  assert.deepEqual(viewOf({ data: null, error: null }), { shows: 'asking' })
  assert.deepEqual(viewOf({ data: null, error: undefined }), { shows: 'asking' })

  // When asking again fails, the earlier leak audit stays and the failure is said beside it.
  assert.deepEqual(viewOf({ data: InOrder, error: away }), { shows: 'audit', audit: InOrder, failed: away })
  assert.deepEqual(viewOf({ data: InOrder, error: null }), { shows: 'audit', audit: InOrder, failed: null })
})

await test('the page opens on the first finding, then on the first check that cannot be told, then on the first there is', () => {
  const found = rowsOf(audit({ findings: [finding('LogLevel', 'WorthKnowing'), finding('Udp', 'Now')], inOrder: [inOrder('Tunnel')], cannotBeTold: [notTold('Dns')] }))

  assert.equal(mostTellingRow(found), 'findings/Udp')
  assert.equal(mostTellingRow(rowsOf(InOrder)), 'cannotBeTold/Listeners')
  assert.equal(mostTellingRow(rowsOf(audit({ inOrder: [inOrder('Tunnel')] }))), 'inOrder/Tunnel')
  assert.equal(mostTellingRow([]), null)
})

// The checks, the kinds, and the reasons are the daemon's, and each set grows.
await test('a check, a severity, or a reason the dashboard does not know is shown by its name, and says so', () => {
  const checks = ['RoutingMode', 'Tunnel', 'InboundPorts', 'InboundServers', 'Ipv6', 'Udp', 'IcmpEcho', 'EmptyProxyGroups', 'FinalMatch', 'RulesInForce', 'LogLevel', 'Listeners', 'Dns']
  const reasons = ['NotAnswered', 'NotUnderstood', 'TooMuch', 'EngineNotVerified', 'OnlyInConfiguration', 'DoesNotApply']

  assert.equal(new Set(checks.map(whatItLooksAt)).size, checks.length)
  assert.equal(new Set(reasons.map(meaningOfReason)).size, reasons.length)
  assert.notEqual(meaningOfSeverity('Now'), meaningOfSeverity('WorthKnowing'))
  for (const meaning of [...checks.map(whatItLooksAt), ...reasons.map(meaningOfReason), meaningOfSeverity('Now'), meaningOfSeverity('WorthKnowing')]) {
    assert.doesNotMatch(meaning, /does not know this name/)
  }

  assert.match(whatItLooksAt('Quic'), /does not know this name/)
  assert.match(meaningOfReason('Hidden'), /does not know this name/)
  assert.match(meaningOfSeverity('Later'), /does not know this name/)
  assert.match(whatItLooksAt('constructor'), /does not know this name/)

  const rows = rowsOf(audit({ findings: [finding('Quic', 'Now')], inOrder: [inOrder('Quic')], cannotBeTold: [notTold('Quic', 'Hidden'), notTold('Quic', 'Hidden')] }))
  assert.deepEqual(rows.map((row) => row.id), ['findings/Quic', 'inOrder/Quic', 'cannotBeTold/Quic', 'cannotBeTold/Quic (2)'])
  assert.equal(new Set(rows.map((row) => row.id)).size, rows.length)
})
