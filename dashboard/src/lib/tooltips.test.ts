import assert from 'node:assert/strict'
import { test } from 'node:test'
import { destinations } from './address.ts'
import { tip, tips } from './tooltips.ts'

const banned = /\b(?:mihomo|bounded\s*context[s]?|aggregate root|command handler|exits?)\b/i

function collectStrings(value: unknown, path: string, out: [string, string][]) {
  if (typeof value === 'string') {
    out.push([path, value])
    return
  }
  if (value && typeof value === 'object') {
    for (const [k, v] of Object.entries(value)) collectStrings(v, `${path}.${k}`, out)
  }
}

void test('all tooltip texts are non-empty, trimmed, and use consistent user-facing language', () => {
  const entries: [string, string][] = []
  collectStrings(tips, 'tips', entries)
  assert.ok(entries.length > 80)
  for (const [path, text] of entries) {
    assert.ok(text.length > 0, `${path} must not be empty`)
    assert.equal(text.trim(), text, `${path} must not have leading/trailing whitespace`)
    assert.doesNotMatch(text, banned, `${path} contains backend or legacy term: ${text}`)
  }
})

void test('tooltip enum maps cover every known key and tip() emits minimal attributes', () => {
  assert.deepEqual(Object.keys(tips.connection).sort(), ['connecting', 'ended', 'live', 'reconnecting', 'resync_required'])
  assert.deepEqual(Object.keys(tips.permission).sort(), ['Administer', 'Observe', 'Operate'])
  assert.deepEqual(Object.keys(tips.nav).sort(), destinations.map(d => d.id).sort())
  assert.deepEqual(Object.keys(tips.groupKind).sort(), ['Fallback', 'LoadBalance', 'Select', 'UrlTest'])
  assert.deepEqual(Object.keys(tips.recoveryMode).sort(), ['Auto', 'Off', 'Watch'])
  assert.deepEqual(Object.keys(tips.guardState).sort(),
    ['Activating', 'FaultedOpen', 'GuardTunnelActive', 'HoldingOnFault', 'Open', 'Unavailable', 'Unsealing'])
  assert.deepEqual(Object.keys(tips.standing).sort(), ['Exposed', 'NotJudged', 'NotRead', 'Protected', 'Unverified'])
  assert.deepEqual(Object.keys(tips.tamperingState).sort(), ['AsApproved', 'Changed', 'NotApproved', 'NotRead', 'Unverified'])

  assert.deepEqual(tip(undefined), {})
  assert.deepEqual(tip(''), {})
  assert.deepEqual(tip('Hello'), { 'data-tooltip': 'Hello' })
  assert.deepEqual(tip('Hello', 'bottom', 'end'), { 'data-tooltip': 'Hello', 'data-tip-pos': 'bottom', 'data-tip-align': 'end' })
  assert.deepEqual(tip('Hello', 'right'), { 'data-tooltip': 'Hello', 'data-tip-pos': 'right' })
})
