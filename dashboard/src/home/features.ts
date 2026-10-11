// One line for each feature that exists: its state, in the API's own words, and its facts. The lamp in the bar
// is the same line cut down to its status and its state, so the two can never disagree. Each line is made from
// that feature's own calls; there is no call that knows every feature.

import type { ControlAuditTrail, EngineStatus, EngineUi, MachineRoutes, NetworkWatch, Permission, Posture, ProxyGroup, StoredRecoveryMode } from '../api.ts'
import { ApiError, describeFailure, isForbidden, isSilence, kindOfFailure } from '../api.ts'
import type { PageId } from '../lib/address.ts'
import type { SessionView } from '../lib/permissions.ts'
import { Permissions, shortId } from '../lib/permissions.ts'
import type { Status } from '../lib/status.ts'
import { parseInstant, utcInList } from '../lib/time.ts'
import { exposedNames, summaryOf } from '../machine/posture/posture.ts'
import { statusOfController } from '../network/engine/engine.ts'
import { findingNames, summaryOf as summaryOfRoutes } from '../network/routes/routes.ts'
import { statusOfDiagnosis } from '../network/watch.ts'
import { countOutcomes } from '../platform/audit/audit.ts'

/** What was last read of something, and why the latest attempt failed, when it did. */
export interface Reading<Value> {
  data: Value | null
  error: unknown
}

/**
 * A page that brings a line to home. Home brings none of itself. Leaks brings none either: a line is made
 * again from what was just read, every few seconds, and the leak audit is asked only by hand.
 */
export type LinePage = Exclude<PageId, 'home' | 'network/leaks'>

/** Why Leaks has no line on home and no lamp in the bar. Home says it where the line would be. */
export const WhyLeaksHasNoLine =
  'The leak audit is asked when its page is opened and when it is asked again there, and never on a timer: each ask makes the daemon read the engine four times. A line here would have to ask every few seconds, or show an old leak audit as if it were now.'

export interface FeatureLine {
  page: LinePage
  status: Status
  /** The state in a word or two: a name the API gives, where it gives one. */
  state: string
  facts: string[]
  /** True when what is shown was read before the latest attempt failed. */
  stale: boolean
}

type Said = Pick<FeatureLine, 'status' | 'state' | 'facts'>

/**
 * What a line says while there is nothing to show: asking, refused for want of a permission, no answer, or
 * the engine away. A refusal is not a fault of the feature, so it is never drawn as down.
 */
export function sayUnread(error: unknown, needs: Permission): Said {
  if (error === null || error === undefined) {
    return { status: 'unknown', state: 'asking', facts: [] }
  }

  if (isForbidden(error)) {
    const requires = error instanceof ApiError ? (error.requires ?? needs) : needs
    return { status: 'notAsked', state: `needs ${requires}`, facts: ['this session lacks the permission'] }
  }

  if (isSilence(error)) {
    return { status: 'unknown', state: 'no answer', facts: ['the daemon did not answer'] }
  }

  const kind = kindOfFailure(error)
  return kind === 'EngineUnavailable'
    ? { status: 'down', state: kind, facts: ['the daemon answers and the engine does not'] }
    : { status: 'unknown', state: kind, facts: [describeFailure(error, needs)] }
}

function line(page: LinePage, reading: Reading<unknown>, said: Said): FeatureLine {
  return { page, ...said, stale: reading.data !== null && reading.error !== null && reading.error !== undefined }
}

export function networkLine(watch: Reading<NetworkWatch>, mode: Reading<StoredRecoveryMode>): FeatureLine {
  const known = watch.data
  if (known === null) {
    return line('network', watch, sayUnread(watch.error, 'Observe'))
  }

  const stored = mode.data?.mode ?? null
  const differs = stored !== null && stored !== known.recoveryMode ? [`stored mode ${stored}`] : []
  if (known.recoveryMode === 'Off') {
    return line('network', watch, { status: 'idle', state: 'Off', facts: ['no probe is asked', ...differs] })
  }

  const asked = known.signals.filter((signal) => signal.reading !== 'NotAsked')
  const up = asked.filter((signal) => signal.reading === 'Up').length
  const facts = [`recovery mode ${known.recoveryMode}`, ...differs, `${String(up)} of ${String(asked.length)} asked Up`]
  if (known.wouldFollow !== null && known.wouldFollow !== 'Nothing') {
    facts.push(`would follow ${known.wouldFollow}`)
  }

  return line('network', watch, { status: statusOfDiagnosis(known.diagnosis), state: known.diagnosis ?? 'no diagnosis yet', facts })
}

export function routingLine(engine: Reading<EngineStatus>, groups: Reading<ProxyGroup[]>): FeatureLine {
  const listed = groups.data
  if (listed === null) {
    return line('network/routing', groups, sayUnread(groups.error, 'Observe'))
  }

  const selectable = listed.filter((group) => group.acceptsManualSelection).length
  const unselected = listed.filter((group) => group.selected === null).length
  const facts = [`${String(listed.length)} proxy groups`, `${String(selectable)} take a selection`]
  if (unselected > 0) {
    facts.push(`${String(unselected)} select nothing`)
  }

  return line('network/routing', groups, {
    status: unselected > 0 ? 'attention' : 'up',
    state: engine.data === null ? 'read' : `mode ${engine.data.mode}`,
    facts,
  })
}

export function engineLine(engine: Reading<EngineStatus>, ui: Reading<EngineUi>): FeatureLine {
  const status = engine.data
  if (status === null) {
    return line('network/engine', engine, sayUnread(engine.error, 'Observe'))
  }

  const { controller, tunnel, inbound } = status
  const facts = [
    controller.isExclusive ? 'controller exclusive' : `controller not exclusive (${controller.exposure})`,
    tunnel.enabled ? `tunnel ${tunnel.device ?? 'enabled'}` : 'tunnel not enabled',
    `proxy port ${String(inbound.proxyPort)}`,
  ]
  if (ui.data?.state === 'Open') {
    facts.push('engine UI Open')
  }

  return line('network/engine', engine, { status: statusOfController(controller), state: status.version, facts })
}

/**
 * What a line says while nothing has been read of something that is read from this Mac and not from the
 * engine. A read that failed says nothing of the Mac, so it is unknown whatever failed, and never a fault.
 */
function sayUnreadOfThisMac(error: unknown): Said {
  const said = sayUnread(error, 'Observe')
  return said.status === 'down' ? { status: 'unknown', state: said.state, facts: [describeFailure(error, 'Observe')] } : said
}

/**
 * This Mac's routes in a line, which is the page's own summary, so that the two cannot disagree: down while a
 * finding matters now, caution for one worth knowing, and up only when every check was found in order on a
 * reading that is counted. The findings are named first, and the counts follow.
 *
 * @param now When the answer was read, by this browser's clock: a reading is overdue against that.
 */
export function routesLine(routes: Reading<MachineRoutes>, now: number): FeatureLine {
  const known = routes.data
  if (known === null) {
    return line('network/routes', routes, sayUnreadOfThisMac(routes.error))
  }

  // The findings are named with their severities, so the count by severity is not said a second time.
  const summary = summaryOfRoutes(known, now)
  const names = findingNames(known)
  const facts = [...names.slice(0, 3), ...(names.length > 3 ? [`and ${String(names.length - 3)} more`] : []), ...summary.facts, ...summary.flags]
  const asOf = parseInstant(known.asOf)
  if (asOf !== null) {
    facts.push(`read ${utcInList(asOf, now)}`)
  }

  return line('network/routes', routes, { status: summary.status, state: summary.state, facts })
}

/**
 * This Mac's posture in a line: down while anything stands exposed, unknown while nothing is known to be
 * protected, and up otherwise. What stands exposed is named first, and the counts follow.
 */
export function postureLine(posture: Reading<Posture>, now: number): FeatureLine {
  const known = posture.data
  if (known === null) {
    return line('machine/posture', posture, sayUnreadOfThisMac(posture.error))
  }

  const summary = summaryOf(known)
  const exposed = exposedNames(known)
  const facts = exposed.length === 0 ? [...summary.facts] : [exposed.slice(0, 3).join(', ') + (exposed.length > 3 ? ` and ${String(exposed.length - 3)} more` : ''), ...summary.facts]
  const asOf = parseInstant(known.asOf)
  if (asOf !== null) {
    facts.push(`read ${utcInList(asOf, now)}`)
  }

  return line('machine/posture', posture, { status: summary.status, state: summary.state, facts })
}

/**
 * The session in a line. A token that is not accepted ends the session, so a session that is shown was
 * accepted when it began; it is said to be accepted now once the daemon has answered it since the page opened.
 */
export function accessLine(view: SessionView): FeatureLine {
  const held = Permissions.filter((permission) => view.holds[permission].grant === 'granted')
  const open = Permissions.filter((permission) => view.holds[permission].grant === 'unknown')
  const facts = [view.name ?? (view.tokenId === null ? 'token id not read' : `token ${shortId(view.tokenId)}`)]
  facts.push(held.length === 0 ? 'no permission known yet' : held.join(' '))
  if (open.length > 0) {
    facts.push(`${open.join(' ')} not known`)
  }

  return view.confirmed
    ? { page: 'platform/access', status: 'up', state: 'accepted', facts, stale: false }
    : { page: 'platform/access', status: 'unknown', state: 'not confirmed', facts: [facts[0] ?? '', 'the daemon has not answered this token since the page opened'], stale: false }
}

export function auditLine(audit: Reading<ControlAuditTrail>, now: number): FeatureLine {
  if (audit.data === null) {
    return line('platform/audit', audit, sayUnread(audit.error, 'Administer'))
  }

  const { entries, dropped, integrity } = audit.data

  const newest = parseInstant(entries[0]?.occurredAt)
  const counts = countOutcomes(entries)
  const facts = newest === null ? ['nothing has been changed through SwitchBoard yet'] : [`newest ${utcInList(newest, now)}`]
  if (counts.Rejected + counts.Failed > 0) {
    facts.push(`${String(counts.Rejected)} Rejected · ${String(counts.Failed)} Failed`)
  }

  if (dropped > 0) {
    facts.push(`${String(dropped)} older dropped`)
  }

  // A trail that does not follow from entry to entry is the first thing to look at, whatever else it says.
  if (integrity !== null && !integrity.intact) {
    const where = integrity.firstBreak === null ? 'the daemon did not say where' : `entry ${String(integrity.firstBreak.sequence)} is ${integrity.firstBreak.kind}`
    return line('platform/audit', audit, { status: 'down', state: 'does not verify', facts: [where, ...facts] })
  }

  return line('platform/audit', audit, { status: 'up', state: `${String(entries.length)} entries`, facts })
}

/** How many lines need a person: what the chip on home counts. */
export function countAttention(lines: readonly FeatureLine[]): number {
  return lines.filter((entry) => entry.status === 'down' || entry.status === 'attention').length
}

/** The line a page opens on: the first that needs a person, and otherwise the first there is. */
export function mostTellingLine(lines: readonly FeatureLine[]): LinePage | null {
  return (lines.find((entry) => entry.status === 'down') ?? lines.find((entry) => entry.status === 'attention') ?? lines[0])?.page ?? null
}
