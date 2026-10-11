// What this session may do. The daemon decides; the dashboard only learns it, and shows what it has learned:
// an action the session may not use is struck through, with the permission it lacks. It is learned from the
// session's own route when the daemon has one, and until then from how the daemon answered the calls already
// made, which is evidence and is shown as that.

import type { AccessSession, CallRecord, Permission } from '../api.ts'
import { Routes } from '../api.ts'
import type { PageId } from './address.ts'
import type { CallBook } from './calls.ts'
import { nameOfCall, wasAnswered } from './calls.ts'

export const Permissions: readonly Permission[] = ['Observe', 'Control', 'Administer']

const Allows: Record<Permission, string> = {
  Observe: 'Read engine and routing state.',
  Control: 'Change runtime routing state.',
  Administer: 'Read the control audit trail and use administrative endpoints.',
}

export function whatItAllows(permission: Permission): string {
  return Allows[permission]
}

export interface Demand {
  method: string
  route: string
  needs: Permission
  /** What the call does, in a line. */
  does: string
  /** The page it is made from. */
  page: PageId
}

/** Every call the dashboard makes, with the one permission the daemon demands for it. */
export const Demands: readonly Demand[] = [
  { method: 'GET', route: Routes.network, needs: 'Observe', does: 'Read what the network monitor knows', page: 'network' },
  { method: 'GET', route: Routes.recoveryMode, needs: 'Observe', does: 'Read the stored recovery mode', page: 'network' },
  { method: 'PUT', route: Routes.recoveryMode, needs: 'Administer', does: 'Switch the recovery mode', page: 'network' },
  { method: 'GET', route: Routes.proxyGroups, needs: 'Observe', does: 'List the proxy groups', page: 'network/routing' },
  { method: 'PUT', route: Routes.selection, needs: 'Control', does: 'Change a proxy group’s selection', page: 'network/routing' },
  { method: 'GET', route: Routes.engine, needs: 'Observe', does: 'Read the engine’s facts', page: 'network/engine' },
  { method: 'GET', route: Routes.engineUi, needs: 'Observe', does: 'Read whether the engine UI is open', page: 'network/engine' },
  { method: 'POST', route: Routes.engineUiOpen, needs: 'Administer', does: 'Open the engine UI', page: 'network/engine' },
  { method: 'POST', route: Routes.engineUiClose, needs: 'Administer', does: 'Close the engine UI', page: 'network/engine' },
  { method: 'GET', route: Routes.leaks, needs: 'Observe', does: 'Ask for the leak audit', page: 'network/leaks' },
  { method: 'GET', route: Routes.routes, needs: 'Observe', does: 'Read this Mac’s routes', page: 'network/routes' },
  { method: 'GET', route: Routes.posture, needs: 'Observe', does: 'Read this Mac’s posture', page: 'machine/posture' },
  { method: 'GET', route: Routes.audit, needs: 'Administer', does: 'Read the audit trail', page: 'platform/audit' },
]

export type Grant = 'granted' | 'lacking' | 'unknown'

export interface Held {
  grant: Grant
  /** How that is known, or why it is not. */
  evidence: string
}

export interface SessionView {
  /** The token's id, from the token's own shape. Never any part of its secret. */
  tokenId: string | null
  name: string | null
  holds: Record<Permission, Held>
  /** Permissions the daemon named that this dashboard does not know, as they came. */
  others: readonly string[]
  issuedAt: string | null
  expiresAt: string | null
  /** Where the permissions are known from: the session's own route, or the calls made so far. */
  knownFrom: 'session' | 'calls'
  /** Whether the daemon has accepted the token since this page was opened. */
  confirmed: boolean
}

const TokenShape = /^sb_([0-9a-f]{32})_[A-Za-z0-9_-]{43}$/

/**
 * The id inside a token: sb_<32 hex id>_<secret>. Whether a token is accepted is the daemon's decision alone;
 * this only reads the part of it that is not a secret.
 */
// SECURITY INVARIANT: the secret part of a token is never shown, kept, or returned by anything but the request
// that carries it. What leaves here is the 32 characters of the id and nothing after them.
export function tokenIdOf(token: string): string | null {
  return TokenShape.exec(token)?.[1] ?? null
}

/** Whether text has the shape of a SwitchBoard access token. It catches a bad paste early and decides nothing. */
export function looksLikeToken(text: string): boolean {
  return TokenShape.test(text)
}

/** Whether two ids name the same token. The audit trail writes an id with dashes; the token itself has none. */
export function sameToken(a: string | null, b: string | null): boolean {
  return a !== null && b !== null && a.replaceAll('-', '').toLowerCase() === b.replaceAll('-', '').toLowerCase()
}

function saysForbidden(record: CallRecord): boolean {
  return record.kind === 'Forbidden' || (record.kind === null && record.status === 403)
}

// The daemon authorises a call before it validates or runs it. An answer that came from past that point is
// proof that the permission is held, whatever else it says: done, invalid, not allowed now, engine away.
function saysGranted(record: CallRecord): boolean {
  if (record.status === null || !wasAnswered(record)) {
    return false
  }

  return (record.status >= 200 && record.status < 300) || record.status === 400 || record.status === 409 || record.status === 503
}

function answered(record: CallRecord): string {
  return `${nameOfCall(record.method, record.route)} answered ${String(record.status)}`
}

/** What the calls made so far prove about each permission. Proof that it is held outweighs a refusal. */
export function grantsFromCalls(calls: CallBook): Record<Permission, Held> {
  const held = {} as Record<Permission, Held>
  for (const permission of Permissions) {
    const records = Demands.filter((demand) => demand.needs === permission)
      .map((demand) => calls.get(nameOfCall(demand.method, demand.route)))
      .filter((record): record is CallRecord => record !== undefined)
    const granted = records.find(saysGranted)
    const refused = records.find(saysForbidden)

    if (granted !== undefined) {
      held[permission] = { grant: 'granted', evidence: answered(granted) }
    } else if (refused !== undefined) {
      held[permission] = { grant: 'lacking', evidence: answered(refused) }
    } else {
      const reads = Demands.some((demand) => demand.needs === permission && demand.method === 'GET')
      held[permission] = {
        grant: 'unknown',
        evidence: reads ? 'No call that needs it has been answered yet.' : 'Not known until a change is tried: no read needs it.',
      }
    }
  }

  return held
}

/** What is known of this session: from the daemon's own answer when it gives one, otherwise from the calls. */
export function viewSession(token: string, session: AccessSession | null, calls: CallBook): SessionView {
  const tokenId = tokenIdOf(token)
  if (session === null) {
    return { tokenId, name: null, holds: grantsFromCalls(calls), others: [], issuedAt: null, expiresAt: null, knownFrom: 'calls', confirmed: isConfirmed(calls) }
  }

  const source = nameOfCall('GET', Routes.session)
  const holds = {} as Record<Permission, Held>
  for (const permission of Permissions) {
    holds[permission] = { grant: session.permissions.includes(permission) ? 'granted' : 'lacking', evidence: source }
  }

  return {
    tokenId: session.tokenId ?? tokenId,
    name: session.name,
    holds,
    others: session.permissions.filter((name) => !(Permissions as readonly string[]).includes(name)),
    issuedAt: session.issuedAt,
    expiresAt: session.expiresAt,
    knownFrom: 'session',
    confirmed: true,
  }
}

/**
 * Whether the daemon has accepted the token since this page was opened: it has answered a call that needs a
 * permission with anything but "not authenticated". A token that was accepted earlier and is kept for the tab
 * is not known to be accepted now until then, and silence proves nothing.
 */
export function isConfirmed(answered: CallBook): boolean {
  const described = answered.get(nameOfCall('GET', Routes.session))
  if (described !== undefined && described.status === 200) {
    return true
  }

  return Demands.some((demand) => {
    const record = answered.get(nameOfCall(demand.method, demand.route))
    return record !== undefined && wasAnswered(record) && record.status !== 401 && record.kind !== 'Unauthenticated'
  })
}

/**
 * Whether an action is struck through: only when the session is known to lack what it needs. While that is not
 * known the action is offered, and finds out by being refused, as the daemon alone decides.
 */
export function isStruck(view: SessionView, needs: Permission): boolean {
  return view.holds[needs].grant === 'lacking'
}

/** A token's id cut short for a narrow place. The whole id is on the access page. */
export function shortId(id: string): string {
  return id.length <= 12 ? id : `${id.slice(0, 8)}…${id.slice(-4)}`
}
