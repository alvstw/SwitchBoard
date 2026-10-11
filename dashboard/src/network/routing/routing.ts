// Proxy groups as the daemon lists them. A member is a name and nothing more today: whether it is an exit, a
// group, the engine's own direct connection, or its way of refusing is told here only where the name itself
// settles it. DIRECT and REJECT are selections and never exits.

import type { ProxyGroup, ProxyGroupKind, RoutingMode } from '../../api.ts'

const KindMeanings: Record<ProxyGroupKind, string> = {
  Unknown: 'The engine reported a kind SwitchBoard does not model yet.',
  Selector: 'The operator chooses the member.',
  Fallback: 'The engine uses the first healthy member in order.',
  UrlTest: 'The engine uses the member with the lowest measured delay.',
  LoadBalance: 'The engine spreads connections across members.',
  Relay: 'Traffic is chained through every member.',
}

const ModeMeanings: Record<RoutingMode, string> = {
  Unknown: 'The engine reported a mode SwitchBoard does not model yet.',
  Rule: 'Each connection is matched against the rule list.',
  Global: 'Every connection uses the global group’s selection.',
  Direct: 'Every connection leaves directly.',
}

const NotKnown = 'The dashboard does not know this name. It is shown as the daemon gave it.'

export function meaningOfKind(kind: ProxyGroupKind): string {
  return Object.hasOwn(KindMeanings, kind) ? KindMeanings[kind] : NotKnown
}

export function meaningOfRoutingMode(mode: RoutingMode): string {
  return Object.hasOwn(ModeMeanings, mode) ? ModeMeanings[mode] : NotKnown
}

export type MemberNote = 'proxy group' | 'direct' | 'refuses' | null

const MemberMeanings: Record<Exclude<MemberNote, null>, string> = {
  'proxy group': 'Another proxy group: traffic goes on to that group’s own selection.',
  direct: 'The engine’s own direct connection. It is a selection, not an exit.',
  refuses: 'The engine’s way of refusing a connection. It is a selection, not an exit.',
}

/**
 * What a member is, where its name settles that: another group, the engine's direct connection, or its way of
 * refusing. Anything else is a proxy the daemon does not describe yet, and is not called an exit on a guess.
 */
export function noteOfMember(member: string, groups: readonly ProxyGroup[]): MemberNote {
  if (groups.some((group) => group.name === member)) {
    return 'proxy group'
  }

  if (member === 'DIRECT') {
    return 'direct'
  }

  return member === 'REJECT' ? 'refuses' : null
}

export function meaningOfMember(note: Exclude<MemberNote, null>): string {
  return MemberMeanings[note]
}

/**
 * Where a group ends now: its selection, and when that is a group, that group's selection, and so on. A group
 * that selects nothing, or a chain that comes back to itself, ends the list where it stops.
 */
export function chainOf(group: ProxyGroup, groups: readonly ProxyGroup[]): string[] {
  const chain: string[] = []
  const seen = new Set([group.name])
  let selected = group.selected
  while (selected !== null && !seen.has(selected)) {
    chain.push(selected)
    seen.add(selected)
    selected = groups.find((candidate) => candidate.name === selected)?.selected ?? null
  }

  return chain
}

/** A group's selection as one line: "Auto → tokyo-01", or that it has none. */
export function describeSelection(group: ProxyGroup, groups: readonly ProxyGroup[]): string {
  const chain = chainOf(group, groups)
  return chain.length === 0 ? 'none' : chain.join(' → ')
}

/** Why a member of this group cannot be selected by hand, or null when one can. */
export function whyNotSelectable(group: ProxyGroup): string | null {
  return group.acceptsManualSelection ? null : `The engine chooses in this group (${group.kind}). It takes no selection.`
}

/** The group a page opens on: the first that selects nothing, and otherwise the first there is. */
export function mostTellingGroup(groups: readonly ProxyGroup[]): string | null {
  return (groups.find((group) => group.selected === null) ?? groups[0])?.name ?? null
}

/** The body of the call that changes a selection, exactly as it is sent. */
export function selectionBody(proxy: string): string {
  return JSON.stringify({ proxy })
}
