import type {
  MachineTamperingDto, MemberChangeDto, MemberChangeKind, ProtectionReadingDto, ReadingStanding,
  WatchedMemberDto, WatchedSetComparisonDto, WatchedSetMembersDto,
} from '../api.ts'

export const standings = ['Exposed', 'NotRead', 'Unverified', 'Protected', 'NotJudged'] as const
const priority: Record<ReadingStanding, number> = {
  Exposed: 0, Unverified: 1, NotRead: 2, NotJudged: 3, Protected: 4,
}

export function postureSummary<T extends Pick<ProtectionReadingDto, 'standing' | 'name'>>(readings: readonly T[]) {
  const counts: Record<ReadingStanding, number> = { Exposed: 0, NotRead: 0, Unverified: 0, Protected: 0, NotJudged: 0 }
  for (const reading of readings) counts[reading.standing]++
  const ordered = readings.toSorted((a, b) =>
    priority[a.standing] - priority[b.standing] || a.name.localeCompare(b.name, 'en'))

  // The ring and tile bars use a normalized SVG path length of 100.
  let start = 0
  const segments = standings.map(standing => {
    const count = counts[standing]
    const share = readings.length ? count * 100 / readings.length : 0
    const arc = share === 100 ? share : Math.max(0, share - 0.75)
    const offset = start ? -100 * start / readings.length : 0
    start += count
    return { standing, count, share, dashArray: String(arc) + ' ' + String(100 - arc), offset }
  })
  return { ordered, counts, segments }
}

export function readingValue(reading: Pick<ProtectionReadingDto, 'state' | 'version' | 'notReadBecause' | 'members' | 'memberCount'>,
  showNames: boolean) {
  switch (reading.state) {
    case 'Members':
      if (showNames && reading.members?.length) return reading.members.join(', ')
      return reading.memberCount === null ? 'Count unavailable' : String(reading.memberCount) + (reading.memberCount === 1 ? ' member' : ' members')
    case 'NotRead': return reading.notReadBecause ? 'Not read · ' + reading.notReadBecause : 'Not read'
    case 'Version': return reading.version ?? 'Version unavailable'
    case 'On': case 'Off': return reading.state
  }
}

export function approvalCommand({ sets, observedInventoryDigest }: Pick<MachineTamperingDto, 'sets' | 'observedInventoryDigest'>) {
  // SECURITY INVARIANT: INV-ROOT-ANCHORS. Only a reviewed SHA-256 can appear in the local approval command.
  if (!sets.some(item => item.state === 'NotApproved' || item.state === 'Changed')
    || typeof observedInventoryDigest !== 'string' || !/^[a-fA-F0-9]{64}$/.test(observedInventoryDigest)) return null
  return 'switchboard machine tampering approve --seen-digest ' + observedInventoryDigest
}

export function filterWatchedMembers(members: readonly WatchedMemberDto[], query: string): readonly WatchedMemberDto[] {
  const search = query.trim().toLowerCase()
  if (!search) return members
  return members.filter(member =>
    [member.identity, member.detail ?? '', member.fingerprint].some(value => value.toLowerCase().includes(search)))
}

export function mergeWatchedSetMembersPage(
  current: WatchedSetMembersDto | null,
  next: WatchedSetMembersDto,
): WatchedSetMembersDto {
  if (!current || current.set !== next.set || current.observedInventoryDigest !== next.observedInventoryDigest) {
    return next
  }
  const seen = new Set(current.members.map(member => member.identity))
  const appended = next.members.filter(member => !seen.has(member.identity))
  const members = [...current.members, ...appended]
  return {
    ...next,
    returnedMemberCount: members.length,
    members,
  }
}

export function describeWatchedSetChangeColumn(item: Pick<WatchedSetComparisonDto, 'state' | 'changes'>): string {
  switch (item.state) {
    case 'NotApproved': return 'No baseline'
    case 'NotRead': return 'Not compared'
    case 'AsApproved':
    case 'Changed':
    case 'Unverified':
      return String(item.changes.length) + (item.changes.length === 1 ? ' change' : ' changes')
    default: {
      const exhaustive: never = item.state
      return exhaustive
    }
  }
}

export function changeMapForSet(changes: readonly MemberChangeDto[]): ReadonlyMap<string, MemberChangeKind> {
  const map = new Map<string, MemberChangeKind>()
  for (const change of changes) map.set(change.identity, change.kind)
  return map
}
