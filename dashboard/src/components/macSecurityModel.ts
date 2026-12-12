import type { MachineTamperingDto, ProtectionReadingDto, ReadingStanding } from '../api.ts'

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
