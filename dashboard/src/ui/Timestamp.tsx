import { useSession } from '../frame/SessionContext.tsx'
import { formatTimestamp, timestampUtcTooltip } from '../lib/time.ts'

export function Timestamp({ value }: { value: string | null | undefined }) {
  const { preferences, systemTimeZone } = useSession()
  if (!value || !Number.isFinite(Date.parse(value))) return '—'
  const iso = new Date(value).toISOString()
  const title = timestampUtcTooltip(value, preferences.timeZone, systemTimeZone)
  return <time dateTime={iso} {...(title ? { title } : {})}>{formatTimestamp(value, preferences.timeZone, systemTimeZone)}</time>
}
