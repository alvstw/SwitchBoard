export const LOCAL_TIME_ZONE = 'Local'
export const UTC_TIME_ZONE = 'UTC'

const maxCachedFormatters = 16
const dateTimeFormatters = new Map<string, Intl.DateTimeFormat>()
const offsetFormatters = new Map<string, Intl.DateTimeFormat>()

const fallbackTimeZones = [
  'Africa/Johannesburg', 'America/Chicago', 'America/Denver', 'America/Los_Angeles', 'America/New_York',
  'America/Sao_Paulo', 'America/Toronto', 'Asia/Bangkok', 'Asia/Dubai', 'Asia/Hong_Kong', 'Asia/Kolkata',
  'Asia/Seoul', 'Asia/Shanghai', 'Asia/Singapore', 'Asia/Taipei', 'Asia/Tokyo', 'Australia/Sydney',
  'Europe/Amsterdam', 'Europe/Berlin', 'Europe/London', 'Europe/Paris', 'Europe/Zurich', 'Pacific/Auckland',
]

function getCachedFormatter(
  cache: Map<string, Intl.DateTimeFormat>,
  timeZone: string,
  options: Intl.DateTimeFormatOptions,
): Intl.DateTimeFormat {
  const existing = cache.get(timeZone)
  if (existing) return existing
  const formatter = new Intl.DateTimeFormat('en-CA', { ...options, timeZone })
  if (cache.size >= maxCachedFormatters) {
    const oldest = cache.keys().next().value
    if (oldest !== undefined) cache.delete(oldest)
  }
  cache.set(timeZone, formatter)
  return formatter
}

function normalizeOffset(raw: string): string {
  const ascii = raw.replace('\u2212', '-').replace(/^GMT/, 'UTC')
  if (ascii === 'UTC' || ascii === '') return 'UTC+00:00'
  const match = /^UTC([+-])(\d{1,2})(?::(\d{2}))?$/.exec(ascii)
  if (!match) return ascii
  const sign = match[1] ?? '+'
  const hours = (match[2] ?? '0').padStart(2, '0')
  const minutes = (match[3] ?? '00').padStart(2, '0')
  return 'UTC' + sign + hours + ':' + minutes
}

export function formatUtc(value: string | null | undefined): string {
  if (!value || !Number.isFinite(Date.parse(value))) return '—'
  return new Date(value).toISOString().replace('T', ' ').replace(/(\.000)?Z$/, ' UTC')
}

export function resolveSystemTimeZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || UTC_TIME_ZONE
  } catch {
    return UTC_TIME_ZONE
  }
}

export function effectiveTimeZone(preference: string, systemTimeZone = resolveSystemTimeZone()): string {
  return preference === LOCAL_TIME_ZONE ? systemTimeZone : preference
}

export function formatZoneOffset(timeZone: string, at: Date = new Date()): string {
  const resolved = effectiveTimeZone(timeZone)
  if (resolved === UTC_TIME_ZONE) return UTC_TIME_ZONE
  try {
    const formatter = getCachedFormatter(offsetFormatters, resolved, { timeZoneName: 'shortOffset' })
    const name = formatter.formatToParts(at).find(part => part.type === 'timeZoneName')?.value ?? ''
    return normalizeOffset(name)
  } catch {
    return UTC_TIME_ZONE
  }
}

export function formatTimestamp(
  value: string | null | undefined,
  timeZone: string = LOCAL_TIME_ZONE,
  systemTimeZone: string = resolveSystemTimeZone(),
): string {
  if (!value || !Number.isFinite(Date.parse(value))) return '—'
  const resolved = effectiveTimeZone(timeZone, systemTimeZone)
  if (resolved === UTC_TIME_ZONE) return formatUtc(value)
  try {
    const formatter = getCachedFormatter(dateTimeFormatters, resolved, {
      year: 'numeric', month: '2-digit', day: '2-digit',
      hour: '2-digit', minute: '2-digit', second: '2-digit',
      hourCycle: 'h23', timeZoneName: 'shortOffset',
    })
    const parts = formatter.formatToParts(new Date(value))
    const part = (type: Intl.DateTimeFormatPartTypes) => parts.find(item => item.type === type)?.value ?? ''
    const hour = part('hour') === '24' ? '00' : part('hour')
    return part('year') + '-' + part('month') + '-' + part('day') + ' '
      + hour + ':' + part('minute') + ':' + part('second') + ' '
      + normalizeOffset(part('timeZoneName'))
  } catch {
    return formatUtc(value)
  }
}

export function timestampUtcTooltip(
  value: string | null | undefined,
  timeZone: string = LOCAL_TIME_ZONE,
  systemTimeZone: string = resolveSystemTimeZone(),
): string | undefined {
  if (!value || !Number.isFinite(Date.parse(value))) return undefined
  const resolved = effectiveTimeZone(timeZone, systemTimeZone)
  if (resolved === UTC_TIME_ZONE) return undefined
  return formatUtc(value) + ' · ' + resolved
}

export function listSupportedTimeZones(): string[] {
  try {
    if (typeof Intl.supportedValuesOf === 'function') {
      return Intl.supportedValuesOf('timeZone').filter(z => z !== LOCAL_TIME_ZONE && z !== UTC_TIME_ZONE).sort()
    }
  } catch {
    // Fall back to curated IANA list when supportedValuesOf is unavailable.
  }
  return [...fallbackTimeZones]
}

export function relativeAge(value: string | null | undefined, now = Date.now()): string {
  const delta = value ? now - Date.parse(value) : NaN
  if (!Number.isFinite(delta)) return '—'
  const seconds = Math.floor(Math.abs(delta) / 1000)
  const age = seconds < 60 ? String(seconds) + 's' : seconds < 3600 ? String(Math.floor(seconds / 60)) + 'm'
    : seconds < 86400 ? String(Math.floor(seconds / 3600)) + 'h' : String(Math.floor(seconds / 86400)) + 'd'
  return delta < 0 ? 'in ' + age : age + ' ago'
}
