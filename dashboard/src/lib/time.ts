export function formatUtc(value: string | null | undefined): string {
  if (!value || !Number.isFinite(Date.parse(value))) return '—'
  return new Date(value).toISOString().replace('T', ' ').replace(/(\.000)?Z$/, ' UTC')
}

export function relativeAge(value: string | null | undefined, now = Date.now()): string {
  const delta = value ? now - Date.parse(value) : NaN
  if (!Number.isFinite(delta)) return '—'
  const seconds = Math.floor(Math.abs(delta) / 1000)
  const age = seconds < 60 ? String(seconds) + 's' : seconds < 3600 ? String(Math.floor(seconds / 60)) + 'm'
    : seconds < 86400 ? String(Math.floor(seconds / 3600)) + 'h' : String(Math.floor(seconds / 86400)) + 'd'
  return delta < 0 ? 'in ' + age : age + ' ago'
}
