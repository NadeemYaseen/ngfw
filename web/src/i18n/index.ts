import en from './en.json'

export type MessageKey = keyof typeof en
type Params = Record<string, string | number>

const catalogs: Record<string, Record<string, string>> = { en }
let current = 'en'

export function setLocale(locale: string) {
  if (catalogs[locale]) current = locale
}

export function getLocale() {
  return current
}

/** Minimal translation helper. Falls back to English, then to the key itself. */
export function t(key: MessageKey, params?: Params): string {
  const msg = catalogs[current]?.[key] ?? en[key] ?? key
  if (!params) return msg
  return msg.replace(/\{(\w+)\}/g, (_, name: string) =>
    name in params ? String(params[name]) : `{${name}}`,
  )
}

export function formatNumber(n: number, opts?: Intl.NumberFormatOptions) {
  return new Intl.NumberFormat(current, opts).format(n)
}

export function formatBits(bps: number): string {
  const units = ['bps', 'kbps', 'Mbps', 'Gbps', 'Tbps']
  let i = 0
  let v = bps
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000
    i++
  }
  return `${formatNumber(v, { maximumFractionDigits: v < 10 ? 2 : 1 })} ${units[i]}`
}

export function formatBytes(b: number): string {
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  let v = b
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${formatNumber(v, { maximumFractionDigits: v < 10 ? 2 : 1 })} ${units[i]}`
}

export function formatTime(iso: string | number | Date): string {
  return new Intl.DateTimeFormat(current, {
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  }).format(new Date(iso))
}

/** A month and year in the current locale, in UTC (as the data is bucketed). */
export function formatMonth(ms: number): string {
  return new Intl.DateTimeFormat(current, {
    year: 'numeric',
    month: 'long',
    timeZone: 'UTC',
  }).format(ms)
}

const regionNames = new Intl.DisplayNames(['en'], { type: 'region' })

/** "United States (US)" for an ISO 3166 code; the code alone when the browser has no name. */
export function countryName(code: string): string {
  try {
    const name = regionNames.of(code)
    return name && name !== code ? `${name} (${code})` : code
  } catch {
    return code
  }
}
