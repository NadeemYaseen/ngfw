/**
 * Form state and conversion for telemetry_query (ADR-0117) and telemetry_anomaly (ADR-0123)
 * alert rules.
 */

export const QUERY_METRICS = [
  'bytes',
  'bytes_down',
  'bytes_up',
  'connections',
  'blocked',
  'clients',
  'ids_alerts',
] as const
export type QueryMetric = (typeof QUERY_METRICS)[number]
export const UNITS = ['bytes', 'KB', 'MB', 'GB', 'TB'] as const

export interface QueryDraft {
  metric: QueryMetric
  op: 'above' | 'below'
  threshold: string
  unit: (typeof UNITS)[number]
  per: 'device' | 'client' | 'fleet'
  window: string
  app: string
  category: string
  zone: string
  client: string
  port: string
  site: string
  severity: string
  /** telemetry_anomaly only: the baseline. */
  season: 'weekly' | 'daily'
  periods: string
  sensitivity: string
}

export const emptyQuery: QueryDraft = {
  metric: 'bytes_down',
  op: 'above',
  threshold: '1',
  unit: 'GB',
  per: 'device',
  window: '60',
  app: '',
  category: '',
  zone: '',
  client: '',
  port: '',
  site: '',
  severity: '4',
  season: 'weekly',
  periods: '4',
  sensitivity: '3',
}

/** A new anomaly rule's draft: a shorter window and no floor. */
export const emptyAnomaly: QueryDraft = { ...emptyQuery, threshold: '0', unit: 'MB', window: '15' }

/** Bounds of the baseline periods per season (ADR-0123). */
export const PERIODS = { weekly: [2, 4], daily: [3, 28] } as const

export const isBytes = (m: QueryMetric) => m.startsWith('bytes')

const NAME = /^[A-Za-z0-9_.+ -]{1,64}$/
const SITE = /^(\*\.)?[A-Za-z0-9][A-Za-z0-9.-]{0,252}$/
const ADDR = /^(\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?|[0-9a-fA-F:]*:[0-9a-fA-F:.]*(\/\d{1,3})?)$/

/** Field errors as the server would report them (ADR-0117). */
export function queryErrors(
  d: QueryDraft,
  anomaly = false,
): Partial<Record<keyof QueryDraft, string>> {
  const e: Partial<Record<keyof QueryDraft, string>> = {}
  const thr = Number(d.threshold)
  if (d.threshold === '' || !Number.isFinite(thr) || thr < 0) e.threshold = '0 or more'
  const [wlo, whi] = anomaly ? [5, 360] : [1, 1440]
  if (!/^\d+$/.test(d.window) || +d.window < wlo || +d.window > whi) e.window = `${wlo} to ${whi}`
  if (anomaly) {
    const [lo, hi] = PERIODS[d.season]
    if (!/^\d+$/.test(d.periods) || +d.periods < lo || +d.periods > hi) e.periods = `${lo} to ${hi}`
    const s = Number(d.sensitivity)
    if (d.sensitivity === '' || !(s >= 1.5 && s <= 10)) e.sensitivity = '1.5 to 10'
  }
  for (const k of ['app', 'category', 'zone'] as const)
    if (d[k] && !NAME.test(d[k])) e[k] = 'Letters, digits, spaces or . _ + -'
  if (d.client && !ADDR.test(d.client)) e.client = 'An address or network'
  if (d.port && (!/^\d+$/.test(d.port) || +d.port < 1 || +d.port > 65535)) e.port = '1 to 65535'
  if (d.site && (!SITE.test(d.site) || d.site.includes('..'))) e.site = 'A host or domain name'
  return e
}

const POW: Record<QueryDraft['unit'], number> = { bytes: 0, KB: 1, MB: 2, GB: 3, TB: 4 }

/** The rule params for a draft. */
export function queryParams(d: QueryDraft, anomaly = false): Record<string, unknown> {
  const ids = d.metric === 'ids_alerts'
  const threshold = Number(d.threshold) * (isBytes(d.metric) ? 1024 ** POW[d.unit] : 1)
  const q: Record<string, unknown> = { metric: d.metric, op: d.op, threshold, per: d.per }
  const opt = (k: string, v: string) => {
    if (v.trim()) q[k] = v.trim()
  }
  if (!ids) opt('app', d.app)
  opt('category', d.category)
  opt('zone', d.zone)
  opt('client', d.client)
  if (!ids) {
    opt('site', d.site)
    if (d.port) q.port = Number(d.port)
  } else if (d.severity !== '4') q.severity = Number(d.severity)
  if (anomaly)
    return {
      query: q,
      baseline: {
        season: d.season,
        periods: Number(d.periods),
        sensitivity: Number(d.sensitivity),
      },
      window_minutes: Number(d.window),
    }
  return { query: q, window_minutes: Number(d.window) }
}
