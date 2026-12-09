/* eslint-disable react-refresh/only-export-components -- helpers shared by the explorer pages */
import { useSearchParams } from 'react-router'
import { Select } from '../../design/components'
import { t } from '../../i18n'

export const WINDOWS = ['15m', '1h', '6h', '24h', '7d'].map((w) => ({
  value: w,
  label: t(`dashboard.window.${w}` as 'dashboard.window.1h'),
}))

/** Explorer filters live in the URL so views can be linked and reloaded. */
export function useFilters(defaults: Record<string, string> = {}) {
  const [params, setParams] = useSearchParams()
  const get = (k: string) => params.get(k) ?? defaults[k] ?? ''
  const set = (patch: Record<string, string>) => {
    const next = new URLSearchParams(params)
    for (const [k, v] of Object.entries(patch)) {
      if (v) next.set(k, v)
      else next.delete(k)
    }
    setParams(next, { replace: true })
  }
  /** Query parameters for the API (empty values dropped). */
  const query = (keys: string[]) => Object.fromEntries(keys.map((k) => [k, get(k) || undefined]))
  return { get, set, query }
}

/** Periods only one client's history offers (the agent's LongWindows). */
const LONG_WINDOWS = ['30d', '365d', 'all'].map((w) => ({
  value: w,
  label: t(`dashboard.window.${w}` as 'dashboard.window.1h'),
}))

export function WindowSelect({
  value,
  onChange,
  long = false,
}: {
  value: string
  onChange: (v: string) => void
  /** Also offer 30 days, 12 months and everything (one client's sessions). */
  long?: boolean
}) {
  return (
    <Select
      label={t('dashboard.window')}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      options={long ? [...WINDOWS, ...LONG_WINDOWS] : WINDOWS}
    />
  )
}

const PROTO: Record<number, string> = { 1: 'icmp', 6: 'tcp', 17: 'udp', 58: 'icmp6', 132: 'sctp' }
export const protoName = (n: number) => PROTO[n] ?? String(n)

export function endpoint(addr: string, port: number) {
  if (!port) return addr
  return addr.includes(':') ? `[${addr}]:${port}` : `${addr}:${port}`
}

export function formatDateTimeMs(ms: number) {
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'short', timeStyle: 'medium' }).format(
    new Date(ms),
  )
}
