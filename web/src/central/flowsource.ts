/** Form state and conversion for third-party flow sources (TEL-09, ADR-0125). */
import type { FlowSource, FlowSourceInput } from './api'

export interface SourceDraft {
  name: string
  description: string
  addresses: string
  group: string
  sampling: string
  enabled: boolean
  /** One "ifIndex = name" per line. */
  interfaces: string
}

export const emptySource: SourceDraft = {
  name: '',
  description: '',
  addresses: '',
  group: '',
  sampling: '0',
  enabled: true,
  interfaces: '',
}

export function draftOf(f: FlowSource): SourceDraft {
  return {
    name: f.name,
    description: f.description,
    addresses: f.addresses.join(', '),
    group: f.group_id ?? '',
    sampling: String(f.sampling_rate),
    enabled: f.enabled,
    interfaces: Object.entries(f.interfaces)
      .sort(([a], [b]) => Number(a) - Number(b))
      .map(([k, v]) => `${k} = ${v}`)
      .join('\n'),
  }
}

const NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$/
const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const IPV6 = /^[0-9a-fA-F:]*:[0-9a-fA-F:.]*$/

export const splitAddresses = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((a) => a.trim())
    .filter(Boolean)

/** Parses the interface lines; returns the map or the first bad line. */
export function parseInterfaces(s: string): { map: Record<string, string>; bad?: string } {
  const map: Record<string, string> = {}
  for (const raw of s.split('\n')) {
    const line = raw.trim()
    if (!line) continue
    const m = /^(\d{1,10})\s*[=:]\s*(.{1,64})$/.exec(line)
    if (!m || Number(m[1]) > 4294967295) return { map, bad: line }
    map[String(Number(m[1]))] = m[2].trim()
  }
  return { map }
}

/** Field errors as the server would report them. */
export function sourceErrors(d: SourceDraft): Partial<Record<keyof SourceDraft, string>> {
  const e: Partial<Record<keyof SourceDraft, string>> = {}
  if (!NAME.test(d.name)) e.name = 'Letters, digits, . _ - (up to 63)'
  const addrs = splitAddresses(d.addresses)
  if (addrs.length === 0 || addrs.length > 16) e.addresses = '1 to 16 addresses'
  else if (addrs.some((a) => !IPV4.test(a) && !IPV6.test(a)))
    e.addresses = 'IP addresses, separated by commas'
  if (!/^\d+$/.test(d.sampling) || +d.sampling > 1000000) e.sampling = '0 to 1000000'
  const bad = parseInterfaces(d.interfaces).bad
  if (bad) e.interfaces = `Not "index = name": ${bad}`
  return e
}

export function sourceInput(d: SourceDraft): FlowSourceInput {
  return {
    name: d.name.trim(),
    description: d.description.trim(),
    addresses: splitAddresses(d.addresses),
    group_id: d.group || null,
    sampling_rate: Number(d.sampling),
    enabled: d.enabled,
    interfaces: parseInterfaces(d.interfaces).map,
  }
}

export const FLOW_TYPES: Record<string, string> = {
  netflow5: 'NetFlow v5',
  netflow9: 'NetFlow v9',
  ipfix: 'IPFIX',
  sflow5: 'sFlow',
}

export const PROTOCOLS: Record<number, string> = { 1: 'ICMP', 6: 'TCP', 17: 'UDP', 58: 'ICMPv6' }
