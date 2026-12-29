import { useQuery } from '@tanstack/react-query'
import { api, attachmentName, request, saveBlob } from './client'

/** One captured session (GET /api/v1/captures, ADR-0060). */
export interface CapturedSession {
  /** Decimal: ids exceed 2^53. */
  session_id: string
  profile: string
  profile_index: number
  trigger: 'policy' | 'alert' | string
  first: string
  last: string
  packets: number
  bytes: number
  stored: number
  proto: number
  /** Initiator, address:port (address only for ICMP). */
  src: string
  dst: string
  segments: number
}

/** GET /api/v1/captures/status. */
export interface CaptureStatus {
  dataplane?: {
    available: boolean
    enabled: boolean
    ring_mb: number
    window_mb: number
    records: number
    dropped: number
    alerts: number
    window_packets: number
  } | null
  writer?: {
    updated: string
    attached: boolean
    packets: number
    over_budget: number
    ring_dropped: number
    segments: number
    disk_bytes: number
    disk_limit: number
    today_mb?: Record<string, number>
    error?: string
  } | null
  writer_stale: boolean
  alerts?: { alerts: number; captured: number; not_found: number; no_profile: number }
}

export interface CaptureFilter {
  addr?: string
  /** With addr: the other endpoint (either direction): one connection. */
  peer?: string
  port?: number
  proto?: 'tcp' | 'udp' | 'icmp' | 'icmp6'
  since?: string
  until?: string
  limit?: number
}

function qs(f: CaptureFilter): string {
  const p = new URLSearchParams()
  if (f.addr) p.set('addr', f.addr)
  if (f.peer) p.set('peer', f.peer)
  if (f.port) p.set('port', String(f.port))
  if (f.proto) p.set('proto', f.proto)
  if (f.since) p.set('since', f.since)
  if (f.until) p.set('until', f.until)
  if (f.limit) p.set('limit', String(f.limit))
  const s = p.toString()
  return s ? `?${s}` : ''
}

export function useCaptures(f: CaptureFilter, enabled = true) {
  return useQuery({
    queryKey: ['captures', f],
    queryFn: () => api<{ sessions: CapturedSession[] }>(`/api/v1/captures${qs(f)}`),
    enabled,
    retry: false,
    refetchInterval: 15_000,
  })
}

export function useCaptureStatus(enabled = true) {
  return useQuery({
    queryKey: ['captures', 'status'],
    queryFn: () => api<CaptureStatus>('/api/v1/captures/status'),
    enabled,
    retry: false,
    refetchInterval: 15_000,
  })
}

/** The captured sessions of one connection (a Zeek record's, IDS-10), around its time. */
export function findConnectionCaptures(c: {
  src: string
  dst: string
  dst_port: number
  proto?: string
  ts: number
  durationSec?: number
}): Promise<{ sessions: CapturedSession[] }> {
  const proto = ['tcp', 'udp', 'icmp', 'icmp6'].includes(c.proto ?? '')
    ? (c.proto as CaptureFilter['proto'])
    : undefined
  const margin = 60_000
  return api<{ sessions: CapturedSession[] }>(
    `/api/v1/captures${qs({
      addr: c.src,
      peer: c.dst,
      port: c.dst_port || undefined,
      proto,
      since: new Date(c.ts - margin).toISOString(),
      until: new Date(c.ts + (c.durationSec ?? 0) * 1000 + margin).toISOString(),
      limit: 10,
    })}`,
  )
}

/** Downloads a session's packets as a pcap file. */
export async function downloadCapture(sessionId: string): Promise<number> {
  const res = await request(`/api/v1/captures/${encodeURIComponent(sessionId)}.pcap`)
  const blob = await res.blob()
  saveBlob(blob, attachmentName(res, `session-${sessionId}.pcap`))
  return blob.size
}

const PROTOS: Record<string, number> = { TCP: 6, UDP: 17, ICMP: 1 }

/** The captured session of an alert's flow (either direction), if any. */
export function matchAlert(
  sessions: CapturedSession[],
  a: { proto: string; src: string; src_port: number; dst: string; dst_port: number },
): CapturedSession | undefined {
  const proto = PROTOS[a.proto.toUpperCase()]
  const ports = proto === 6 || proto === 17
  const ep = (addr: string, port: number) => (ports ? `${addr}:${port}` : addr)
  const x = ep(a.src, a.src_port)
  const y = ep(a.dst, a.dst_port)
  return sessions.find(
    (s) => s.proto === proto && ((s.src === x && s.dst === y) || (s.src === y && s.dst === x)),
  )
}
