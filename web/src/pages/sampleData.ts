// Deterministic sample data for the dashboard until live telemetry (TEL-03, UI-05) exists.
// Deterministic so unit tests and visual reviews are reproducible.

export const SAMPLE_NOW = Date.UTC(2026, 10, 14, 12, 0, 0)

function wave(i: number, base: number, amp: number, period: number, phase = 0): number {
  return Math.round(base + amp * Math.sin((i / period) * 2 * Math.PI + phase))
}

export function throughputSeries(points = 60) {
  const step = 60_000
  const start = SAMPLE_NOW - points * step
  const zones = [
    { name: 'lan → wan', base: 3.1e9, amp: 0.9e9, period: 20, phase: 0 },
    { name: 'wan → lan', base: 6.4e9, amp: 1.6e9, period: 24, phase: 1 },
    { name: 'dmz', base: 0.8e9, amp: 0.3e9, period: 15, phase: 2 },
  ]
  return zones.map((z) => ({
    name: z.name,
    points: Array.from({ length: points }, (_, i): [number, number] => [
      start + i * step,
      Math.max(0, wave(i, z.base, z.amp, z.period, z.phase)),
    ]),
  }))
}

export const topApps = [
  { label: 'HTTPS (generic)', value: 2.9e12 },
  { label: 'YouTube', value: 1.7e12 },
  { label: 'Microsoft 365', value: 1.1e12 },
  { label: 'Zoom', value: 0.62e12 },
  { label: 'Windows Update', value: 0.55e12 },
  { label: 'Spotify', value: 0.31e12 },
  { label: 'SSH', value: 0.12e12 },
  { label: 'DNS', value: 0.03e12 },
]

export const topClients = [
  { label: '10.10.4.23 (eng-ws-17)', value: 0.81e12 },
  { label: '10.10.4.51 (eng-ws-42)', value: 0.66e12 },
  { label: '10.10.8.10 (nas-01)', value: 0.59e12 },
  { label: '10.10.2.7 (meeting-room-b)', value: 0.41e12 },
  { label: '10.10.4.9 (eng-ws-03)', value: 0.33e12 },
  { label: '10.10.6.120 (guest)', value: 0.2e12 },
]

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export interface SampleAlert {
  id: string
  ts: number
  severity: Severity
  signature: string
  src: string
  dst: string
  action: 'alert' | 'drop'
}

export const recentAlerts: SampleAlert[] = [
  {
    id: 'a1',
    ts: SAMPLE_NOW - 2 * 60_000,
    severity: 'high',
    signature: 'ET MALWARE Win32/Emotet CnC Beacon',
    src: '10.10.4.51:49822',
    dst: '185.220.101.4:443',
    action: 'drop',
  },
  {
    id: 'a2',
    ts: SAMPLE_NOW - 9 * 60_000,
    severity: 'medium',
    signature: 'ET SCAN Nmap Scripting Engine User-Agent',
    src: '10.10.6.120:51002',
    dst: '10.10.8.10:80',
    action: 'alert',
  },
  {
    id: 'a3',
    ts: SAMPLE_NOW - 17 * 60_000,
    severity: 'low',
    signature: 'ET POLICY DNS Query to .onion proxy domain',
    src: '10.10.2.7:5353',
    dst: '10.10.0.1:53',
    action: 'alert',
  },
  {
    id: 'a4',
    ts: SAMPLE_NOW - 41 * 60_000,
    severity: 'critical',
    signature: 'ET EXPLOIT Possible CVE-2026-1142 Exploit Attempt',
    src: '203.0.113.77:40112',
    dst: '198.51.100.12:443',
    action: 'drop',
  },
  {
    id: 'a5',
    ts: SAMPLE_NOW - 55 * 60_000,
    severity: 'info',
    signature: 'SURICATA STREAM excessive retransmissions',
    src: '10.10.4.23:60211',
    dst: '142.250.74.206:443',
    action: 'alert',
  },
]
