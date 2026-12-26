/** HA pair settings and status (AGT-10, DP-09, ADR-0122): types and pure helpers. */

/** The `ha` section of the appliance document. */
export interface HAConfig {
  mode?: 'standalone' | 'active-passive'
  role?: 'primary' | 'secondary'
  peer_addr?: string
  pair_key?: string
  vrrp?: VRRPGroup[]
}

export interface VRRPGroup {
  interface: string
  vrid: number
  priority?: number
  vips: string[]
  preempt?: boolean
  advertisement_ms?: number
  track?: Array<{ interface: string; decrement?: number }>
  peers?: string[]
}

/** GET /api/v1/ha. */
export interface HAStatus {
  mode: 'standalone' | 'active-passive'
  role?: 'primary' | 'secondary'
  peer?: string
  state: 'standalone' | 'active' | 'standby' | 'partial' | 'unknown'
  since: string
  error?: string
  groups: Array<{
    interface: string
    vrid: number
    ipv6: boolean
    state: 'init' | 'backup' | 'master' | 'interface-down'
    priority: number
    adjusted_priority: number
    addresses: string[]
    peers?: string[]
    tracked?: string[]
  }>
  sync?: {
    role?: string
    listening?: string
    last_push?: string
    last_ack?: string
    in_sync: boolean
    peer_version?: number
    last_received?: string
    last_applied_version?: number
    error?: string
  }
  /** Connection (session) sync, gfw v2 (AGT-11). */
  sessions?: {
    known: number
    sent: number
    last_full?: string
    /** Just started: not taking its groups back until it has the peer's connections (ADR-0147). */
    preempt_hold?: boolean
    received: number
    imported: number
    refreshed: number
    refused: number
    last_received?: string
    error?: string
    /** NAT sessions synced with the connections (ADR-0146). */
    nat?: {
      known: number
      sent: number
      received: number
      imported: number
      refreshed: number
      refused: number
      error?: string
    }
  }
}

/** A group as edited: lists as text. */
export interface GroupDraft {
  interface: string
  vrid: string
  priority: string
  vips: string
  preempt: boolean
  advertisementMs: string
  track: string // "eth2, eth3:100"
  peers: string
}

export interface HADraft {
  enabled: boolean
  role: 'primary' | 'secondary'
  peerAddr: string
  pairKeyRef?: string
  pairKey: string
  groups: GroupDraft[]
}

export const DEFAULT_PRIORITY = 200
export const DEFAULT_ADVERT_MS = 1000
export const DEFAULT_DECREMENT = 150

const split = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean)

export function emptyGroup(vrid: number): GroupDraft {
  return {
    interface: '',
    vrid: String(vrid),
    priority: '',
    vips: '',
    preempt: true,
    advertisementMs: '',
    track: '',
    peers: '',
  }
}

export function toDraft(ha: HAConfig | undefined): HADraft {
  return {
    enabled: ha?.mode === 'active-passive',
    role: ha?.role ?? 'primary',
    peerAddr: ha?.peer_addr ?? '',
    pairKeyRef: ha?.pair_key,
    pairKey: '',
    groups: (ha?.vrrp ?? []).map((g) => ({
      interface: g.interface,
      vrid: String(g.vrid),
      priority: g.priority ? String(g.priority) : '',
      vips: g.vips.join(', '),
      preempt: g.preempt ?? true,
      advertisementMs: g.advertisement_ms ? String(g.advertisement_ms) : '',
      track: (g.track ?? [])
        .map((x) => (x.decrement ? `${x.interface}:${x.decrement}` : x.interface))
        .join(', '),
      peers: (g.peers ?? []).join(', '),
    })),
  }
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/
const isAddr = (s: string) => IPV4.test(s) || (s.includes(':') && /^[0-9a-fA-F:.]+$/.test(s))
const isCIDR = (s: string) => {
  const [a, b, extra] = s.split('/')
  if (extra !== undefined || !a || !b || !/^\d+$/.test(b)) return false
  return isAddr(a) && Number(b) <= (a.includes(':') ? 128 : 32)
}
const family = (s: string) => (s.includes(':') ? 6 : 4)

/** Field problems by key: "peer", "key", "g<i>.<field>"; empty when the draft can be saved. */
export function haErrors(d: HADraft, interfaces: string[]): Record<string, string> {
  const e: Record<string, string> = {}
  if (!d.enabled) return e
  if (!isAddr(d.peerAddr.trim())) e.peer = 'peer'
  if (!d.pairKeyRef && !d.pairKey) e.key = 'keyRequired'
  if (d.pairKey && d.pairKey.length < 16) e.key = 'keyShort'
  if (d.groups.length === 0) e.groups = 'groupsRequired'
  const seen = new Set<string>()
  d.groups.forEach((g, i) => {
    const p = `g${i}.`
    if (!interfaces.includes(g.interface)) e[p + 'interface'] = 'interface'
    const vrid = Number(g.vrid)
    if (!Number.isInteger(vrid) || vrid < 1 || vrid > 255) e[p + 'vrid'] = 'vrid'
    else if (seen.has(`${g.interface}/${vrid}`)) e[p + 'vrid'] = 'vridDuplicate'
    seen.add(`${g.interface}/${vrid}`)
    if (g.priority) {
      const n = Number(g.priority)
      if (!Number.isInteger(n) || n < 2 || n > 254) e[p + 'priority'] = 'priority'
    }
    const vips = split(g.vips)
    if (vips.length === 0 || !vips.every(isCIDR)) e[p + 'vips'] = 'vips'
    else if (new Set(vips.map(family)).size > 1) e[p + 'vips'] = 'vipFamily'
    if (g.advertisementMs) {
      const n = Number(g.advertisementMs)
      if (!Number.isInteger(n) || n < 100 || n > 40950 || n % 10 !== 0) e[p + 'advert'] = 'advert'
    }
    for (const tr of split(g.track)) {
      const [name, dec] = tr.split(':')
      if (!interfaces.includes(name) || name === g.interface) e[p + 'track'] = 'track'
      if (dec !== undefined && !(Number(dec) >= 1 && Number(dec) <= 254)) e[p + 'track'] = 'track'
    }
    if (!split(g.peers).every(isAddr)) e[p + 'peers'] = 'peers'
  })
  return e
}

/** The `ha` section for a draft whose pair key is stored under pairKeyRef. */
export function fromDraft(d: HADraft, pairKeyRef: string): HAConfig {
  if (!d.enabled) return { mode: 'standalone' }
  return {
    mode: 'active-passive',
    role: d.role,
    peer_addr: d.peerAddr.trim(),
    pair_key: pairKeyRef,
    vrrp: d.groups.map((g) => {
      const out: VRRPGroup = { interface: g.interface, vrid: Number(g.vrid), vips: split(g.vips) }
      if (g.priority) out.priority = Number(g.priority)
      if (!g.preempt) out.preempt = false
      if (g.advertisementMs) out.advertisement_ms = Number(g.advertisementMs)
      const track = split(g.track).map((tr) => {
        const [name, dec] = tr.split(':')
        return dec ? { interface: name, decrement: Number(dec) } : { interface: name }
      })
      if (track.length) out.track = track
      const peers = split(g.peers)
      if (peers.length) out.peers = peers
      return out
    }),
  }
}

/** The priority this node runs a group at (the secondary 100 lower, at least 1). */
export function runPriority(g: GroupDraft, role: 'primary' | 'secondary'): number {
  const p = Number(g.priority) || DEFAULT_PRIORITY
  return role === 'secondary' ? Math.max(1, p - 100) : p
}

export type Tone = 'success' | 'warning' | 'danger' | 'info' | 'neutral'

export function stateTone(s: HAStatus['state']): Tone {
  switch (s) {
    case 'active':
      return 'success'
    case 'standby':
      return 'info'
    case 'partial':
      return 'warning'
    case 'unknown':
      return 'danger'
  }
  return 'neutral'
}

export function groupTone(s: HAStatus['groups'][number]['state']): Tone {
  return s === 'master' ? 'success' : s === 'backup' ? 'info' : 'warning'
}
