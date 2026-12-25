/** TypeScript view of pkg/policy (FW-01) as embedded at /policy in the appliance document. */

export type Action = 'allow' | 'deny' | 'reject'
export type LogMode = 'none' | 'start' | 'end' | 'both'

export interface Zone {
  name: string
  description?: string
  interfaces?: string[]
  intra_zone_action?: Action
  /** Protection against spoofed sources (FW-06, ADR-0041). */
  protection?: ZoneProtection
}

export interface ZoneProtection {
  anti_spoofing?: 'strict' | 'loose'
  block_bogons?: boolean
  block_private?: boolean
  /** Connection-flood limits (FW-06, ADR-0134); runs the session firewall v2 in shadow mode. */
  flood?: FloodProtection
}

/** New connections per second arriving on the zone: random drops above activate, all above
 *  maximum; alarm only raises the zone's flood alarm. */
export interface FloodThreshold {
  alarm?: number
  activate?: number
  maximum: number
}

export interface FloodProtection {
  syn?: FloodThreshold
  udp?: FloodThreshold
  icmp?: FloodThreshold
  max_sessions_per_source?: number
}

export type AddressType = 'prefix' | 'range' | 'fqdn' | 'geo' | 'mac' | 'feed' | 'group'

export interface AddressObject {
  name: string
  description?: string
  type: AddressType
  values?: string[]
  members?: string[]
}

export type Protocol = 'tcp' | 'udp' | 'sctp' | 'icmp' | 'icmp6' | 'any' | 'group'

export interface ServiceObject {
  name: string
  description?: string
  protocol: Protocol
  ports?: string
  source_ports?: string
  icmp_type?: number
  icmp_code?: number
  members?: string[]
}

export interface AppObject {
  name: string
  description?: string
  apps?: string[]
  categories?: string[]
  /** URL categories (UT1 list names, ADR-0089). */
  web_categories?: string[]
}

export type Weekday = 'mon' | 'tue' | 'wed' | 'thu' | 'fri' | 'sat' | 'sun'

/** A weekly window (local time; end before start wraps midnight) or a one-off window. */
/** Limits of the allow rules that refer to it (ADR-0057). Upload is from the side that opened
 *  the connection. */
export interface BandwidthProfile {
  name: string
  description?: string
  download_kbps?: number
  upload_kbps?: number
  per?: 'rule' | 'user' | 'client'
}

/** A bandwidth limit per client, network or user (policy.queues, ADR-0066 §1). */
export interface Queue {
  name: string
  description?: string
  enabled: boolean
  /** Address object names, or ['any'] with zones: every client of those zones. */
  addresses?: string[]
  zones?: string[]
  users?: string[]
  download_kbps?: number
  upload_kbps?: number
  per?: 'client' | 'user' | 'shared'
}

export interface Schedule {
  name: string
  description?: string
  recurring?: { days: Weekday[]; start: string; end: string }
  absolute?: { start: string; end: string }
}

/** A shaper class (network.shapers, ADR-0059), in priority order. */
export type Priority = 'voice' | 'video' | 'best_effort' | 'bulk'
export const priorities: Priority[] = ['voice', 'video', 'best_effort', 'bulk']

export interface Rule {
  id: string
  name: string
  enabled: boolean
  from: string[]
  to: string[]
  src?: string[]
  dst?: string[]
  services?: string[]
  apps?: string[]
  users?: string[]
  schedule?: string
  action: Action
  log?: LogMode
  ips_profile?: string
  capture_profile?: string
  rate_limit_kbps?: number
  bandwidth_profile?: string
  dscp?: number
  /** Shaper class on shaped interfaces (ADR-0059); unset: the packet's DSCP decides */
  priority?: Priority
  description?: string
  tags?: string[]
}

export type NATType = 'snat' | 'dnat' | 'static' | 'nat64' | 'cgnat'

export interface NATRule {
  id: string
  name: string
  enabled: boolean
  type: NATType
  match: { from_zone?: string; to_zone?: string; src?: string; dst?: string; service?: string }
  translate: {
    address?: string
    pool?: string
    interface?: string
    port?: number
    port_range?: { start: number; end: number }
  }
  /** cgnat rules (FW-11, ADR-0140): deterministic port blocks per subscriber. */
  cgnat?: { ports_per_subscriber?: number; session_limit?: number }
  description?: string
}

/** policy.wan_rules[]: a policy route (ADR-0073 §3). Connections that match leave by the
 *  link; while it is down, by the other links (other_links) or not at all (none). The first
 *  matching route applies. */
export interface WANRule {
  id: string
  name: string
  enabled: boolean
  src?: string[]
  dst?: string[]
  services?: string[]
  users?: string[]
  /** a network.multi_wan link */
  link: string
  fallback?: 'other_links' | 'none'
  description?: string
}

export interface Policy {
  schema_version: number
  zones: Zone[]
  address_objects?: AddressObject[]
  service_objects?: ServiceObject[]
  app_objects?: AppObject[]
  schedules?: Schedule[]
  bandwidth_profiles?: BandwidthProfile[]
  queues?: Queue[]
  rules: Rule[]
  nat_rules?: NATRule[]
  wan_rules?: WANRule[]
  defaults: PolicyDefaults
}

export interface PolicyDefaults {
  inter_zone_action: Action
  log?: LogMode
  session_timeouts?: SessionTimeouts
  /** ALGs turned off (ADR-0138); FTP and TFTP are on by default. */
  disabled_algs?: Array<'ftp' | 'tftp'>
  /** Most NAT sessions per data-plane thread (FW-03); unset: the table size. */
  nat_session_limit?: number
}

/** Idle seconds before a connection is forgotten (ADR-0065); unset: the default. */
export interface SessionTimeouts {
  tcp_established?: number
  tcp_closing?: number
  udp?: number
  icmp?: number
}

/** RFC 4122 v4 id for new rules (crypto.randomUUID where available). */
export function newID(): string {
  const c = globalThis.crypto
  if (c && typeof c.randomUUID === 'function') return c.randomUUID()
  const b = new Uint8Array(16)
  if (c) c.getRandomValues(b)
  else for (let i = 0; i < 16; i++) b[i] = Math.floor(Math.random() * 256)
  b[6] = (b[6] & 0x0f) | 0x40
  b[8] = (b[8] & 0x3f) | 0x80
  const h = [...b].map((x) => x.toString(16).padStart(2, '0')).join('')
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`
}

/** Minimal policy created when an appliance has none yet: one zone, deny between zones. */
export function starterPolicy(zone: string, interfaces: string[]): Policy {
  return {
    schema_version: 1,
    zones: [{ name: zone, interfaces }],
    rules: [],
    defaults: { inter_zone_action: 'deny' },
  }
}
