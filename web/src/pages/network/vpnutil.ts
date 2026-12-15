import type { ApplianceConfig } from '../../api/appconfig'

/** Address and zone helpers of the VPN pages (WireGuard, IPsec remote access). */

export function v4(a: string): number | null {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(a)
  if (!m) return null
  const p = m.slice(1).map(Number)
  if (p.some((x) => x > 255)) return null
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0
}

export function str4(n: number): string {
  return [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join('.')
}

export function networkOf(cidr: string): string | null {
  const [a, b] = cidr.split('/')
  const n = v4(a)
  const bits = Number(b)
  if (n === null || !(bits >= 0 && bits <= 32)) return null
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
  return `${str4((n & mask) >>> 0)}/${bits}`
}

export function inPrefix(addr: string, cidr: string): boolean {
  const n = v4(addr)
  const [a, b] = cidr.split('/')
  const p = v4(a)
  const bits = Number(b)
  if (n === null || p === null) return false
  const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
  return (n & mask) >>> 0 === (p & mask) >>> 0
}

/** Zones of the Internet side: the egress zones of source-NAT rules, else the zone of the
 * default route's interface. */
export function internetZones(cfg: ApplianceConfig): string[] {
  const zones = cfg.policy?.zones ?? []
  const out = new Set<string>()
  for (const r of cfg.policy?.nat_rules ?? [])
    if (r.enabled && r.type === 'snat' && r.match.to_zone && r.match.to_zone !== 'any')
      out.add(r.match.to_zone)
  if (out.size === 0) {
    const def = (cfg.network.static_routes ?? []).find((r) => r.prefix === '0.0.0.0/0')
    for (const i of cfg.network.interfaces ?? []) {
      const onDefault =
        (def?.interface && def.interface === i.name) ||
        (def?.next_hop && (i.addresses ?? []).some((a) => inPrefix(def.next_hop!, a))) ||
        (!def && i.dhcp_client && !i.management)
      if (onDefault)
        for (const z of zones) if ((z.interfaces ?? []).includes(i.name)) out.add(z.name)
    }
  }
  return [...out]
}

/** Whether an enabled allow rule lets zone `from` reach zone `to` ("any" counts). */
export function allowsZone(cfg: ApplianceConfig, from: string, to: string): boolean {
  return (cfg.policy?.rules ?? []).some(
    (r) =>
      r.enabled &&
      r.action === 'allow' &&
      (r.from.includes(from) || r.from.includes('any')) &&
      (r.to.includes(to) || r.to.includes('any')),
  )
}

/** A password for a new user: 20 characters, typed on phones without ambiguity. */
export function randomPassword(): string {
  const alphabet = 'abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
  const b = new Uint8Array(20)
  crypto.getRandomValues(b)
  return Array.from(b, (x) => alphabet[x % alphabet.length]).join('')
}

/** The secret id of a user's password: user names may hold '@', secret ids may not. */
export function userSecretId(name: string): string {
  return `vpn-user-${name.replace(/[^A-Za-z0-9._-]/g, '_')}`.slice(0, 64)
}

/** The first free ipsecN of the configuration. */
export function freeIPsecInterface(cfg: ApplianceConfig): string {
  const used = new Set<string>([
    ...(cfg.vpn?.ipsec ?? []).map((c) => c.interface ?? ''),
    cfg.vpn?.ipsec_remote_access?.interface ?? '',
  ])
  let n = 0
  while (used.has(`ipsec${n}`)) n++
  return `ipsec${n}`
}

/** A /24 pool that overlaps no interface address: 10.97.0.0/24, else 10.98.0.0/24, … */
export function defaultPool(cfg: ApplianceConfig): string {
  const addrs = (cfg.network.interfaces ?? []).flatMap((i) => i.addresses ?? [])
  for (let n = 97; n < 255; n++) {
    const pool = `10.${n}.0.0/24`
    if (!addrs.some((a) => inPrefix(a.split('/')[0], pool) || inPrefix(`10.${n}.0.1`, a)))
      return pool
  }
  return '10.97.0.0/24'
}

/** The appliance's address on the remote-access tunnel: the pool's first address (DP-15). */
export function poolGateway(pool: string): string | null {
  const net = networkOf(pool)
  if (!net) return null
  const n = v4(net.split('/')[0])
  return n === null ? null : str4(n + 1)
}
