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

/** The first free ovpnN of the configuration. */
export function freeOpenVPNInterface(cfg: ApplianceConfig): string {
  const used = cfg.vpn?.openvpn?.interface
  let n = 0
  while (used === `ovpn${n}`) n++
  return `ovpn${n}`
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

/** IPv6 address to a 128-bit number; null if it is not one (no embedded IPv4 form). */
export function v6(a: string): bigint | null {
  const s = a.split('%')[0].toLowerCase()
  if (!/^[0-9a-f:]+$/.test(s) || (s.match(/::/g) ?? []).length > 1) return null
  const [head, tail] = s.includes('::') ? s.split('::') : [s, null]
  const h = head ? head.split(':') : []
  const tl = tail ? tail.split(':') : []
  const fill = 8 - h.length - tl.length
  if (tail === null ? h.length !== 8 : fill < 1) return null
  const groups = [...h, ...Array<string>(tail === null ? 0 : fill).fill('0'), ...tl]
  let n = 0n
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null
    n = (n << 16n) | BigInt(parseInt(g, 16))
  }
  return n
}

/** A 128-bit number as a compressed IPv6 address (RFC 5952). */
export function str6(n: bigint): string {
  const g = Array.from({ length: 8 }, (_, i) => Number((n >> BigInt(112 - 16 * i)) & 0xffffn))
  let best = -1
  let len = 1
  for (let i = 0; i < 8; i++) {
    let j = i
    while (j < 8 && g[j] === 0) j++
    if (j - i > len) {
      best = i
      len = j - i
    }
    i = j
  }
  const hex = g.map((x) => x.toString(16))
  if (best < 0) return hex.join(':')
  return `${hex.slice(0, best).join(':')}::${hex.slice(best + len).join(':')}`
}

function mask6(bits: number): bigint {
  return bits === 0 ? 0n : ((1n << 128n) - 1n) ^ ((1n << BigInt(128 - bits)) - 1n)
}

/** The network of an IPv6 address/prefix ("2001:db8::1/64" → "2001:db8::/64"). */
export function network6(cidr: string): string | null {
  const [a, b] = cidr.split('/')
  const n = v6(a)
  const bits = Number(b)
  if (n === null || !Number.isInteger(bits) || bits < 0 || bits > 128) return null
  return `${str6(n & mask6(bits))}/${bits}`
}

/** Whether an IPv6 address is inside an IPv6 prefix. */
export function inPrefix6(addr: string, cidr: string): boolean {
  const [p, b] = cidr.split('/')
  const a = v6(addr)
  const n = v6(p)
  const bits = Number(b)
  if (a === null || n === null || !Number.isInteger(bits) || bits < 0 || bits > 128) return false
  return (a & mask6(bits)) === (n & mask6(bits))
}

/** Saves a certificate (PEM) as a file in the browser. */
export function downloadCert(name: string, text: string) {
  const blob = new Blob([text], { type: 'application/x-x509-ca-cert' })
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = name
  a.click()
  URL.revokeObjectURL(a.href)
}

/** The peer address is an IP address (not a host name or %any). */
export function isIPAddress(s: string): boolean {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(s) || (s.includes(':') && /^[0-9a-fA-F:.]+$/.test(s))
}

/** An IPv4 pool the server can give addresses from: a /16 to /30 network. */
export function poolOk(pool: string): boolean {
  const [a, b] = pool.split('/')
  const bits = Number(b)
  const n = v4(a ?? '')
  if (n === null || !Number.isInteger(bits) || bits < 16 || bits > 30) return false
  const mask = (0xffffffff << (32 - bits)) >>> 0
  return (n & mask) >>> 0 === n
}

/** 10.8.0.0/24 (OpenVPN's customary pool) unless an interface or the IPsec pool uses it. */
export function openvpnPool(cfg: ApplianceConfig): string {
  const used = [
    ...(cfg.network.interfaces ?? []).flatMap((i) => i.addresses ?? []),
    cfg.vpn?.ipsec_remote_access?.pool ?? '',
  ].filter(Boolean)
  for (let n = 8; n < 255; n++) {
    const pool = `10.${n}.0.0/24`
    if (!used.some((a) => inPrefix(a.split('/')[0], pool) || inPrefix(`10.${n}.0.1`, a)))
      return pool
  }
  return '10.8.0.0/24'
}

/** A /16 to /29 IPv4 network. */
export function openvpnPoolOk(pool: string): boolean {
  const net = networkOf(pool)
  if (!net || net !== pool) return false
  const bits = Number(pool.split('/')[1])
  return bits >= 16 && bits <= 29
}
