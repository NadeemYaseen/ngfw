import type { Policy } from './policy'

/** TypeScript view of the network part of the appliance document (pkg/appconfig, schema v1). */

export interface IPConfig {
  description?: string
  disabled?: boolean
  mtu?: number
  vrf?: string
  addresses?: string[]
  dhcp_client?: boolean
  management?: boolean
  /** IPv6 from the ISP: router discovery always, plus a DHCPv6 address and/or a delegated prefix (ADR-0079). */
  ipv6_client?: { dhcpv6_address?: boolean; prefix_delegation?: boolean }
  /** A /64 numbered from another interface's delegated prefix (ADR-0079). */
  ipv6_delegated?: { from: string; subnet_id?: number }
}

export interface PhysInterface extends IPConfig {
  name: string
  mac?: string
}

export interface VLAN extends IPConfig {
  name: string
  parent: string
  id: number
}

export interface Bond extends IPConfig {
  name: string
  mode: 'lacp' | 'active-backup' | 'xor'
  members: string[]
  lacp_fast?: boolean
}

export interface Bridge extends IPConfig {
  name: string
  members: string[]
  /** Filter traffic between the members with the zone's own rules (ADR-0176). */
  filtering?: boolean
}

export interface VRF {
  name: string
  table_id: number
  description?: string
}

export interface StaticRoute {
  prefix: string
  next_hop?: string
  interface?: string
  blackhole?: boolean
  vrf?: string
  metric?: number
  description?: string
}

export interface DHCPReservation {
  mac: string
  address: string
  hostname?: string
}

/** network.dhcp.server6: DHCPv6 (DP-06, ADR-0078). Clients are pinned by DUID, not MAC. */
export interface DHCP6Reservation {
  duid: string
  address: string
  hostname?: string
}

export interface DHCPSubnet6 {
  interface: string
  subnet: string
  pools: string[]
  dns?: string[]
  search_domains?: string[]
  lease_time?: string
  reservations?: DHCP6Reservation[]
}

export interface DHCPSubnet {
  interface: string
  subnet: string
  pools: string[]
  gateway?: string
  dns?: string[]
  domain?: string
  lease_time?: string
  reservations?: DHCPReservation[]
}

export interface RPZFeed {
  name: string
  url: string
  action?: 'nxdomain' | 'nodata' | 'drop' | 'passthru'
  /** Policy zones whose clients the feed applies to; empty: every client (ENG-04). */
  zones?: string[]
}

export interface Resolver {
  listen_interfaces: string[]
  upstreams?: string[]
  dot?: boolean
  rpz?: RPZFeed[]
  cache_size_mb?: number
  /** DNS64 (RFC 6147) in the NAT64 rule's prefix; needs an enabled NAT64 rule (FW-03). */
  dns64?: boolean
  /** with no upstreams: forward to the DNS servers the WAN links learned (ADR-0151) */
  isp_dns?: boolean
}

export interface BGPNeighbor {
  address: string
  remote_asn: number
  description?: string
  /** secret:// reference (TCP-MD5) */
  password?: string
  /** Bidirectional Forwarding Detection */
  bfd?: boolean
  /** What is learned from the neighbor (default: all; ADR-0082) */
  accept?: 'all' | 'default' | 'prefixes'
  /** With accept=prefixes: the routes accepted */
  accept_prefixes?: BGPPrefixMatch[]
  max_prefixes?: number
  /** Set on routes from this neighbor; higher is preferred (default 100) */
  local_preference?: number
  /** Extra copies of the own AS number in announcements to this neighbor (0–10) */
  prepend?: number
  /** Multi-exit discriminator announced to this neighbor; lower is preferred */
  med?: number
}

/** Routes inside prefix with a length up to max_length (default: exactly the prefix). */
export interface BGPPrefixMatch {
  prefix: string
  max_length?: number
}

export interface BGP {
  asn: number
  router_id?: string
  neighbors?: BGPNeighbor[]
  /** Prefixes to originate */
  networks?: string[]
}

export interface OSPFArea {
  id: string
  interfaces: string[]
  passive?: string[]
  /** BFD with the neighbors on the area's non-passive interfaces (ENG-01). */
  bfd?: boolean
}

export interface Routing {
  bgp?: BGP
  ospf?: { router_id?: string; areas?: OSPFArea[] }
}

/** network.pppoe[]: the appliance dials the ISP over PPPoE (DP-13, ADR-0051). The session is a WAN
 *  interface named `name`; `source` carries it and has no addresses of its own. At most one. */
export interface PPPoE {
  name: string
  source: string
  username: string
  /** secret:// reference to the password in the secret store */
  password: string
  service_name?: string
  ac_name?: string
  /** default 1492 */
  mtu?: number
  no_default_route?: boolean
  description?: string
  disabled?: boolean
}

/** network.pppoe_server: subscribers dial in over PPPoE (DP-17, ADR-0092). `name` is the sessions'
 *  interface for zones and rules; directory users of `directory_groups` log in. */
export interface PPPoEServer {
  name: string
  disabled?: boolean
  interfaces: string[]
  /** the appliance's IPv4 address on the sessions, outside every pool */
  address: string
  service_name?: string
  ac_name?: string
  /** pap, chap, mschapv2; default chap and mschapv2 */
  auth?: string[]
  /** 1280..1492, default 1492 */
  mtu?: number
  /** default 1000 */
  max_sessions?: number
  directory_groups: string[]
  profiles: PPPoEProfile[]
  default_profile: string
  /** IPv4 address of the notice page for expired and over-quota users (ADR-0093);
   *  empty: they are refused */
  notice_address?: string
  notice_message?: string
  /** accounting interim records every N minutes, 1..60, default 5 */
  interim_minutes?: number
  /** external RADIUS accounting servers (RFC 2866), at most two */
  accounting_servers?: AccountingServer[]
}

export interface AccountingServer {
  address: string
  /** default 1813 */
  port?: number
  /** secret:// reference */
  secret: string
}

/** A profile's quota; megabytes are 10^6 bytes, both directions; 0 or absent: no limit. */
export interface PPPoEQuota {
  daily_mb?: number
  monthly_mb?: number
  daily_minutes?: number
  monthly_minutes?: number
}

export interface PPPoEProfile {
  name: string
  /** IPv4 prefix /16../30 */
  pool: string
  /** at most two; default the server's address */
  dns?: string[]
  download_kbps?: number
  upload_kbps?: number
  description?: string
  quota?: PPPoEQuota
  /** profile a user moves to when a quota is reached; empty: blocked (notice mode) */
  over_quota_profile?: string
}

/** network.shapers[]: upload and download shaped below the line rate, with priority classes
 *  (DP-12, ADR-0059). Rates in kbit/s; overhead_bytes defaults to 38 (46 on PPPoE). */
export interface Shaper {
  interface: string
  upload_kbps?: number
  download_kbps?: number
  overhead_bytes?: number
}

/** network.multi_wan.links[].monitor: the link's health checks (ADR-0073 §2). Defaults: the
 *  gateway and 1.1.1.1, every 500 ms, down after 4 lost rounds, up after 10 good ones, down
 *  at 40% loss or 800 ms over the last 20 rounds. */
export interface WANMonitor {
  targets?: string[]
  interval_ms?: number
  down_after?: number
  up_after?: number
  max_loss_percent?: number
  max_latency_ms?: number
}

/** network.multi_wan.links[]: an Internet link (DP-18, ADR-0073). Connections are shared by
 *  weight among the healthy links of the lowest tier, and stay on their link. */
export interface WANLink {
  name: string
  interface: string
  /** IPv4; from the lease on a DHCP interface, none on PPPoE */
  gateway?: string
  /** 1-100, default 1 */
  weight?: number
  /** 1-4, default 1: a higher tier carries traffic only when every link of the lower is down */
  tier?: number
  monitor?: WANMonitor
  /** IPv6 multi-WAN (ADR-0171): the prefix this ISP routes to the link (/16-/64) */
  ipv6_prefix?: string
  /** IPv6 gateway; empty: the router of the link's router advertisements */
  ipv6_gateway?: string
  disabled?: boolean
  description?: string
}

/** network.router_advertisements[]: IPv6 router advertisements on a LAN interface (DP-06,
 *  ADR-0074). Prefixes default to the interface's; DNS to this appliance when the resolver
 *  listens on the interface. */
export interface RouterAdvert {
  interface: string
  mode?: 'slaac' | 'router-only' | 'dhcpv6' | 'assisted'
  prefixes?: string[]
  dns?: string[]
  search_domains?: string[]
  priority?: 'low' | 'medium' | 'high'
  interval?: string
}

/** A remote syslog/SIEM destination (system.logging.remote). */
/** system.updates: the update mirror of an appliance Central does not manage (ADR-0085). */
export interface UpdateServer {
  server?: string
  channel?: '' | 'stable' | 'beta'
}

export interface SyslogTarget {
  /** host:port */
  address: string
  protocol?: 'udp' | 'tcp' | 'tls'
  format?: 'rfc5424' | 'cef' | 'json'
  /** Also forward every NAT session create/delete (ADR-0039; high volume). */
  nat_events?: boolean
}

/** DHCP relay: requests on these interfaces go to central DHCP servers. */
export interface DHCPRelay {
  interfaces: string[]
  servers: string[]
}

export interface Network {
  interfaces?: PhysInterface[]
  vlans?: VLAN[]
  bonds?: Bond[]
  bridges?: Bridge[]
  pppoe?: PPPoE[]
  pppoe_server?: PPPoEServer
  shapers?: Shaper[]
  /** ipv6_prefix: the prefix the LANs are numbered from (ADR-0171); empty: IPv6 does not use
   *  the links */
  multi_wan?: { links?: WANLink[]; ipv6_prefix?: string }
  router_advertisements?: RouterAdvert[]
  /** LLDP on these physical interfaces (ENG-06, ADR-0076). */
  lldp?: { interfaces: string[] }
  vrfs?: VRF[]
  static_routes?: StaticRoute[]
  routing?: Routing
  dhcp?: {
    server?: { subnets: DHCPSubnet[] }
    server6?: { subnets: DHCPSubnet6[] }
    relay?: DHCPRelay
  }
  dns?: { resolver?: Resolver }
}

/** security.ips_profiles[]: what Suricata inspects for the rules that select it (ADR-0033,
 *  ADR-0035). ids: a copy, detection only; ips: inline, drop rules block. */
export interface IPSProfile {
  name: string
  mode: 'ids' | 'ips'
  categories?: string[]
  /** In IPS mode, drop alerts with Suricata severity <= this (1 = highest); not applied in stage 1. */
  drop_on_severity?: number
  suppress?: number[]
  /** Per-SID overrides of the managed rule feeds, applied disable → enable → drop → alert. */
  disable_sids?: number[]
  enable_sids?: number[]
  drop_sids?: number[]
  alert_sids?: number[]
  /** Alert-driven blocking (ADR-0054): an alert blocks the rest of its flow in the data plane. */
  block?: AlertBlock
  /** Flow bypass (ADR-0090): stop inspecting a flow after this many MiB; absent = never. */
  bypass_after_mb?: number
  /** ... or once DPI identifies it as one of these applications (nDPI names). */
  bypass_apps?: string[]
}

/** ips_profiles[].block: which alerts block their flow, and which address they also block. */
export interface AlertBlock {
  /** Block on alerts with severity <= this (1 = highest); 0 or absent = off. */
  on_severity?: number
  /** Only alerts in these Suricata categories (classtype descriptions) block; empty = all. */
  categories?: string[]
  address?: '' | 'none' | 'source' | 'destination' | 'both'
  /** How long an address stays blocked; absent = 60 minutes. */
  address_minutes?: number
}

/** security.dpi.custom_apps[] (DPI-06, ADR-0120): an application signature of the operator's,
 *  an nDPI custom protocol that app objects name like nDPI's own applications. */
export interface CustomApp {
  name: string
  description?: string
  /** Host names matched against the TLS/QUIC server name, HTTP Host and DNS name. */
  hosts?: string[]
  /** Server networks (CIDR). */
  prefixes?: string[]
  /** tcp:<port>, udp:<port> or tcp:<low>-<high>; at most 5 per protocol. */
  ports?: string[]
}

/** security.feeds[]: threat feeds; type suricata-rules feeds the ruleset manager (ADR-0037). */
export interface Feed {
  name: string
  type: 'ip' | 'domain' | 'url' | 'suricata-rules'
  /** https URL; empty = distributed by Gencore Central. */
  url?: string
  /** Refresh interval, e.g. "24h" (at least 5m). */
  interval?: string
  disabled?: boolean
}

/** vpn.wireguard[].peers[] (DP-07, ADR-0040). */
export interface WireGuardPeer {
  name?: string
  public_key: string
  /** secret:// reference */
  preshared_key?: string
  /** host:port; empty for a roaming client */
  endpoint?: string
  allowed_ips: string[]
  keepalive?: number
}

/** vpn.wireguard[]: a WireGuard tunnel interface (wgN). */
export interface WireGuardInterface {
  name: string
  disabled?: boolean
  listen_port: number
  /** secret:// reference to the private key */
  private_key: string
  addresses?: string[]
  mtu?: number
  /** local address tunnel packets are sent from; default: the default route's interface */
  source?: string
  peers?: WireGuardPeer[]
}

/** vpn.ipsec[]: a route-based IKEv2 site-to-site connection (ADR-0077). */
export interface IPsecConnection {
  name: string
  disabled?: boolean
  local_addr?: string
  remote_addr: string
  local_id?: string
  remote_id?: string
  /** psk (default) or certificate (ADR-0083) */
  auth?: 'psk' | 'certificate'
  /** secret:// reference */
  psk?: string
  /** secret:// reference to an imported PEM bundle; empty: issued by the appliance's VPN CA */
  certificate?: string
  /** PEM certificate(s) of the authority that issued the peer's certificate */
  peer_ca?: string
  local_ts?: string[]
  remote_ts?: string[]
  ike_proposal?: string
  esp_proposal?: string
  /** ipsecN */
  interface?: string
}

/** vpn.ipsec_remote_access.users[]: an EAP-MSCHAPv2 user (ADR-0077). */
export interface VPNUser {
  name: string
  /** secret:// reference */
  password: string
  disabled?: boolean
}

/** vpn.ipsec_remote_access: the IKEv2 server for the clients built into Windows, macOS, iOS
 * and Android (DP-19, ADR-0077). */
export interface IPsecRemoteAccess {
  disabled?: boolean
  /** ipsecN */
  interface: string
  /** DNS name or IP the clients connect to; the server certificate is issued for it. */
  server_name: string
  local_addr?: string
  pool: string
  dns?: string[]
  /** Split tunnel; empty: all traffic. */
  networks?: string[]
  /** Users of this connection only; directory users come with directory_groups. */
  users?: VPNUser[]
  /** Directory groups whose users may connect (ADR-0091); '*' = every directory user. */
  directory_groups?: string[]
  ike_proposal?: string
  esp_proposal?: string
}

/** identity.users[]: the network user directory (ADR-0091). Not administrators. */
export interface NetworkUser {
  name: string
  /** secret:// reference; the value is set with the secret API. */
  password: string
  groups?: string[]
  disabled?: boolean
  /** RFC 3339 time after which the user cannot connect. */
  expires?: string
  /** vpn, pppoe, portal; empty = all. */
  services?: string[]
  description?: string
  /** PPPoE server profile; default the server's default profile (ADR-0092). */
  pppoe_profile?: string
  /** static IPv4 address of the user's PPPoE session, inside the profile's pool */
  pppoe_address?: string
}

export interface NetworkGroup {
  name: string
  description?: string
}

/** The secret id holding a network user's password: the configuration keeps only the reference. */
export function networkUserSecretId(name: string): string {
  const lower = name.toLowerCase()
  const clean = lower.replace(/[^a-z0-9_.-]/g, '_').slice(0, 40)
  if (clean === lower) return `nu-${clean}`
  // Characters changed or the name was cut: a hash keeps different names apart.
  let h = 0x811c9dc5
  for (let i = 0; i < lower.length; i++) {
    h ^= lower.charCodeAt(i)
    h = Math.imul(h, 0x01000193) >>> 0
  }
  return `nu-${clean}-${h.toString(16).padStart(8, '0')}`
}

/** security.capture_profiles[] (CAP-01, ADR-0060). */
export interface CaptureProfile {
  name: string
  /** Bytes kept of each packet (default 1600). */
  snaplen?: number
  /** Keep a flow's packets only when an IDS alert names it, with those after it. */
  on_alert_only?: boolean
  /** Most MB the profile stores a day; 0 or absent: only the disk share bounds it. */
  max_mb_per_day?: number
}

export interface ApplianceConfig {
  schema_version: number
  system: {
    hostname: string
    logging?: { remote?: SyslogTarget[] }
    updates?: UpdateServer
    [k: string]: unknown
  }
  network: Network
  policy?: Policy
  vpn?: {
    wireguard?: WireGuardInterface[]
    ipsec?: IPsecConnection[]
    ipsec_remote_access?: IPsecRemoteAccess
    openvpn?: OpenVPNServer
  }
  security?: {
    /** Session firewall engine (ADR-0130, ADR-0139): v1 (default), v2-shadow or v2. */
    firewall_engine?: 'v1' | 'v2-shadow' | 'v2'
    ips_profiles?: IPSProfile[]
    feeds?: Feed[]
    /** The operator's own Suricata rules, installed as written (IDS-06). */
    custom_rules?: string
    /** While the IPS engine is down: drop inline traffic (true) or forward it uninspected. */
    ips_fail_closed?: boolean
    /** When inline inspection is overloaded: forward uninspected (true) or drop (default). */
    ips_fail_open_busy?: boolean
    /** Networks (CIDR) alert-driven blocking never blocks (ADR-0054). */
    block_exceptions?: string[]
    /** ARP-spoofing, address-conflict and loop alerts (FW-14, ADR-0103). */
    l2_guard?: L2Guard
    /** The optional Zeek network sensor on a mirror of the monitored zones (IDS-10, ADR-0126). */
    zeek?: ZeekConfig
    suppressions?: Suppression[]
    capture_profiles?: CaptureProfile[]
    /** The captures' share of their filesystem, percent (default 20; ADR-0060). */
    capture_disk_percent?: number
    /** Encrypt capture segments at rest (SEC-05, ADR-0124). */
    capture_encrypt?: boolean
    /** Control-plane policing (ADR-0041); on by default at 10000 pps. */
    control_plane?: { disabled?: boolean; rate_pps?: number }
    /** URL category lists (ADR-0089); report: categories for web activity only (TEL-14). */
    url_categories?: { source?: string; interval?: string; report?: string[] }
    /** Deep packet inspection: off switch and custom applications (ADR-0120). */
    dpi?: { disabled?: boolean; custom_apps?: CustomApp[] }
    /** TLS inspection (DPI-10, ADR-0181). */
    tls_inspection?: TLSInspection
    [k: string]: unknown
  }
  /** Identity sources and the network user directory (ADR-0050, ADR-0091). */
  identity?: {
    users?: NetworkUser[]
    groups?: NetworkGroup[]
    access_control?: AccessControl
    ldap?: LDAPSettings
    [k: string]: unknown
  }
  [k: string]: unknown
}

/** One RFC 6902 operation. */
export type PatchOp =
  | { op: 'add' | 'replace' | 'test'; path: string; value: unknown }
  | { op: 'remove'; path: string }
  | { op: 'move' | 'copy'; from: string; path: string }

/** Escapes a JSON Pointer segment (RFC 6901). */
export function ptrSeg(s: string | number): string {
  return String(s).replace(/~/g, '~0').replace(/\//g, '~1')
}

/** Builds a JSON Pointer from segments. */
export function ptr(...segs: Array<string | number>): string {
  return segs.map((s) => '/' + ptrSeg(s)).join('')
}

/** Splits a multi-line / comma-separated text field into trimmed, non-empty entries. */
export function splitList(text: string): string[] {
  return text
    .split(/[\n,]/)
    .map((s) => s.trim())
    .filter(Boolean)
}

/** Removes keys whose value is undefined, '' or an empty array (keeps documents minimal). */
export function compact<T extends object>(obj: T): T {
  const out: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(obj)) {
    if (v === undefined || v === '' || (Array.isArray(v) && v.length === 0)) continue
    out[k] = v
  }
  return out as T
}

/** security.l2_guard (FW-14, ADR-0103). */
export interface ZeekConfig {
  enabled?: boolean
  /** Zones whose traffic Zeek sees; empty = every zone (NAT outside interfaces never). */
  zones?: string[]
}

export interface L2Guard {
  disabled?: boolean
  /** Broadcast packets per second on one port that count as a storm (default 2000). */
  storm_pps?: number
  /** Bridge MAC moves per second that count as flapping (default 20). */
  mac_moves?: number
  /** Addresses whose MAC change is critical, besides the gateways. */
  protected?: string[]
}

/** security.suppressions (UI-07 rule tuning, ADR-0105). */
export interface Suppression {
  sid: number
  gid?: number
  track?: 'by_src' | 'by_dst' | 'by_either'
  ips?: string[]
  note?: string
}

/** identity.access_control: network access control and the captive portal (FW-15, ADR-0112). */
export interface AccessControl {
  zones: string[]
  mode?: 'approval' | 'portal' | 'approval_or_portal'
  exempt?: string[]
  portal?: CaptivePortal
}

/** An external RADIUS server (PAP): portal and OpenVPN logins. */
export interface RADIUSServer {
  address: string
  port?: number
  /** secret:// reference */
  secret: string
}

/** vpn.openvpn: the OpenVPN server (DP-20, ADR-0113). */
export interface OpenVPNServer {
  disabled?: boolean
  /** ovpnN */
  interface: string
  /** DNS name or IP the clients connect to (certificate and profile). */
  server_name: string
  port?: number
  protocol?: 'udp' | 'tcp'
  pool: string
  dns?: string[]
  /** Split tunnel; empty: all traffic. */
  networks?: string[]
  directory_groups?: string[]
  radius?: RADIUSServer[]
  max_clients?: number
}

export interface CaptivePortal {
  title?: string
  message?: string
  terms?: string
  session_minutes?: number
  directory_groups?: string[]
  radius?: RADIUSServer[]
}

/** identity.ldap: an LDAP or Active Directory directory (ADR-0152). */
export interface LDAPSettings {
  servers: string[]
  start_tls?: boolean
  ca?: string
  bind_dn: string
  /** secret:// reference */
  bind_password: string
  base_dn: string
  user_attribute?: string
  user_filter?: string
  nested?: boolean
  refresh?: string
}

/** security.tls_inspection (DPI-10, ADR-0181): decrypt the listed clients' HTTPS. */
export interface TLSInspection {
  enabled?: boolean
  /** Users are informed that their HTTPS is decrypted, as local law requires. */
  notice_accepted?: boolean
  sources?: string[]
  exclude_clients?: string[]
  /** Never decrypted; empty: bank and financial. */
  bypass_categories?: string[]
  bypass_domains?: string[]
  fail_closed?: boolean
  allow_quic?: boolean
  log_urls?: boolean
}
