/** Hand-maintained TypeScript mirror of api/openapi/agent.v1.json (components used by the UI). */

export type Role = 'admin' | 'operator' | 'auditor' | 'ipdr'

export interface Problem {
  path: string
  code: string
  message: string
  severity: 'error' | 'warning'
}

export interface ApiProblem {
  type: string
  title: string
  status: number
  code?: string
  detail?: string
  instance?: string
  request_id?: string
  problems?: Problem[]
  version?: ConfigVersion
  /** How to re-authenticate (Central auth.reauth_required, ADR-0159). */
  reauth_methods?: string[]
}

export interface ConfigVersion {
  n: number
  hash: string
  kind: 'seed' | 'commit' | 'rollback' | 'revert' | 'reset'
  author?: string
  source?: string
  message?: string
  created_at: string
  parent: number
  result: 'seeded' | 'applied' | 'failed' | 'failed_rollback' | 'reverted'
  error?: string
  duration_ms?: number
  rollback_of?: number
}

export interface ConfigStatus {
  running: ConfigVersion
  has_candidate: boolean
  pending?: { version: number; deadline: string }
  degraded?: string
  schema_version: number
  versions: number
}

export interface VersionList {
  versions: ConfigVersion[]
  total: number
}

export interface ConfigDocument {
  version: ConfigVersion
  config: Record<string, unknown>
}

export interface CandidateResponse {
  config: Record<string, unknown>
  problems: Problem[]
  base: number
}

export interface ValidateResponse {
  valid: boolean
  problems: Problem[]
}

export interface ConfigDiff {
  from: number
  to: number
  merge_patch: unknown
  unified: string
}

export interface Snapshot {
  name: string
  version: number
  hash: string
  author?: string
  note?: string
  created_at: string
}

export interface SessionInfo {
  user: string
  role: Role
  method: 'session' | 'apikey'
  key_id?: string
  csrf_token?: string
  expires_at?: string
  permissions: string[]
  mfa_enrollment_required?: boolean
}

export interface LoginResponse {
  token: string
  csrf_token: string
  user: string
  role: Role
  expires_at: string
  permissions: string[]
  mfa_enrollment_required?: boolean
}

export interface SetupStatus {
  required: boolean
  users?: string[]
}

export interface UserInfo {
  name: string
  role: Role
  disabled: boolean
  credential_set: boolean
  credential_ref?: string
  mfa: boolean
  ssh_keys: number
  sessions: number
}

export interface Session {
  id: string
  user: string
  role: Role
  created_at: string
  last_seen: string
  expires_at: string
  remote_ip?: string
  user_agent?: string
}

export interface APIKey {
  id: string
  name: string
  role: Role
  description?: string
  created_by: string
  created_at: string
  expires_at?: string
  last_used?: string
}

export interface AuditActor {
  name?: string
  role?: string
  method?: string
  key_id?: string
}

export interface AuditEntry {
  seq: number
  ts: string
  actor: AuditActor
  src_ip?: string
  action: string
  target?: string
  result: 'success' | 'failure' | 'denied'
  status?: number
  detail?: Record<string, unknown>
  duration_ms?: number
  request_id?: string
  prev: string
  hash: string
}

export interface AuditPage {
  entries: AuditEntry[]
  next_before?: number
}

export interface AuditVerify {
  ok: boolean
  entries: number
  error?: string
}

export interface BackupManifest {
  format: string
  created_at: string
  hostname: string
  agent_version?: string
  author?: string
  running: ConfigVersion
  has_secrets: boolean
  has_history: boolean
  has_api_keys: boolean
  versions: number
  snapshots: number
  encrypted: boolean
  checksum: string
}

export interface RestoreResult {
  version?: ConfigVersion
  candidate: boolean
  problems: Problem[]
  secrets_restored: number
  api_keys_restored: number
  snapshots_restored: number
}

export interface RestoreResponse {
  manifest: BackupManifest
  result: RestoreResult
}

export interface FactoryResetResponse {
  version: ConfigVersion
  secrets_deleted: number
  api_keys_deleted: number
  sessions_revoked: number
  setup_required: boolean
}

export interface HealthCheck {
  name: string
  ok: boolean
  error?: string
}

export interface HealthResponse {
  status: 'ready' | 'not_ready'
  checks: HealthCheck[]
}

export interface BuildInfo {
  version: string
  commit: string
  build_date: string
}

export interface LiveEvent {
  type: string
  ts: string
  data?: unknown
}

export interface DataplaneInterface {
  index: number
  name: string
  rx_packets: number
  rx_bytes: number
  tx_packets: number
  tx_bytes: number
  rx_errors: number
  tx_errors: number
  drops: number
  punts: number
  rx_no_buf: number
  rx_miss: number
}

export interface DataplaneSnapshot {
  taken_at: string
  system: {
    vector_rate: number
    input_rate: number
    workers: number
    vector_rate_per_worker: number[] | null
    heartbeat: number
  }
  interfaces: DataplaneInterface[] | null
  errors: Array<{ name: string; value: number }>
  buffers: Array<{ name: string; cached: number; used: number; available: number }>
}

/** One interface's live rates (ADR-0064); a point is [unix ms, received bit/s, sent bit/s]. */
export interface LiveInterface {
  name: string
  rx_bps: number
  tx_bps: number
  rx_pps: number
  tx_pps: number
  points: Array<[number, number, number]>
}

export interface LiveRates {
  interval_ms: number
  now: number
  interfaces: LiveInterface[]
}

/** A client's rates over the last second (ADR-0064 §2); up is from the client. */
export interface LiveClient {
  /** Its IPv4 address when it has one. */
  ip: string
  /** Further IPv6 addresses of the same device (ADR-0170); its rates include them. */
  ipv6?: string[]
  hostname?: string
  mac?: string
  user?: string
  /** Zone of the appliance network the client is on; absent for a client elsewhere. */
  zone?: string
  up_bps: number
  down_bps: number
  up_pps: number
  down_pps: number
  flows: number
  /** The queue that limits the client's connections (policy.queues). */
  queue?: string
}

export interface LiveClients {
  at: string
  clients: LiveClient[]
}

export interface AnalyticsAlert {
  ts: number
  severity: number
  signature: string
  category: string
  src: string
  dst: string
  dst_port: number
  action: string
  sid: number
}

/** One application in a window (UI-07). */
export interface AnalyticsApplication {
  app: string
  category: string
  bytes: number
  flows: number
  clients: number
}

/** A rule's use in a window (GET /analytics/rule-hits, FW-05). */
export interface RuleHitHistory {
  rule_id: string
  connections: number
  denied: number
  bytes: number
  last_hit: string
}

export interface RuleHistory {
  window: string
  generated_at: string
  rules: RuleHitHistory[]
}

export interface AnalyticsApplications {
  window: string
  generated_at: string
  applications: AnalyticsApplication[]
  top: Array<{ name: string; points: Array<[number, number]> }>
}

export interface AnalyticsDashboard {
  window: string
  generated_at: string
  traffic: Array<{ name: string; points: Array<[number, number]> }>
  top_apps: Array<{ label: string; value: number }>
  top_clients: Array<{ label: string; value: number }>
  /** Traffic by the far end's country (ISO 3166 code); absent from older agents. */
  top_countries?: Array<{ label: string; value: number }>
  alerts: AnalyticsAlert[]
  totals: {
    bytes_window: number
    flows_window: number
    /** Correlated sessions started in the window; absent from older agents. */
    sessions_window?: number
    alerts_24h: number
    blocked_24h: number
    current_bps: number
    active_clients: number
  }
}

export interface MFAStatus {
  enabled: boolean
  required: boolean
  enrollment_required: boolean
}

export interface MFAEnrollResponse {
  secret: string
  uri: string
  expires_at: string
}

export interface HardwareInfo {
  inventory: {
    cpus: Array<{ id: number; core: number; socket: number; sibling: boolean }> | null
    memory_mb: number
    hugepage_kb: number
    devices: Array<{
      pci: string
      driver: string
      vendor: string
      device_id: string
      numa_node: number
      if_name: string
      mac: string
      max_queues: number
    }> | null
    virtual: boolean
  }
  auto_tier: string
  tier: string
  override?: string
  plan?: {
    tier: string
    main_core: number
    vpp_workers: number[] | null
    suricata_workers: number[] | null
    suricata_shared?: boolean
    service_cores: number[] | null
    isolate?: boolean
    kernel_args?: string
    numa_node?: number
    hugepage_mb: number
    hugepage_size_kb: number
    run_clickhouse: boolean
    devices: Array<{ pci: string; driver: string; rx_queues: number; tx_queues: number }> | null
    warnings: string[] | null
  }
  plan_error?: string
}

/** One NAT translation from the NAT event log (ADR-0039). */
export interface NATTranslation {
  start: number
  /** 0 while the translation is open (or its removal is not logged yet). */
  end: number
  proto: number
  inside: string
  inside_port: number
  public: string
  public_port: number
  dst: string
  dst_port: number
  /** Last packet of the matching session; 0 when unknown. */
  last_packet: number
  sni: string
  app: string
  client_host: string
  client_mac: string
  client_user: string
}

/** The CGNAT subscriber behind a public address and port while a mapping was in force (ADR-0140 §6). */
export interface CGNATAnswer {
  subscriber: string
  address: string
  first_port: number
  last_port: number
  mapping: string
  rule?: string
  from: number
  to: number
}

export interface NATLogPage {
  translations: NATTranslation[]
  from: number
  to: number
  /** Deterministic CGNAT logs no sessions: the subscriber comes from the mapping in force then. */
  cgnat?: { answers: CGNATAnswer[]; complete: boolean }
}

export interface AnalyticsSession {
  session_id: string
  start: number
  end: number
  closed: number
  /** fin, rst, policy or idle from the data plane (ADR-0101); timeout when none was reported. */
  close_reason: string
  in_zone: string
  out_zone: string
  proto: number
  src: string
  src_port: number
  dst: string
  dst_port: number
  nat_src: string
  rule_name: string
  verdict: string
  app: string
  sni: string
  dpi_risks: string[]
  client_host: string
  client_mac: string
  client_user: string
  bytes_fwd: number
  bytes_rev: number
  ids_alert_count: number
  ids_max_severity: number
  ips_action: string
  /** First pcapng segment with the session's packets (CAP-03); empty when not captured. */
  capture_ref?: string
}

export interface AnalyticsAlertDetail extends AnalyticsAlert {
  flow_id: string
  src_port: number
  proto: string
  app_proto: string
  ruleset: string
  payload_printable: string
}

export interface AnalyticsClient {
  ip: string
  bytes: number
  flows: number
  apps: number
  top_app: string
  last_seen: number
  mac: string
  hostname: string
  user: string
  zone: string
  /** The host name the client's DHCP request gave (ADR-0129). */
  dhcp_hostname?: string
  dhcp_vendor?: string
  dhcp_fingerprint?: string
  /** Device type and OS family from the host name, MAC and DHCP fingerprint (ADR-0129). */
  device_type?: string
  os?: string
  /** the maker, where known (also from the MAC address block, ADR-0154) */
  vendor?: string
}

/** A MAC's DHCP identity (GET /analytics/dhcp-devices, the client detail's dhcp; ADR-0129). */
export interface AnalyticsDHCPDevice {
  mac: string
  first_seen: number
  last_seen: number
  hostname: string
  /** Option 60. */
  vendor_class: string
  /** Option 55 in order, as 1,3,6,15. */
  fingerprint: string
  os_family: string
  device_type: string
  addr: string
  messages: number
}

/** GET /analytics/users: one user's traffic in a window (ADR-0055). */
export interface AnalyticsUser {
  user: string
  bytes: number
  flows: number
  /** Client addresses the user's traffic came from (at most 10). */
  addresses: string[]
  top_app: string
  last_seen: number
}

/** GET /firewall/applications/live: gdpi's per-application counters (ADR-0104). */
export interface AppsLive {
  interval_ms: number
  now: number
  available: boolean
  applications: {
    name: string
    flows: number
    packets: number
    bytes: number
    bps: number
    pps: number
    flows_per_s: number
  }[]
}

/** GET /analytics/signatures: one IDS signature's alerts in the window (ADR-0105). */
export interface AnalyticsSignature {
  sid: number
  gid: number
  signature: string
  category: string
  severity: number
  alerts: number
  blocked: number
  sources: number
  destinations: number
  top_source: string
  top_destination: string
  last: number
}

/** GET /analytics/l2-events: one ARP-spoofing, address-conflict or loop alert (FW-14). */
export interface AnalyticsL2Event {
  ts: number
  kind:
    | 'mac_changed'
    | 'flip_flop'
    | 'gateway_changed'
    | 'lease_conflict'
    | 'own_address'
    | 'broadcast_storm'
    | 'mac_flapping'
  severity: 'critical' | 'warning'
  interface: string
  addr: string
  mac: string
  prev_mac: string
  rate: number
  text: string
}

/** GET /security/zeek: the Zeek network sensor (IDS-10, ADR-0126). */
export interface ZeekStatus {
  enabled: boolean
  zones: string[]
  /** gencore-zeek.service: active, activating, inactive, failed, not-installed; '' unmanaged. */
  unit: string
  interfaces: string[]
  collecting: boolean
  records: Record<string, number>
  errors: Record<string, number>
  last_record?: string
  backlog_bytes: number
}

/** GET /analytics/zeek: one record of a Zeek log. */
export interface ZeekRecord {
  ts: number
  uid: string
  src: string
  src_port: number
  dst: string
  dst_port: number
  fields: Record<string, string>
}

/** GET /analytics/flows: one flow record, one direction over one export interval (UI-06). */
export interface AnalyticsFlow {
  ts: number
  flow_start: number
  flow_end: number
  session_id: string
  direction: 'fwd' | 'rev'
  in_if: string
  out_if: string
  in_zone: string
  out_zone: string
  proto: number
  src: string
  src_port: number
  dst: string
  dst_port: number
  nat_src: string
  nat_src_port: number
  tcp_flags: number
  packets: number
  bytes: number
  rule_id: string
  rule_name: string
  verdict: string
  app: string
  app_category: string
  sni: string
  ja4: string
  dpi_risks: string[]
  src_country: string
  dst_country: string
  client_user: string
  exporter: string
}

/** GET /analytics/users/{user}: one user's traffic over all their addresses (TEL-07). */
export interface AnalyticsUserDetail {
  user: string
  window: string
  bytes: number
  flows: number
  timeline: Array<{ ts: number; bytes: number }>
  apps: Array<{ app: string; bytes: number; flows: number }>
  addresses: Array<{ addr: string; bytes: number; flows: number; last_seen: number }>
  monthly: Array<{ ts: number; bytes: number }>
}

export interface AnalyticsClientDetail {
  ip: string
  window: string
  identity: {
    mac: string
    hostname: string
    user: string
    user_source: string
    vlan: number
    zone: string
    dhcp_fingerprint: string
    device_type: string
    vendor: string
    updated_at: number
  } | null
  bytes_up: number
  bytes_down: number
  flows: number
  timeline: Array<{ ts: number; up: number; down: number }>
  apps: Array<{ app: string; bytes: number; flows: number }>
  destinations: Array<{
    addr: string
    sni: string
    country: string
    asn: number
    bytes: number
    flows: number
  }>
  risks: Array<{ risk: string; flows: number }>
  ja4: string[]
  user_agents: string[]
  alerts: AnalyticsAlertDetail[]
  /** Upload and download per calendar month (UTC), last 24 months. */
  monthly: Array<{ ts: number; up: number; down: number }>
  /** The period destinations and risks cover when shorter than the window (flows: 30 days). */
  /** Inferred from host name, MAC, user agents and applications (ADR-0100). */
  device?: {
    type: string
    os: string
    vendor: string
    confidence: string
    random_mac: boolean
    /** the organisation of the MAC address's IEEE block: the maker, or its network chip's */
    mac_vendor?: string
    evidence: string[]
  }
  /** The client's DHCP identity (ADR-0129); null when gdpi saw no DHCP message of it. */
  dhcp?: AnalyticsDHCPDevice | null
  detail_window?: string
}

/** GET /system/updates (AGT-08, UI-02). */
export interface UpdateProgress {
  rollout_id: string
  target: string
  class: string
  version: string
  state: 'downloading' | 'installing'
  length: number
  started_at: string
}

export interface InstalledClass {
  class: string
  version: string
  targets: string[] | null
  installed_at: string
}

export interface UpdateResult {
  rollout_id: string
  target: string
  state: string
  detail?: string
  version?: string
  reboot_pending?: boolean
  attempts: number
  at: string
}

/** A target the update server offers (ADR-0085). */
export interface AvailableUpdate {
  target: string
  class: string
  version: string
  length: number
  reboot: boolean
  /** Installed without an operator (data such as GeoIP). */
  auto: boolean
}

export interface MirrorStatus {
  server: string
  channel: string
  checked_at?: string
  error?: string
  available: AvailableUpdate[] | null
}

export interface UpdatesInfo {
  enabled: boolean
  reason?: string
  /** The update server's state; absent when Central manages the updates. */
  mirror?: MirrorStatus
  status?: {
    compatible: string
    agent_version: string
    classes: string[] | null
    installed: InstalledClass[] | null
    current: UpdateProgress | null
    reboot_pending: boolean
    can_reboot: boolean
    history: UpdateResult[] | null
    booted_at: string
  }
}

/** ADR-0023 local override: Central configuration and updates are not applied. */
export interface LocalOverride {
  since: string
  by: string
  reason?: string
}

/** Licence states (DOC-04, ADR-0132). */
export type LicenseState =
  'unlicensed' | 'not_yet_valid' | 'valid' | 'expiring' | 'grace' | 'expired'

/** A licence's signed payload as the appliance shows it. */
export interface LicenseSummary {
  id: string
  customer: string
  kind: 'appliance' | 'fleet'
  tier: string
  appliances: number
  device_ids?: string[]
  features: string[]
  issued_at: string
  not_before: string
  expires_at: string
  grace_days: number
  dev?: boolean
  dev_key?: boolean
  note?: string
  key_id: string
  sha256: string
}

/** GET /system/license (DOC-04, ADR-0132). */
export interface LicenseStatus {
  state: LicenseState
  days_left?: number
  grace_days_left?: number
  expires_at?: string
  grace_ends_at?: string
  warnings: string[]
  source?: 'local' | 'central' | ''
  license?: LicenseSummary
  local?: LicenseSummary
  device_id: string
  entitlements: Array<{ feature: string; allowed: boolean; reason?: string }>
  enforced: boolean
  evaluation_ends_at?: string
  errors: string[]
  clock_held?: boolean
}

/** GET /system/central (AGT-07). */
export interface CentralInfo {
  enrolled: boolean
  link?: {
    central_url: string
    device_id: string
    cert_not_after: string
    last_contact: string
    last_error?: string
    applied_version: number
    pending_version?: number
    failed_version?: number
    local_override: LocalOverride | null
  }
}

/** GET /api/v1/firewall/rule-hits (FW-05, ADR-0030). Counters restart from zero with VPP. */
export interface RuleHit {
  /** Policy rule id, or `preamble`, `default`, `intra:<zone>`. */
  id: string
  name: string
  /** Connection openings for allow rules, dropped packets for deny rules. */
  packets: number
  bytes: number
  in_packets: number
  out_packets: number
  /** Flows an application rule blocked once DPI classified them (ADR-0034). */
  app_blocked?: number
}

/** GET /api/v1/security/rulesets: managed rule feeds (ADR-0037). */
export interface Ruleset {
  name: string
  url: string
  /** url: fetched by the appliance; update: from the signed update repository. */
  source: 'url' | 'update'
  last_attempt?: string
  last_success?: string
  categories: number
  rules: number
  drops: number
  skipped: number
  /** Installed rules under GPL-2.0, derived from the Snort GPL rules (IDS-07). */
  gpl_rules: number
  /** Licence files shipped with the feed, kept beside the installed rules. */
  licenses: string[] | null
  error?: string
}

/** One threat-intelligence IP feed (GET /security/threat-feeds, ADR-0088). */
export interface ThreatFeed {
  name: string
  url?: string
  source: 'url' | 'update'
  networks: number
  updated?: string
  checked?: string
  error?: string
}

export interface ThreatFeedsInfo {
  feeds: ThreatFeed[]
  note?: string
}

/** One site a client visited (GET /analytics/clients/{ip}/web, TEL-14). */
export interface WebSite {
  site: string
  hosts: string[]
  categories: string[]
  first: number
  last: number
  bytes: number
  flows: number
  blocked: number
}

export interface WebActivity {
  ip: string
  window: string
  sites: WebSite[]
  categories: Array<{ category: string; bytes: number; flows: number; blocked: number }>
  detail_window?: string
}

/** A message a client sent over clear-text SMTP (TEL-14, ADR-0149). */
export interface EmailMessage {
  ts: number
  server: string
  port: number
  /** envelope sender and recipients (MAIL FROM, RCPT TO) */
  mail_from: string
  rcpt_to: string[]
  /** headers as written */
  from: string
  to: string[]
  cc: string[]
  subject: string
  attachments: string[]
}

/** A file a client received or sent in clear text, as Suricata tracked it (IDS-05, ADR-0150). */
export interface FileTransfer {
  ts: number
  /** from the client's side */
  direction: 'received' | 'sent'
  peer: string
  peer_port: number
  app_proto: string
  filename: string
  /** libmagic's file type */
  type: string
  size: number
  /** CLOSED (complete), TRUNCATED (past the tracking limit), ERROR, ... */
  state: string
  complete: boolean
  /** only for a complete file */
  sha256?: string
  host?: string
  url?: string
  mail_from?: string
}

/** GET /analytics/clients/{ip}/files. */
export interface FileActivity {
  ip: string
  window: string
  files: FileTransfer[]
  detail_window?: string
}

/** One lookup the resolver blocked (ADR-0153). */
export interface DNSBlock {
  ts: number
  client: string
  name: string
  type: string
  list_kind: 'feed' | 'category'
  list: string
  rule: string
  action: string
}

export interface DNSBlockCount {
  key: string
  list_kind?: string
  blocks: number
  clients?: number
}

/** GET /analytics/dns/blocks. */
/** A named set of explorer filters, kept per administrator on the appliance (ADR-0155). */
export interface SavedView {
  name: string
  params: Record<string, string>
}

/** One site across all clients (GET /analytics/web, TEL-14). */
export interface WebReportSite {
  site: string
  categories: string[]
  clients: number
  users: number
  bytes: number
  flows: number
  blocked: number
  /** start of the first and last hour seen (unix ms) */
  first: number
  last: number
}

export interface WebReportCategory {
  category: string
  sites: number
  clients: number
  bytes: number
  blocked: number
}

/** A client of the report's site filter. */
export interface WebReportClient {
  ip: string
  user: string
  bytes: number
  flows: number
  blocked: number
  first: number
  last: number
}

export interface WebReport {
  window: string
  totals: { sites: number; clients: number; bytes: number; blocked: number }
  sites: WebReportSite[]
  categories: WebReportCategory[]
  clients?: WebReportClient[]
}

export interface DNSBlocks {
  window: string
  ip?: string
  total: number
  names: DNSBlockCount[]
  clients: DNSBlockCount[]
  lists: DNSBlockCount[]
  recent: DNSBlock[]
  detail_window?: string
}

/** GET /analytics/clients/{ip}/email. */
export interface EmailActivity {
  ip: string
  window: string
  messages: EmailMessage[]
  detail_window?: string
}

/** A URL category the UI offers (UT1, ADR-0089). */
export interface URLCatalogEntry {
  name: string
  description: string
  security?: boolean
}

/** The state of one URL category list in use. */
export interface URLCategory {
  name: string
  domains: number
  updated?: string
  checked?: string
  error?: string
  /** how the DNS resolver blocks it (ADR-0094); absent: no rule it can enforce */
  dns?: 'enforced' | 'pending' | 'too_large'
}

/** GET /security/url-categories. */
export interface URLCategoriesInfo {
  catalog: URLCatalogEntry[]
  attribution: string
  in_use: URLCategory[]
  database: { domains: number; categories: string[]; built?: string; bytes: number; error?: string }
  note?: string
}

/** security.custom_rules in the installed ruleset (IDS-06). */
export interface CustomRulesStatus {
  rules: number
  /** Custom rules this Suricata cannot load, left out (the agent log names them). */
  skipped: number
}

export interface RulesetsInfo {
  feeds: Ruleset[]
  custom: CustomRulesStatus
  note?: string
}

/** One class of new connections arriving on a zone; maximum absent: off. */
export interface FloodClass {
  alarm?: number
  activate?: number
  maximum?: number
  rate: number
  alarming: boolean
  dropped: number
}

export interface ZoneFlood {
  zone: string
  syn: FloodClass
  udp: FloodClass
  icmp: FloodClass
  max_sessions_per_source?: number
  source_drops: number
}

/** A connection as gfw v2 judged it (ADR-0130). */
export interface GfwV2Connection {
  src: string
  dst: string
  proto: number
  src_zone: string
  dst_zone: string
  verdict: 'allow' | 'deny'
  /** The rule id, or default / intra:<zone> for the zone default. */
  origin: string
  rule_name?: string
  state?: string
  at: string
}

/** GET /api/v1/firewall/v2: the session firewall v2 (ADR-0130). Counters since VPP started. */
export interface GfwV2Status {
  available: boolean
  mode: 'off' | 'shadow' | 'enforce'
  max_sessions: number
  judged: number
  allow_rule: number
  allow_default: number
  deny_rule: number
  deny_default: number
  to_appliance: number
  no_zone: number
  rejudged: number
  /** Packets left to the current firewall without a v2 verdict. */
  unjudged: { icmp_errors: number; fragments: number; other: number; table_full: number }
  /** TCP connections refused for not starting with a SYN (ADR-0139). */
  deny_state: number
  /** Enforcing: packets without a session judged one by one, and of those denied. */
  stateless: { judged: number; denied: number }
  /** The zones' flood protection (ADR-0134). */
  flood: ZoneFlood[]
  denied: GfwV2Connection[]
}

/** GET /api/v1/firewall/deny-log: logging of denied connections by gfw (ADR-0056). Counters
 *  are since VPP started. */
export interface DenyLogStatus {
  available: boolean
  enabled: boolean
  export_ready: boolean
  records_per_second: number
  dedupe_ms: number
  acl_drops: number
  logged: number
  deduplicated: number
  rate_limited: number
  not_logged: number
  inspect_skipped: number
  unexported: number
}

/** GET /api/v1/firewall/bandwidth: limits and marking in force (ADR-0057). [0] upload, [1]
 *  download; counters since the class was last set. */
export interface BandwidthClass {
  name: string
  /** Set for a queue's class: the queue's name (policy.queues). */
  queue?: string
  per: 'rule' | 'user' | 'client'
  dscp?: number
  upload_kbps: number
  download_kbps: number
  rules: Array<{ id: string; name: string }>
  budgets: number
  passed_packets: [number, number]
  passed_bytes: [number, number]
  dropped_packets: [number, number]
  dropped_bytes: [number, number]
}

export interface BandwidthStatus {
  available: boolean
  classes: BandwidthClass[]
}

/** GET /api/v1/firewall/inspection: IDS/IPS inspection through VPP gsteer (ADR-0035). */
export interface InspectionCounters {
  sent: number
  parked: number
  released: number
  /** Originals Suricata did not pass: its drop verdicts. */
  dropped: number
  released_unhealthy: number
  dropped_unhealthy: number
  bypass_unhealthy: number
  overflow: number
  duplicate: number
  gso: number
  copy_fail: number
  echo_unmatched: number
  heartbeats: number
}

export interface Inspection {
  /** VPP has the gsteer plugin. */
  available: boolean
  /** Some zone is inspected through gsteer. */
  transport: boolean
  /** Suricata passed a packet or heartbeat in the last 100 ms. */
  healthy: boolean
  fail_closed: boolean
  timeout_ms: number
  /** per_rule: only traffic of rules with an IPS profile is inspected (ADR-0038). */
  interfaces: Array<{ name: string; mode: 'copy' | 'inline'; per_rule?: boolean }>
  counters: InspectionCounters
  /** Flow bypass per IPS profile (ADR-0090): policy and flows bypassed since VPP started. */
  bypass?: Array<{
    profile: string
    after_mb: number
    apps?: string
    by_size: number
    by_app: number
  }> | null
  at: string
}

export interface RuleHitsInfo {
  rules: RuleHit[]
  at: string
  note?: string
}

/** GET /security/blocks: alert-driven blocking (ADR-0054). */
export interface BlocksInfo {
  addresses: BlockedAddress[]
  /** Users blocked by hand (ADR-0067), with where they are logged in now. */
  users: BlockedUser[]
  /** The latest flows alerts blocked, newest first (at most 200). */
  flows: BlockedFlow[]
  stats: BlockStats
  at: string
}

export interface BlockedAddress {
  addr: string
  since: string
  /** Absent: a manual block until unblocked. */
  until?: string
  profile: string
  signature: string
  sid: number
  peer?: string
  /** Blocked by an operator (ADR-0067). */
  manual?: boolean
  reason?: string
  by?: string
}

export interface BlockedUser {
  user: string
  since: string
  until?: string
  reason?: string
  by?: string
  addresses: string[]
}

/** POST /security/blocks/block: exactly one of addr and user. */
export interface BlockRequest {
  addr?: string
  user?: string
  /** 0 or absent: until unblocked. */
  minutes?: number
  reason?: string
}

export interface BlockedFlow {
  at: string
  proto: string
  src: string
  dst: string
  profile: string
  signature: string
  sid: number
  severity: number
}

export interface BlockStats {
  considered: number
  flows_blocked: number
  not_found: number
  other_profile: number
  duplicates: number
  exceptions: number
  dropped: number
  errors: number
}

export interface ConnectionKey {
  proto: number
  /** Inside address:port */
  inside: string
  /** Remote (external) address:port */
  remote: string
  /** Source firewall: the session to close. */
  session?: string
}

/** One live connection (GET /api/v1/firewall/connections): through NAT, or, with the session
 * firewall v2, any other (source firewall: no translation or counters; inside is the side that
 * opened it). */
export interface Connection extends ConnectionKey {
  outside: string
  packets: number
  bytes: number
  idle_seconds: number
  /** Port forward (static mapping). */
  static: boolean
  source: 'nat' | 'firewall'
  src_zone?: string
  dst_zone?: string
  /** Rule id, default / intra:<zone>, or alg. */
  rule?: string
  rule_name?: string
  state?: string
}

export interface ConnectionsInfo {
  connections: Connection[]
  at: string
  note?: string
}

/** GencoreOS A/B slots (ADR-0081), GET /system/os. */
export interface OSSlot {
  name: string
  bootname: string
  state: string
  boot_status?: string
  version?: string
  installed_at?: string
}

export interface OSUpdateOutcome {
  version: string
  from_slot: string
  booted: string
  rolled_back: boolean
  installed_at: string
}

export interface OSStatus {
  available: boolean
  booted?: string
  primary?: string
  compatible?: string
  slots?: OSSlot[]
  installing: boolean
  started?: string
  version?: string
  reboot_pending: boolean
  error?: string
  last_update?: OSUpdateOutcome
}

/** GET /analytics/retention (TEL-15, ADR-0110). */
export interface RetentionDataset {
  id: string
  /** The configuration's value; 0 = as installed. */
  configured_days: number
  effective_days: number
  bytes: number
  rows: number
  oldest?: string
  bytes_per_day: number
}

export interface RetentionStatus {
  datasets: RetentionDataset[]
  disk_free: number
  disk_total: number
  growth?: number
  /** At today's rate the disk is full in so many days (0: everything fits). */
  days_to_full?: number
  last_error?: string
}

/** telemetry.reports[] (TEL-15, ADR-0111). */
export interface ReportTemplate {
  name: string
  title?: string
  sections?: string[]
  clients?: string[]
  users?: string[]
  zones?: string[]
  top?: number
  schedule?: 'daily' | 'weekly' | 'monthly'
  formats?: Array<'pdf' | 'csv'>
  to?: string[]
  disabled?: boolean
}

export interface ReportDelivery {
  name: string
  schedule: string
  last_period?: string
  last_sent?: string
  last_error?: string
  next_due?: string
}

/** A device an operator approved (network access control, ADR-0112). */
export interface DeviceApproval {
  mac: string
  name?: string
  by: string
  at: string
  expires?: string
}

/** A captive-portal login. */
export interface PortalSession {
  id: string
  mac?: string
  addr: string
  user: string
  /** directory or radius */
  method: string
  since: string
  expires: string
}

/** A device in a controlled zone. */
export interface AccessDevice {
  mac: string
  addrs: string[]
  status: 'pending' | 'approved' | 'logged_in' | 'exempt'
  approval?: DeviceApproval
  session?: PortalSession
}

/** GET /access. */
export interface AccessStatus {
  enabled: boolean
  mode?: string
  devices: AccessDevice[]
  sessions: PortalSession[]
}

/** GET /api/v1/nat/cgnat: deterministic CGNAT mappings (FW-11, ADR-0140, RFC 7422). */
export interface CGNATMapping {
  rule: string
  rule_id: string
  subscribers: string
  pool: string
  subscriber_count: number
  per_address: number
  ports_per_subscriber: number
  first_port: number
  session_limit: number
  installed: boolean
  sessions: number
  sessions_per_subscriber_max: number
}

export interface CGNATSession {
  inside_port: number
  outside_port: number
  remote: string
  state: string
}

export interface CGNATBlock {
  rule: string
  subscriber: string
  address: string
  first_port: number
  last_port: number
  sessions?: CGNATSession[]
}

export interface CGNATStatus {
  available: boolean
  mappings: CGNATMapping[]
  lookup?: CGNATBlock
  blocks?: CGNATBlock[]
}

/** GET /api/v1/system/boot-security (OS-10, ADR-0131). */
export interface BootSecurityStatus {
  uefi: boolean
  secure_boot: 'on' | 'off' | 'setup' | 'unknown'
  lockdown?: string
  mok_enrolled?: boolean
  shim_on_esp?: boolean
  tpm: { present: boolean; version?: number }
  data: {
    managed: boolean
    state?: 'encrypted' | 'plain'
    unlock?: 'tpm2' | 'recovery-key' | 'none'
    policy?: string
    created_this_boot?: boolean
    resealed?: string
    recovery_key?: string
    recovery_key_pending: boolean
    detail?: string
  }
  cpu_isolation?: {
    mode: 'kernel' | 'runtime' | 'none'
    isolated?: string
    housekeeping?: string
    not_applied?: string[]
  }
  notes?: string[]
}
