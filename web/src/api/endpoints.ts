import type { PatchOp } from './appconfig'
import { api, attachmentName, request } from './client'
import type {
  OSStatus,
  APIKey,
  AnalyticsAlertDetail,
  AnalyticsApplications,
  RuleHistory,
  AnalyticsClient,
  AnalyticsClientDetail,
  AnalyticsDashboard,
  AnalyticsSession,
  AnalyticsFlow,
  AnalyticsL2Event,
  ZeekRecord,
  ZeekStatus,
  AnalyticsSignature,
  ReportDelivery,
  ReportTemplate,
  RetentionStatus,
  AnalyticsUser,
  AnalyticsUserDetail,
  AuditPage,
  AuditVerify,
  BackupManifest,
  BandwidthStatus,
  BlockRequest,
  BlocksInfo,
  BuildInfo,
  CandidateResponse,
  CGNATStatus,
  CentralInfo,
  LicenseStatus,
  BootSecurityStatus,
  ConfigDiff,
  ConfigDocument,
  ConfigStatus,
  ConfigVersion,
  Connection,
  ConnectionKey,
  ConnectionsInfo,
  DataplaneSnapshot,
  DenyLogStatus,
  GfwV2Status,
  FactoryResetResponse,
  HardwareInfo,
  HealthResponse,
  Inspection,
  LiveClients,
  LiveRates,
  LoginResponse,
  MFAEnrollResponse,
  MFAStatus,
  NATLogPage,
  RestoreResponse,
  Role,
  RuleHitsInfo,
  RulesetsInfo,
  ThreatFeedsInfo,
  URLCategoriesInfo,
  WebActivity,
  EmailActivity,
  DNSBlocks,
  SavedView,
  WebReport,
  FileActivity,
  Session,
  SessionInfo,
  SetupStatus,
  Snapshot,
  UpdatesInfo,
  MirrorStatus,
  UserInfo,
  ValidateResponse,
  VersionList,
  AppsLive,
  AccessStatus,
  DeviceApproval,
} from './types'

const base = '/api/v1'

export const auth = {
  /** The caller's saved views of an explorer (UI-06, ADR-0155). */
  views: (view: string) =>
    api<{ views: SavedView[] }>(`${base}/auth/views/${encodeURIComponent(view)}`),
  putViews: (view: string, views: SavedView[]) =>
    api<{ views: SavedView[] }>(`${base}/auth/views/${encodeURIComponent(view)}`, {
      method: 'PUT',
      body: { views },
    }),
  setupStatus: () => api<SetupStatus>(`${base}/auth/setup`, { quiet401: true }),
  setup: (username: string, password: string) =>
    api<void>(`${base}/auth/setup`, {
      method: 'POST',
      body: { username, password },
      quiet401: true,
    }),
  login: (username: string, password: string, otp?: string) =>
    api<LoginResponse>(`${base}/auth/login`, {
      method: 'POST',
      body: otp ? { username, password, otp } : { username, password },
      quiet401: true,
    }),
  mfaStatus: () => api<MFAStatus>(`${base}/auth/mfa`),
  mfaEnroll: () => api<MFAEnrollResponse>(`${base}/auth/mfa/enroll`, { method: 'POST' }),
  mfaConfirm: (code: string) =>
    api<MFAStatus>(`${base}/auth/mfa/confirm`, { method: 'POST', body: { code } }),
  mfaDisable: (password: string, code: string) =>
    api<void>(`${base}/auth/mfa`, { method: 'DELETE', body: { password, code } }),
  resetMfa: (name: string) =>
    api<void>(`${base}/auth/users/${encodeURIComponent(name)}/mfa`, { method: 'DELETE' }),
  logout: () => api<void>(`${base}/auth/logout`, { method: 'POST', quiet401: true }),
  session: () => api<SessionInfo>(`${base}/auth/session`, { quiet401: true }),
  changePassword: (current_password: string, new_password: string) =>
    api<void>(`${base}/auth/password`, { method: 'PUT', body: { current_password, new_password } }),
  users: () => api<{ users: UserInfo[] }>(`${base}/auth/users`),
  resetPassword: (name: string, new_password: string) =>
    api<void>(`${base}/auth/users/${encodeURIComponent(name)}/password`, {
      method: 'PUT',
      body: { new_password },
    }),
  revokeSessions: (name: string) =>
    api<void>(`${base}/auth/users/${encodeURIComponent(name)}/sessions`, { method: 'DELETE' }),
  sessions: () => api<{ sessions: Session[] }>(`${base}/auth/sessions`),
  apiKeys: () => api<{ keys: APIKey[] }>(`${base}/auth/api-keys`),
  createApiKey: (body: { name: string; role: Role; description?: string; ttl?: string }) =>
    api<{ key: APIKey; token: string }>(`${base}/auth/api-keys`, { method: 'POST', body }),
  deleteApiKey: (id: string) =>
    api<void>(`${base}/auth/api-keys/${encodeURIComponent(id)}`, { method: 'DELETE' }),
}

export const config = {
  status: () => api<ConfigStatus>(`${base}/config/status`),
  running: () => api<ConfigDocument>(`${base}/config/running`),
  candidate: () => api<CandidateResponse>(`${base}/config/candidate`),
  replaceCandidate: (doc: unknown) =>
    api<CandidateResponse>(`${base}/config/candidate`, { method: 'PUT', body: doc }),
  discardCandidate: () => api<void>(`${base}/config/candidate`, { method: 'DELETE' }),
  patchCandidate: (ops: PatchOp[]) =>
    api<CandidateResponse>(`${base}/config/candidate`, {
      method: 'PATCH',
      raw: { body: JSON.stringify(ops), contentType: 'application/json-patch+json' },
    }),
  validate: () => api<ValidateResponse>(`${base}/config/validate`, { method: 'POST' }),
  commit: (body: { message?: string; confirm_timeout?: string }) =>
    api<ConfigVersion>(`${base}/config/commit`, { method: 'POST', body }),
  confirm: () => api<ConfigVersion>(`${base}/config/confirm`, { method: 'POST' }),
  rollback: (n: number, message?: string) =>
    api<ConfigVersion>(`${base}/config/rollback/${n}`, { method: 'POST', body: { message } }),
  versions: (limit = 100, before?: number) =>
    api<VersionList>(`${base}/config/versions`, { query: { limit, before } }),
  version: (n: number) => api<ConfigDocument>(`${base}/config/versions/${n}`),
  diff: (from?: number, to?: number) =>
    api<ConfigDiff>(`${base}/config/diff`, { query: { from, to } }),
  export: async () => {
    const res = await request(`${base}/config/export`)
    return { blob: await res.blob(), name: attachmentName(res, 'config.json') }
  },
  snapshots: () => api<{ snapshots: Snapshot[] }>(`${base}/config/snapshots`),
  createSnapshot: (name: string, note?: string) =>
    api<Snapshot>(`${base}/config/snapshots`, { method: 'POST', body: { name, note } }),
  deleteSnapshot: (name: string) =>
    api<void>(`${base}/config/snapshots/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  restoreSnapshot: (name: string) =>
    api<CandidateResponse>(`${base}/config/snapshots/${encodeURIComponent(name)}/restore`, {
      method: 'POST',
    }),
}

export const system = {
  version: () => api<BuildInfo>(`${base}/system/version`),
  /** Third-party notices as text, opened in a new tab (the session cookie authenticates GETs). */
  noticesUrl: `${base}/system/notices`,
  health: () => api<HealthResponse>(`${base}/system/health`),
  dataplane: () => api<DataplaneSnapshot>(`${base}/system/dataplane`),
  dataplaneRates: (after: number) =>
    api<LiveRates>(`${base}/system/dataplane/rates?after=${after}`),
  hardware: () => api<HardwareInfo>(`${base}/system/hardware`),
  central: () => api<CentralInfo>(`${base}/system/central`),
  setOverride: (enabled: boolean, reason: string) =>
    api<CentralInfo>(`${base}/system/central/override`, {
      method: 'PUT',
      body: { enabled, reason: reason || undefined },
    }),
  license: () => api<LicenseStatus>(`${base}/system/license`),
  bootSecurity: () => api<BootSecurityStatus>(`${base}/system/boot-security`),
  recoveryKey: () => api<{ key: string }>(`${base}/system/boot-security/recovery-key`),
  confirmRecoveryKey: () =>
    api<void>(`${base}/system/boot-security/recovery-key`, { method: 'DELETE' }),
  updateESP: () => api<{ output: string }>(`${base}/system/boot-security/esp`, { method: 'POST' }),
  installLicense: (license: string) =>
    api<LicenseStatus>(`${base}/system/license`, { method: 'PUT', body: { license } }),
  removeLicense: () => api<LicenseStatus>(`${base}/system/license`, { method: 'DELETE' }),
  updates: () => api<UpdatesInfo>(`${base}/system/updates`),
  rebootForUpdate: () => api<void>(`${base}/system/updates/reboot`, { method: 'POST' }),
  checkUpdates: () => api<MirrorStatus>(`${base}/system/updates/check`, { method: 'POST' }),
  installUpdate: (target: string) =>
    api<void>(`${base}/system/updates/install`, { method: 'POST', body: { target } }),
  /** GencoreOS slots and local updates (ADR-0081). */
  os: () => api<OSStatus>(`${base}/system/os`),
  osInstall: (bundle: Blob) =>
    api<{ version: string }>(`${base}/system/os/install`, {
      method: 'POST',
      raw: { body: bundle, contentType: 'application/octet-stream' },
    }),
  osReboot: () => api<void>(`${base}/system/os/reboot`, { method: 'POST' }),
  supportBundle: async () => {
    const res = await request(`${base}/system/support-bundle`, { method: 'POST' })
    return { blob: await res.blob(), name: attachmentName(res, 'gencore-support.tar.gz') }
  },
  backup: async (body: {
    include_secrets?: boolean
    include_history?: boolean
    passphrase?: string
    password?: string
  }) => {
    const res = await request(`${base}/system/backup`, { method: 'POST', body })
    return { blob: await res.blob(), name: attachmentName(res, 'backup.gencore.json') }
  },
  inspectBackup: (bundle: string) =>
    api<BackupManifest>(`${base}/system/backup/inspect`, {
      method: 'POST',
      raw: { body: bundle, contentType: 'application/json' },
    }),
  restore: (
    bundle: string,
    opts: {
      mode: 'candidate' | 'commit'
      secrets: boolean
      api_keys: boolean
      passphrase?: string
    },
  ) =>
    api<RestoreResponse>(`${base}/system/restore`, {
      method: 'POST',
      raw: { body: bundle, contentType: 'application/json' },
      query: { mode: opts.mode, secrets: opts.secrets, api_keys: opts.api_keys },
      headers: opts.passphrase ? { 'X-Backup-Passphrase': opts.passphrase } : undefined,
    }),
  factoryReset: (password: string, message?: string) =>
    api<FactoryResetResponse>(`${base}/system/factory-reset`, {
      method: 'POST',
      body: { password, confirm: 'RESET', message },
    }),
}

export const audit = {
  list: (limit = 100, before?: number) =>
    api<AuditPage>(`${base}/audit`, { query: { limit, before } }),
  verify: () => api<AuditVerify>(`${base}/audit/verify`),
}

export type ExplorerQuery = Record<string, string | number | undefined>

export const analytics = {
  dashboard: (window: string) =>
    api<AnalyticsDashboard>(`${base}/analytics/dashboard`, { query: { window } }),
  flows: (q: ExplorerQuery) =>
    api<{ flows: AnalyticsFlow[]; next_before?: number }>(`${base}/analytics/flows`, { query: q }),
  sessions: (q: ExplorerQuery) =>
    api<{ sessions: AnalyticsSession[]; next_before?: number }>(`${base}/analytics/sessions`, {
      query: q,
    }),
  retention: () => api<RetentionStatus>(`${base}/analytics/retention`),
  signatures: (window: string) =>
    api<{ signatures: AnalyticsSignature[] }>(`${base}/analytics/signatures`, {
      query: { window },
    }),
  zeek: (q: ExplorerQuery) =>
    api<{ log: string; records: ZeekRecord[]; next_before?: number }>(`${base}/analytics/zeek`, {
      query: q,
    }),
  l2Events: (q: ExplorerQuery) =>
    api<{ events: AnalyticsL2Event[]; next_before?: number }>(`${base}/analytics/l2-events`, {
      query: q,
    }),
  alerts: (q: ExplorerQuery) =>
    api<{ alerts: AnalyticsAlertDetail[]; next_before?: number }>(`${base}/analytics/alerts`, {
      query: q,
    }),
  applications: (window: string) =>
    api<AnalyticsApplications>(`${base}/analytics/applications`, { query: { window } }),
  ruleHits: (window: string) =>
    api<RuleHistory>(`${base}/analytics/rule-hits`, { query: { window } }),
  natLog: (q: ExplorerQuery) => api<NATLogPage>(`${base}/analytics/nat-log`, { query: q }),
  liveClients: (limit: number, ip?: string) =>
    api<LiveClients>(`${base}/analytics/live/clients`, { query: { limit, ip } }),
  clients: (q: ExplorerQuery) =>
    api<{ clients: AnalyticsClient[] }>(`${base}/analytics/clients`, { query: q }),
  users: (q: ExplorerQuery) =>
    api<{ users: AnalyticsUser[] }>(`${base}/analytics/users`, { query: q }),
  user: (user: string, window: string) =>
    api<AnalyticsUserDetail>(`${base}/analytics/users/${encodeURIComponent(user)}`, {
      query: { window },
    }),
  client: (ip: string, window: string) =>
    api<AnalyticsClientDetail>(`${base}/analytics/clients/${encodeURIComponent(ip)}`, {
      query: { window },
    }),
  clientWeb: (ip: string, window: string, q: string, category: string) =>
    api<WebActivity>(`${base}/analytics/clients/${encodeURIComponent(ip)}/web`, {
      query: { window, q: q || undefined, category: category || undefined },
    }),
  clientEmail: (ip: string, window: string, q: string) =>
    api<EmailActivity>(`${base}/analytics/clients/${encodeURIComponent(ip)}/email`, {
      query: { window, q: q || undefined },
    }),
  /** What the resolver blocked (ADR-0153); ip: one client. */
  dnsBlocks: (window: string, ip?: string, q?: string) =>
    api<DNSBlocks>(`${base}/analytics/dns/blocks`, {
      query: { window, ip: ip || undefined, q: q || undefined },
    }),
  /** What TLS inspection did (ADR-0181 §6); ip: one client. */
  webInspected: (window: string, ip?: string, q?: string) =>
    api<WebInspected>(`${base}/analytics/web/inspected`, {
      query: { window, ip: ip || undefined, q: q || undefined },
    }),
  /** Web activity of all clients (TEL-14); site: also list who visited it. */
  web: (query: Record<string, string | undefined>) =>
    api<WebReport>(`${base}/analytics/web`, { query }),
  clientFiles: (ip: string, window: string, q: string) =>
    api<FileActivity>(`${base}/analytics/clients/${encodeURIComponent(ip)}/files`, {
      query: { window, q: q || undefined },
    }),
}

/** Live firewall state from the data plane (FW-05, ADR-0030). */
/** Configuration secrets (write-only values) and WireGuard keys (DP-07, ADR-0040). */
export const secrets = {
  list: () =>
    api<{
      secrets: Array<{ id: string; referenced_by: string[] }>
      /** How values are kept at rest (SEC-05, ADR-0124). */
      protection?: {
        protection: 'tpm' | 'file'
        tpm_present: boolean
        detail?: string
        encrypted: number
        plaintext: number
      }
    }>(`${base}/secrets`),
  set: (id: string, value: string) =>
    api<void>(`${base}/secrets/${encodeURIComponent(id)}`, { method: 'PUT', body: { value } }),
  remove: (id: string) =>
    api<void>(`${base}/secrets/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  wireguardGenerate: (id: string) =>
    api<{ id: string; public_key: string }>(
      `${base}/secrets/${encodeURIComponent(id)}/wireguard-key`,
      { method: 'POST', body: {} },
    ),
  wireguardPublic: (id: string) =>
    api<{ id: string; public_key: string }>(
      `${base}/secrets/${encodeURIComponent(id)}/wireguard-key`,
    ),
  vpnStatus: () =>
    api<{
      ipsec: Array<{
        name: string
        interface: string
        up: boolean
        state?: string
        remote?: string
        established_seconds?: number
      }>
      ipsec_clients?: Array<{
        user: string
        address: string
        remote: string
        established_seconds: number
      }>
      ipsec_problems?: string[]
      wireguard: Array<{
        interface: string
        public_key: string
        established: boolean
        endpoint?: string
        latest_handshake_seconds?: number
      }>
      at: string
    }>(`${base}/vpn/status`),
  ipsecCA: () => api<{ pem: string }>(`${base}/vpn/ipsec/ca`),
  /** The TLS inspection CA clients install (ADR-0181 §4); its key stays on the appliance. */
  tlsCA: () => api<TLSInspectionCA>(`${base}/security/tls-inspection/ca`),
  tlsCAImport: (certPem: string, keyPem: string) =>
    api<TLSInspectionCA>(`${base}/security/tls-inspection/ca`, {
      method: 'PUT',
      body: { cert_pem: certPem, key_pem: keyPem },
    }),
  tlsCARenew: () =>
    api<TLSInspectionCA>(`${base}/security/tls-inspection/ca/renew`, { method: 'POST' }),
  ipsecDisconnect: (user: string) =>
    api<void>(`${base}/vpn/ipsec/clients/${encodeURIComponent(user)}/disconnect`, {
      method: 'POST',
    }),
  openvpnStatus: () =>
    api<{
      configured: boolean
      running: boolean
      clients: Array<{
        id: number
        user: string
        address: string
        virtual?: string
        bytes_in: number
        bytes_out: number
        since: string
        cipher?: string
      }>
    }>(`${base}/vpn/openvpn`),
  /** GET /vpn/openvpn/profile: the .ovpn every user imports (audited). */
  openvpnProfile: async () => {
    const res = await request(`${base}/vpn/openvpn/profile`)
    return { blob: await res.blob(), name: attachmentName(res, 'gencore.ovpn') }
  },
  openvpnDisconnect: (id: number) =>
    api<void>(`${base}/vpn/openvpn/clients/${id}/disconnect`, { method: 'POST' }),
  /** GET /network/pppoe-server/accounting?format=csv: the records of a period as CSV. */
  pppoeServerAccountingCSV: async (from: string, to: string) => {
    const q = new URLSearchParams({ from, to, format: 'csv' })
    const res = await request(`${base}/network/pppoe-server/accounting?${q.toString()}`)
    return { blob: await res.blob(), name: attachmentName(res, 'pppoe-accounting.csv') }
  },
  pppoeServerDisconnect: (iface: string) =>
    api<void>(`${base}/network/pppoe-server/sessions/${encodeURIComponent(iface)}/disconnect`, {
      method: 'POST',
    }),
  wireguardKeyPair: () =>
    api<{ private_key: string; public_key: string; preshared_key: string }>(
      `${base}/vpn/wireguard/keypair`,
      { method: 'POST' },
    ),
}

export const firewall = {
  ruleHits: () => api<RuleHitsInfo>(`${base}/firewall/rule-hits`),
  connections: () => api<ConnectionsInfo>(`${base}/firewall/connections`),
  inspection: () => api<Inspection>(`${base}/firewall/inspection`),
  appsLive: () => api<AppsLive>(`${base}/firewall/applications/live`),
  denyLog: () => api<DenyLogStatus>(`${base}/firewall/deny-log`),
  gfwV2: () => api<GfwV2Status>(`${base}/firewall/v2`),
  /** CGNAT mappings; query: { subscriber } or { address, port } for a lookup (ADR-0140). */
  cgnat: (query: Record<string, string> = {}) => {
    const q = new URLSearchParams(query).toString()
    return api<CGNATStatus>(`${base}/nat/cgnat${q ? `?${q}` : ''}`)
  },
  bandwidth: () => api<BandwidthStatus>(`${base}/firewall/bandwidth`),
  rulesets: () => api<RulesetsInfo>(`${base}/security/rulesets`),
  threatFeeds: () => api<ThreatFeedsInfo>(`${base}/security/threat-feeds`),
  zeek: () => api<ZeekStatus>(`${base}/security/zeek`),
  urlCategories: () => api<URLCategoriesInfo>(`${base}/security/url-categories`),
  blocks: () => api<BlocksInfo>(`${base}/security/blocks`),
  access: () => api<AccessStatus>(`${base}/access`),
  approveDevice: (a: { mac: string; name?: string; hours?: number }) =>
    api<DeviceApproval>(`${base}/access/devices/${encodeURIComponent(a.mac)}/approve`, {
      method: 'POST',
      body: { name: a.name, hours: a.hours },
    }),
  revokeDevice: (mac: string) =>
    api<void>(`${base}/access/devices/${encodeURIComponent(mac)}`, { method: 'DELETE' }),
  endPortalSession: (id: string) =>
    api<void>(`${base}/access/sessions/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  unblock: (addr: string) =>
    api<void>(`${base}/security/blocks/unblock`, { method: 'POST', body: { addr } }),
  unblockUser: (user: string) =>
    api<void>(`${base}/security/blocks/unblock`, { method: 'POST', body: { user } }),
  block: (b: BlockRequest) =>
    api<void>(`${base}/security/blocks/block`, { method: 'POST', body: b }),
  closeClient: (ip: string) =>
    api<{ closed: number; failed: number }>(`${base}/firewall/connections/close-client`, {
      method: 'POST',
      body: { ip },
    }),
  close: (c: Connection | ConnectionKey) =>
    api<void>(`${base}/firewall/connections/close`, {
      method: 'POST',
      body: c.session
        ? { proto: c.proto, inside: c.inside, remote: c.remote, session: c.session }
        : { proto: c.proto, inside: c.inside, remote: c.remote },
    }),
}

/** Reports (TEL-15, ADR-0111). */
export const reports = {
  run: async (body: {
    report: ReportTemplate
    period?: string
    date?: string
    format?: 'pdf' | 'csv'
  }) => {
    const res = await request(`${base}/reports/run`, { method: 'POST', body })
    const fallback = body.format === 'csv' ? 'report-csv.zip' : 'report.pdf'
    return { blob: await res.blob(), name: attachmentName(res, fallback) }
  },
  send: (name: string) =>
    api<{ period: string; to: string[] }>(`${base}/reports/${encodeURIComponent(name)}/send`, {
      method: 'POST',
    }),
  status: () => api<{ reports: ReportDelivery[] }>(`${base}/reports/status`),
}

/** GET /api/v1/security/tls-inspection/ca. */
export interface TLSInspectionCA {
  pem: string
  subject: string
  sha256: string
  expires: string
}

/** A record of the TLS inspection proxy: a connection (method empty) or a decrypted request. */
export interface WebInspectedRecord {
  ts: number
  client: string
  server: string
  sni: string
  action: 'decrypt' | 'bypass' | 'block'
  reason?: string
  category?: string
  method?: string
  url?: string
  status?: number
  bytes?: number
}

export interface WebInspectedCount {
  key: string
  connections: number
  requests: number
}

/** GET /api/v1/analytics/web/inspected. */
export interface WebInspected {
  window: string
  ip?: string
  sites: WebInspectedCount[]
  clients: WebInspectedCount[]
  actions: WebInspectedCount[]
  recent: WebInspectedRecord[]
  detail_window?: string
}
