import { ApiError, attachmentName, saveBlob } from '../api/client'
import type { ApiProblem } from '../api/types'

/** Central's CSRF header and the readable cookie that carries the token (ADR-0016/0017). */
export const CSRF_HEADER = 'X-Gencore-CSRF'
const CSRF_COOKIE = 'gc_csrf'
export const UNAUTHORIZED_EVENT = 'gc:central-unauthorized'

function csrf(): string | null {
  for (const part of document.cookie.split(';')) {
    const [k, ...v] = part.trim().split('=')
    if (k === CSRF_COOKIE) return decodeURIComponent(v.join('='))
  }
  return null
}

/** The header naming the tenant a provider principal works in (ADR-0136). */
export const TENANT_HEADER = 'X-Gencore-Tenant'
const TENANT_KEY = 'gc_tenant'

function readTenant(): string | null {
  try {
    return sessionStorage.getItem(TENANT_KEY)
  } catch {
    return null
  }
}

let selectedTenant: string | null = readTenant()

/** The tenant a provider principal chose (null: the default tenant). */
export function currentTenant(): string | null {
  return selectedTenant
}

/** Chooses the tenant later calls run in (null: the default tenant); kept for the browser tab. */
export function selectTenant(id: string | null): void {
  selectedTenant = id
  try {
    if (id) sessionStorage.setItem(TENANT_KEY, id)
    else sessionStorage.removeItem(TENANT_KEY)
  } catch {
    // Storage unavailable: the choice lasts until the page reloads.
  }
}

export interface CallOptions {
  method?: string
  body?: unknown
  /** A body that is not JSON. */
  raw?: { body: Blob; contentType: string }
  query?: Record<string, string | number | undefined>
  quiet401?: boolean
  /** The tenant to ask about before a sign-in chose one. */
  tenant?: string
  /** Do not ask for a re-authentication on auth.reauth_required (the re-authentication calls). */
  noReauth?: boolean
}

/**
 * Asks the user to confirm their identity for a sensitive change (ADR-0159): resolves true once
 * the session re-authenticated, false when the user cancelled. Registered by ReauthProvider.
 */
export type ReauthHandler = (methods: string[]) => Promise<boolean>

let reauthHandler: ReauthHandler | null = null
let reauthPending: Promise<boolean> | null = null

/** Registers (or with null removes) the re-authentication prompt. */
export function setReauthHandler(h: ReauthHandler | null): void {
  reauthHandler = h
}

/**
 * Calls the Central API with the session cookie; returns parsed JSON (undefined for 204). A
 * sensitive change on an old session (403 auth.reauth_required) asks the user to re-authenticate
 * and is sent once more; concurrent ones share one prompt.
 */
export async function call<T>(path: string, opts: CallOptions = {}): Promise<T> {
  try {
    return await callOnce<T>(path, opts)
  } catch (err) {
    if (
      opts.noReauth ||
      !reauthHandler ||
      !(err instanceof ApiError) ||
      err.status !== 403 ||
      err.code !== 'auth.reauth_required'
    )
      throw err
    reauthPending ??= reauthHandler(err.body?.reauth_methods ?? ['password']).finally(() => {
      reauthPending = null
    })
    if (!(await reauthPending)) throw err
    return callOnce<T>(path, { ...opts, noReauth: true })
  }
}

async function callOnce<T>(path: string, opts: CallOptions): Promise<T> {
  const method = (opts.method ?? 'GET').toUpperCase()
  const headers: Record<string, string> = { Accept: 'application/json' }
  const tenant = opts.tenant ?? selectedTenant
  if (tenant) headers[TENANT_HEADER] = tenant
  if (opts.raw) headers['Content-Type'] = opts.raw.contentType
  else if (opts.body !== undefined) headers['Content-Type'] = 'application/json'
  if (method !== 'GET' && method !== 'HEAD') {
    const token = csrf()
    if (token) headers[CSRF_HEADER] = token
  }
  let url = path
  if (opts.query) {
    const qs = new URLSearchParams()
    for (const [k, v] of Object.entries(opts.query))
      if (v !== undefined && v !== '') qs.set(k, String(v))
    if (qs.toString()) url += `?${qs}`
  }
  let res: Response
  try {
    res = await fetch(url, {
      method,
      headers,
      body: opts.raw?.body ?? (opts.body === undefined ? undefined : JSON.stringify(opts.body)),
      credentials: 'same-origin',
    })
  } catch (err) {
    throw new ApiError(0, undefined, err instanceof Error ? err.message : 'network error')
  }
  if (res.status === 204) return undefined as T
  const isJSON = (res.headers.get('Content-Type') ?? '').includes('json')
  const data: unknown = isJSON ? await res.json().catch(() => undefined) : undefined
  if (!res.ok) {
    if (res.status === 401 && !opts.quiet401) window.dispatchEvent(new Event(UNAUTHORIZED_EVENT))
    throw new ApiError(res.status, data as ApiProblem | undefined, res.statusText)
  }
  return data as T
}

/** Downloads a file with the session's tenant. */
export async function download(path: string, fallback: string): Promise<void> {
  const headers: Record<string, string> = {}
  if (selectedTenant) headers[TENANT_HEADER] = selectedTenant
  const res = await fetch(path, { headers, credentials: 'same-origin' })
  if (!res.ok) {
    if (res.status === 401) window.dispatchEvent(new Event(UNAUTHORIZED_EVENT))
    const data: unknown = await res.json().catch(() => undefined)
    throw new ApiError(res.status, data as ApiProblem | undefined, res.statusText)
  }
  saveBlob(await res.blob(), attachmentName(res, fallback))
}

export type Role = 'ipdr' | 'auditor' | 'operator' | 'admin'

/** When the session counts as authenticated from (step-up, ADR-0159). */
export interface ReauthResult {
  authenticated_at: string
  valid_for: number
}

/** The step-up sign-in at an identity provider, returning to the current page. */
export function ssoReauthURL(returnTo: string): string {
  return `/api/v1/auth/reauth/sso?return_to=${encodeURIComponent(returnTo)}`
}

export interface Binding {
  role: Role
  group_id: string | null
}

export interface Me {
  kind: 'user' | 'token'
  id: string
  name: string
  role: Role | ''
  bindings: Binding[]
  mfa_enabled: boolean
  totp_enabled?: boolean
  security_keys?: number
  restricted: boolean
  /** A principal of the provider operating Central (not bound to one tenant). */
  provider?: boolean
  /** The tenant a tenant principal belongs to; null for provider principals. */
  tenant_id?: string | null
  /** The tenant this session works in now. */
  tenant?: string
  /** The tenants the caller may work in. */
  tenants?: TenantRef[]
}

export interface TenantRef {
  id: string
  name: string
  default: boolean
  disabled: boolean
}

/** A customer of the provider operating Central (ADR-0136). */
export interface Tenant extends TenantRef {
  description: string
  created_by: string
  created_at: string
  updated_at: string
  devices: number
  users: number
}

export interface TenantInput {
  name: string
  description?: string
  disabled?: boolean
}

/** User and token routes: the current tenant's, or the provider's own accounts. */
const accounts = (provider: boolean) => (provider ? '/api/v1/provider' : '/api/v1')

/** A registered WebAuthn security key (ADR-0024). */
export interface SecurityKey {
  id: string
  name: string
  created_at: string
  last_used_at: string | null
  /** Signs in without a password (ADR-0108). */
  passkey: boolean
  /** The model the key proved at registration (ADR-0115); absent without attestation. */
  aaguid?: string
  attestation?: string
  authenticator?: string
}

/** One of Central's SAML key pairs (ADR-0114). */
export interface SAMLKeyInfo {
  sha256: string
  created_at: string
  not_after: string
  expiring: boolean
}

/** The state of the SAML key rotation (ADR-0114). */
export interface SAMLKeys {
  current: SAMLKeyInfo
  next: SAMLKeyInfo | null
  previous: SAMLKeyInfo | null
  retire_at: string | null
  metadata_url: string
}

/** Which security keys and passkeys may be registered (ADR-0115). */
export interface AttestationPolicy {
  require_attestation: boolean
  allowed_aaguids: string[]
  download_metadata: boolean
}

/** The FIDO Metadata Service blob Central holds (ADR-0115). */
export interface FIDOMetadata {
  loaded: boolean
  number?: number
  next_update?: string
  loaded_at?: string
  source?: 'download' | 'upload'
  entries: number
  current: boolean
  url: string
}

export interface WebAuthnBegin {
  challenge_id: string
  options: unknown
}

export interface Group {
  id: string
  name: string
  description: string
  devices: number
}

export interface DeviceConfigState {
  desired_version: number
  applied_version: number
  status: 'none' | 'pending' | 'applied' | 'failed'
  error?: string
  drift: boolean
}

export interface Device {
  id: string
  name: string
  serial: string
  group_id: string | null
  labels: Record<string, string>
  status: 'pending' | 'active' | 'disabled'
  agent_version: string
  running_version: number
  last_seen: string | null
  hostname: string
  awaiting_approval: boolean
  cert_not_after: string | null
  health: { healthy: boolean; checks?: Record<string, string> }
  config: DeviceConfigState
  /** Set while the appliance's operator refuses Central changes (ADR-0023). */
  local_override?: LocalOverride | null
  /** The device's part in an HA pair, as last reported (ADR-0122); null standalone. */
  ha?: HAState | null
}

export interface HAState {
  role: 'primary' | 'secondary'
  state: 'active' | 'standby' | 'partial' | 'unknown'
  peer?: string
  since: string
  in_sync: boolean
  sync_error?: string
}

export interface LocalOverride {
  since: string
  by: string
  reason?: string
}

export interface EnrollToken {
  id: string
  name: string
  group_id: string | null
  max_uses: number
  uses: number
  auto_approve: boolean
  expires_at: string
  created_by: string
}

export interface CreatedEnrollToken extends EnrollToken {
  secret: string
  ca_fingerprint: string
  command: string
}

export interface ConfigVersion {
  version: number
  content_hash: string
  author: string
  message: string
  redeploy_of: number | null
  not_before: string
  created_at: string
}

export interface ConfigProblem {
  path: string
  code: string
  message: string
  severity: 'error' | 'warning'
}

export interface Preview {
  document: unknown
  content_hash: string
  problems: ConfigProblem[]
  diff?: { from: number; to: number; unified: string }
}

/** A provider's group (claim or attribute value) → role binding. */
export interface IdPMapping {
  claim: string
  role: Role
  group_id: string | null
}

/** An OIDC identity provider (admin view; the client secret is write-only). */
export interface OIDCProvider {
  id: string
  name: string
  issuer: string
  client_id: string
  has_client_secret: boolean
  scopes: string[]
  username_claim: string
  groups_claim: string
  mappings: IdPMapping[]
  trust_idp_mfa: boolean
  enabled: boolean
  created_at: string
  /** Register at the IdP; empty until Central's public URL is configured. */
  redirect_uri: string
}

export interface OIDCProviderInput {
  name: string
  issuer: string
  client_id: string
  /** Omit to keep, '' to remove. */
  client_secret?: string
  scopes?: string[]
  username_claim?: string
  groups_claim?: string
  mappings?: IdPMapping[]
  trust_idp_mfa?: boolean
  enabled?: boolean
}

export interface IdPCertificate {
  subject: string
  not_after: string
  sha256: string
}

/** A SAML identity provider (admin view). */
export interface SAMLProvider {
  id: string
  name: string
  metadata_xml: string
  entity_id: string
  username_attribute: string
  email_attribute: string
  display_name_attribute: string
  groups_attribute: string
  mappings: IdPMapping[]
  trust_idp_mfa: boolean
  enabled: boolean
  created_at: string
  sso_url: string
  certificates: IdPCertificate[]
  sp_entity_id: string
  acs_url: string
}

export interface SAMLProviderInput {
  name: string
  metadata_xml: string
  username_attribute?: string
  email_attribute?: string
  display_name_attribute?: string
  groups_attribute?: string
  mappings?: IdPMapping[]
  trust_idp_mfa?: boolean
  enabled?: boolean
}

/** A federated sign-in option (OIDC or SAML, ADR-0017/ADR-0025). */
export interface Provider {
  id: string
  name: string
  protocol: 'oidc' | 'saml'
  /** Same-origin path that starts the sign-in; takes ?return_to=. */
  start_path: string
}

/** A secret Central distributes (ADR-0106); the value is write-only. */
export interface CentralSecret {
  name: string
  description: string
  version: number
  updated_at: string
  updated_by: string
  /** Devices whose desired configuration references it. */
  devices: number
}

export interface Template {
  id: string
  name: string
  description: string
  document: unknown
  defaults: Record<string, unknown>
  revision: number
  updated_by: string
  updated_at: string
}

/** Address, service and application objects and schedules shared by packages (ADR-0161). */
export interface ObjectLibrary {
  id: string
  name: string
  description: string
  document: unknown
  revision: number
  updated_by: string
  updated_at: string
  created_at: string
}

export interface PolicyPackage {
  id: string
  name: string
  description: string
  document: unknown
  /** Shared object libraries the package uses, in order (ADR-0161). */
  libraries: string[]
  revision: number
  updated_by: string
  updated_at: string
}

export interface Assignment {
  template_id: string | null
  package_id: string | null
  variables: Record<string, unknown>
  overrides?: unknown
}

export interface DeployResult {
  device_id: string
  name: string
  version?: ConfigVersion
  error?: string
  problems?: ConfigProblem[]
}

export interface User {
  id: string
  username: string
  display_name: string
  email: string
  source: 'local' | 'oidc' | 'saml'
  disabled: boolean
  mfa_enabled: boolean
  locked_until: string | null
  last_login: string | null
  bindings: Binding[]
  /** The tenant of a tenant user; null for the provider's own users. */
  tenant_id?: string | null
}

export interface AuditEntry {
  seq: number
  ts: string
  actor: string
  method: string
  action: string
  target: string
  result: 'success' | 'failure' | 'denied'
  status: number
  src_ip: string
}

export interface AuditQuery {
  actor?: string
  action?: string
  result?: string
}

export interface Compliance {
  users: number
  disabled_users: number
  admins_without_mfa: number
  require_admin_mfa: boolean
  api_tokens_without_expiry: number
  auto_approve_enrollment_tokens: number
  changes_30d: number
  denied_30d: number
  devices: number
  devices_with_drift: number
  devices_with_failed_config: number
  device_certs_expiring_30d: number
  devices_offline_24h: number
  audit_entries: number
  security_keys_unattested: number
  require_attestation: boolean
  security_keys_compromised: number
  fido_metadata_stale: boolean
  saml_cert_expiring: boolean
}

/** URL of a filtered audit export: the current tenant's chain, or the provider's own. */
export function auditExportUrl(
  format: 'csv' | 'ndjson',
  filter: AuditQuery,
  provider = false,
): string {
  const qs = new URLSearchParams({ format })
  for (const [k, v] of Object.entries(filter)) if (v) qs.set(k, v)
  return `${accounts(provider)}/audit/export?${qs}`
}

/**
 * Downloads an audit export. It is fetched rather than linked so the request carries the
 * tenant header of a provider principal working in another tenant.
 */
export async function downloadAuditExport(
  format: 'csv' | 'ndjson',
  filter: AuditQuery,
  provider = false,
): Promise<void> {
  const headers: Record<string, string> = {}
  if (selectedTenant) headers[TENANT_HEADER] = selectedTenant
  const res = await fetch(auditExportUrl(format, filter, provider), {
    headers,
    credentials: 'same-origin',
  })
  if (!res.ok) {
    const data: unknown = await res.json().catch(() => undefined)
    throw new ApiError(res.status, data as ApiProblem | undefined, res.statusText)
  }
  const url = URL.createObjectURL(await res.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = `audit.${format === 'csv' ? 'csv' : 'ndjson'}`
  a.click()
  URL.revokeObjectURL(url)
}

/** A router of another maker that sends IPDR records (ADR-0183 §10). */
export interface Router {
  id: string
  name: string
  description: string
  addresses: string[]
  enabled: boolean
  settings: {
    syslog?: '' | 'mikrotik' | 'juniper'
    nat_router?: string
    radius: boolean
    api?: { address?: string; port?: number; tls: boolean; user: string; pin?: string }
  }
  status: {
    last_nat?: string
    last_login?: string
    records: number
    ignored: number
    unreadable: number
    last_unread?: string
    polled_at?: string
    poll_error?: string
    sessions: number
    leases: number
  }
}

export interface RouterList {
  listen: { syslog?: string; radius?: string; netflow: boolean }
  unknown: {
    address: string
    kind: string
    reason: string
    last_seen: string
    packets: number
  }[]
  routers: Router[]
}

export interface RouterInput {
  name: string
  description?: string
  addresses: string[]
  enabled: boolean
  syslog: '' | 'mikrotik' | 'juniper'
  nat_router: string
  radius: boolean
  radius_secret?: string
  api?: {
    user: string
    password?: string
    tls: boolean
    address: string
    port: number
    forget_pin: boolean
  }
}

export interface RouterSnippet {
  title: string
  where: string
  text: string
}

export interface Firing {
  rule_id: string
  rule_name: string
  kind: string
  severity: 'critical' | 'warning' | 'info'
  subject: string
  subject_name: string
  value: number
  firing_since: string
}

export interface AlertRule {
  id: string
  name: string
  kind: string
  params: Record<string, unknown>
  group_id: string | null
  severity: 'critical' | 'warning' | 'info'
  channel_ids: string[]
  enabled: boolean
}

export interface AlertChannel {
  id: string
  name: string
  kind: 'webhook' | 'email' | 'syslog'
  config: Record<string, unknown>
  has_secret: boolean
  enabled: boolean
}

export interface AlertEvent {
  id: number
  ts: string
  rule_name: string
  subject_name: string
  transition: 'firing' | 'resolved' | 'test'
  severity: string
  message: string
  channel_name: string
  delivered: boolean
  error: string
}

export interface ReleaseCustom {
  class: string
  version: string
  compatible?: string[]
  min_agent_version?: string
  channel: string
  reboot?: boolean
}

export interface ReleaseTarget {
  path: string
  length: number
  sha256: string
  custom: ReleaseCustom
  available: boolean
}

export interface ReleaseRole {
  role: string
  version: number
  expires_at: string
  created_at: string
  created_by: string
}

export interface ReleaseStatus {
  configured: boolean
  online_key_id?: string
  roles: ReleaseRole[]
}

export interface RolloutStage {
  percent: number
  soak_minutes: number
}

/** A group's configuration deployed stage by stage (ADR-0160). */
export interface ConfigRollout {
  id: string
  group_id: string
  name: string
  message: string
  stages: RolloutStage[]
  max_failures: number
  max_failure_percent: number
  maintenance_window: MaintenanceWindow | null
  status: 'running' | 'paused' | 'completed' | 'cancelled'
  stage: number
  stage_started_at: string
  status_reason: string
  created_by: string
  created_at: string
  updated_at: string
}

export interface ConfigRolloutInput {
  name: string
  message: string
  stages: RolloutStage[]
  max_failures?: number
  max_failure_percent?: number
  maintenance_window?: MaintenanceWindow
}

export type ConfigRolloutDeviceState = 'deployed' | 'applied' | 'failed' | 'invalid' | 'superseded'

export interface ConfigRolloutDevice {
  device_id: string
  name: string
  stage: number
  version: number
  state: ConfigRolloutDeviceState
  detail: string
  deployed_at: string
  finished_at?: string
}

export interface ConfigRolloutDetail extends ConfigRollout {
  summary: {
    devices: number
    in_stage: number
    waiting: number
    deployed: number
    applied: number
    failed: number
    invalid: number
    superseded: number
  }
  devices: ConfigRolloutDevice[]
}

export interface MaintenanceWindow {
  /** Weekdays, 0 = Sunday. */
  days: number[]
  start: string
  duration_minutes: number
  time_zone: string
}

export type RolloutStatus = 'running' | 'paused' | 'completed' | 'cancelled'

export interface Rollout {
  id: string
  name: string
  target: string
  class: string
  version: string
  group_id: string | null
  stages: RolloutStage[]
  max_failures: number
  max_failure_percent: number
  maintenance_window: MaintenanceWindow | null
  allow_downgrade: boolean
  reboot: boolean
  status: RolloutStatus
  stage: number
  stage_started_at: string
  status_reason: string
  created_by: string
  created_at: string
  updated_at: string
}

export interface RolloutInput {
  name: string
  target: string
  group_id?: string
  stages: RolloutStage[]
  max_failures?: number
  max_failure_percent?: number
  maintenance_window?: MaintenanceWindow
  allow_downgrade?: boolean
  reboot?: boolean
}

export interface RolloutDevice {
  device_id: string
  device_name: string
  state: string
  detail: string
  version: string
  reboot_pending: boolean
  updated_at: string
}

export interface RolloutDetail extends Rollout {
  summary: {
    eligible: number
    in_stage: number
    installed: number
    failed: number
    rejected: number
    in_progress: number
    pending: number
  }
  devices: RolloutDevice[]
}

/** A fleet report template (ADR-0116). */
export interface ReportTemplateInput {
  name: string
  title: string
  sections: string[]
  clients: string[]
  users: string[]
  zones: string[]
  top: number
  formats: ('pdf' | 'csv')[]
  /** null: the whole fleet. */
  group_id: string | null
  /** Narrows the scope to these devices; empty: every device of the scope. */
  device_ids: string[]
  schedule: '' | 'daily' | 'weekly' | 'monthly'
  timezone: string
  channel_ids: string[]
  paused: boolean
}

export interface CentralReport extends ReportTemplateInput {
  id: string
  created_by: string
  created_at: string
  updated_at: string
  last_period: string
  last_attempt_at: string | null
  last_sent_at: string | null
  last_error: string
}

export interface ReportRunRequest {
  template?: ReportTemplateInput
  period?: string
  date?: string
  format?: 'pdf' | 'csv'
}

/** Posts a report run and returns the file (PDF or CSV zip). */
async function runReport(
  path: string,
  body: ReportRunRequest,
): Promise<{ blob: Blob; name: string }> {
  const headers: Record<string, string> = {
    Accept: 'application/pdf, application/zip, application/json',
    'Content-Type': 'application/json',
  }
  const token = csrf()
  if (token) headers[CSRF_HEADER] = token
  let res: Response
  try {
    res = await fetch(path, {
      method: 'POST',
      headers,
      body: JSON.stringify(body),
      credentials: 'same-origin',
    })
  } catch (err) {
    throw new ApiError(0, undefined, err instanceof Error ? err.message : 'network error')
  }
  if (!res.ok) {
    const data: unknown = await res.json().catch(() => undefined)
    if (res.status === 401) window.dispatchEvent(new Event(UNAUTHORIZED_EVENT))
    throw new ApiError(res.status, data as ApiProblem | undefined, res.statusText)
  }
  const cd = res.headers.get('Content-Disposition') ?? ''
  const m = /filename="?([^";]+)"?/.exec(cd)
  const fallback = body.format === 'csv' ? 'report-csv.zip' : 'report.pdf'
  return { blob: await res.blob(), name: m ? m[1] : fallback }
}

/** Licence states (DOC-04, ADR-0132). */
export type LicenseState =
  'unlicensed' | 'not_yet_valid' | 'valid' | 'expiring' | 'grace' | 'expired'

/** A licence file Central holds, with its state now (GET /api/v1/licenses). */
export interface CentralLicense {
  id: string
  kind: 'appliance' | 'fleet'
  customer: string
  tier: string
  appliances: number
  device_ids: string[]
  features: string[]
  issued_at: string
  not_before: string
  expires_at: string
  grace_days: number
  dev: boolean
  dev_key: boolean
  key_id: string
  sha256: string
  uploaded_at: string
  uploaded_by: string
  assigned: number
  status: { state: LicenseState; days_left?: number; warnings: string[] }
}

/** GET /api/v1/licensing: Central's own licence position. */
export interface LicensingStatus {
  state: LicenseState
  enforced: boolean
  capacity?: number
  managed: number
  fleet: string[]
  warnings: string[]
  device_licenses: Record<string, number>
  unlicensed: number
}

export interface LicenseAssignment {
  device_id: string
  device_name: string
  license_id: string
  assigned_at: string
  assigned_by: string
}

export const api = {
  me: () => call<Me>('/api/v1/auth/me', { quiet401: true }),
  login: (username: string, password: string, otp?: string) =>
    call<{ restricted: boolean }>('/api/v1/auth/login', {
      method: 'POST',
      body: { username, password, otp: otp || undefined },
      quiet401: true,
    }),
  /** redirect: the IdP's single logout URL after a SAML sign-in (ADR-0109). */
  logout: () => call<{ redirect?: string } | undefined>('/api/v1/auth/logout', { method: 'POST' }),
  /** Step-up re-authentication of the session (ADR-0159). */
  reauth: (password: string, otp?: string) =>
    call<ReauthResult>('/api/v1/auth/reauth', {
      method: 'POST',
      body: { password, otp: otp || undefined },
      noReauth: true,
    }),
  reauthWebauthnBegin: (password?: string) =>
    call<WebAuthnBegin>('/api/v1/auth/reauth/webauthn/begin', {
      method: 'POST',
      body: { password: password || undefined },
      noReauth: true,
    }),
  reauthWebauthnFinish: (challenge_id: string, credential: unknown) =>
    call<ReauthResult>('/api/v1/auth/reauth/webauthn/finish', {
      method: 'POST',
      body: { challenge_id, credential },
      noReauth: true,
    }),
  webauthnLoginBegin: (username: string, password: string) =>
    call<WebAuthnBegin>('/api/v1/auth/login/webauthn/begin', {
      method: 'POST',
      body: { username, password },
      quiet401: true,
    }),
  webauthnLoginFinish: (challenge_id: string, credential: unknown) =>
    call<{ restricted: boolean }>('/api/v1/auth/login/webauthn/finish', {
      method: 'POST',
      body: { challenge_id, credential },
      quiet401: true,
    }),
  securityKeys: () => call<SecurityKey[]>('/api/v1/auth/mfa/webauthn'),
  registerKeyBegin: (passkey = false) =>
    call<WebAuthnBegin>(
      `/api/v1/auth/mfa/webauthn/register/begin${passkey ? '?passkey=true' : ''}`,
      { method: 'POST' },
    ),
  registerKeyFinish: (challenge_id: string, name: string, credential: unknown, passkey = false) =>
    call<SecurityKey>('/api/v1/auth/mfa/webauthn/register/finish', {
      method: 'POST',
      body: { challenge_id, name, credential, ...(passkey ? { passkey } : {}) },
    }),
  loginOptions: () => call<{ passkeys: boolean }>('/api/v1/auth/login-options', { quiet401: true }),
  passkeyLoginBegin: () =>
    call<WebAuthnBegin>('/api/v1/auth/login/passkey/begin', { method: 'POST', quiet401: true }),
  passkeyLoginFinish: (challenge_id: string, credential: unknown) =>
    call<{ restricted: boolean }>('/api/v1/auth/login/passkey/finish', {
      method: 'POST',
      body: { challenge_id, credential },
      quiet401: true,
    }),
  deleteKey: (id: string, password: string) =>
    call<void>(`/api/v1/auth/mfa/webauthn/${id}`, { method: 'DELETE', body: { password } }),
  totpSetup: () =>
    call<{ secret: string; uri: string }>('/api/v1/auth/mfa/totp', { method: 'POST' }),
  totpConfirm: (code: string) =>
    call<void>('/api/v1/auth/mfa/totp/confirm', { method: 'POST', body: { code } }),
  totpDisable: (password: string) =>
    call<void>('/api/v1/auth/mfa/totp', { method: 'DELETE', body: { password } }),
  providers: () => call<Provider[]>('/api/v1/auth/sso-providers', { quiet401: true }),
  groups: () => call<Group[]>('/api/v1/groups'),
  createGroup: (name: string, description: string) =>
    call<Group>('/api/v1/groups', { method: 'POST', body: { name, description } }),
  devices: () => call<Device[]>('/api/v1/devices'),
  licensing: () => call<LicensingStatus>('/api/v1/licensing'),
  licenses: () => call<CentralLicense[]>('/api/v1/licenses'),
  addLicense: (license: string) =>
    call<CentralLicense>('/api/v1/licenses', { method: 'POST', body: { license } }),
  deleteLicense: (id: string) =>
    call<void>(`/api/v1/licenses/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  licenseAssignments: () => call<LicenseAssignment[]>('/api/v1/license-assignments'),
  assignLicense: (deviceId: string, licenseId: string) =>
    call<LicenseAssignment>(`/api/v1/devices/${deviceId}/license`, {
      method: 'PUT',
      body: { license_id: licenseId },
    }),
  unassignLicense: (deviceId: string) =>
    call<void>(`/api/v1/devices/${deviceId}/license`, { method: 'DELETE' }),
  device: (id: string) => call<Device>(`/api/v1/devices/${id}`),
  approve: (id: string) => call<Device>(`/api/v1/devices/${id}/approve`, { method: 'POST' }),
  setDeviceStatus: (id: string, status: 'active' | 'disabled') =>
    call<Device>(`/api/v1/devices/${id}`, { method: 'PATCH', body: { status } }),
  preview: (id: string) =>
    call<Preview>(`/api/v1/devices/${id}/config/preview`, { method: 'POST' }),
  deploy: (id: string, message: string) =>
    call<ConfigVersion>(`/api/v1/devices/${id}/config/deploy`, {
      method: 'POST',
      body: { message },
    }),
  versions: (id: string) => call<ConfigVersion[]>(`/api/v1/devices/${id}/config/versions`),
  redeploy: (id: string, n: number, message: string) =>
    call<ConfigVersion>(`/api/v1/devices/${id}/config/versions/${n}/redeploy`, {
      method: 'POST',
      body: { message },
    }),
  enrollTokens: () => call<EnrollToken[]>('/api/v1/enrollment-tokens'),
  createEnrollToken: (body: {
    name: string
    group_id: string | null
    ttl_hours: number
    max_uses: number
  }) => call<CreatedEnrollToken>('/api/v1/enrollment-tokens', { method: 'POST', body }),
  revokeEnrollToken: (id: string) =>
    call<void>(`/api/v1/enrollment-tokens/${id}`, { method: 'DELETE' }),

  secrets: () => call<CentralSecret[]>('/api/v1/secrets'),
  putSecret: (name: string, body: { value: string; description: string }) =>
    call<CentralSecret>(`/api/v1/secrets/${encodeURIComponent(name)}`, { method: 'PUT', body }),
  deleteSecret: (name: string) =>
    call<void>(`/api/v1/secrets/${encodeURIComponent(name)}`, { method: 'DELETE' }),
  templates: () => call<Template[]>('/api/v1/templates'),
  saveTemplate: (
    id: string | null,
    body: {
      name: string
      description: string
      document: unknown
      defaults: Record<string, unknown>
    },
  ) =>
    id
      ? call<Template>(`/api/v1/templates/${id}`, { method: 'PUT', body })
      : call<Template>('/api/v1/templates', { method: 'POST', body }),
  deleteTemplate: (id: string) => call<void>(`/api/v1/templates/${id}`, { method: 'DELETE' }),
  packages: () => call<PolicyPackage[]>('/api/v1/policy-packages'),
  getPackage: (id: string) => call<PolicyPackage>(`/api/v1/policy-packages/${id}`),
  savePackage: (
    id: string | null,
    body: {
      name: string
      description: string
      document: unknown
      libraries: string[]
      /** The revision the edit started from: a newer one is a 409 (ADR-0162). */
      base_revision?: number
    },
  ) =>
    id
      ? call<PolicyPackage>(`/api/v1/policy-packages/${id}`, { method: 'PUT', body })
      : call<PolicyPackage>('/api/v1/policy-packages', { method: 'POST', body }),
  deletePackage: (id: string) => call<void>(`/api/v1/policy-packages/${id}`, { method: 'DELETE' }),
  libraries: () => call<ObjectLibrary[]>('/api/v1/object-libraries'),
  saveLibrary: (
    id: string | null,
    body: { name: string; description: string; document: unknown },
  ) =>
    id
      ? call<ObjectLibrary>(`/api/v1/object-libraries/${id}`, { method: 'PUT', body })
      : call<ObjectLibrary>('/api/v1/object-libraries', { method: 'POST', body }),
  deleteLibrary: (id: string) => call<void>(`/api/v1/object-libraries/${id}`, { method: 'DELETE' }),
  groupConfig: (id: string) => call<Assignment>(`/api/v1/groups/${id}/config`),
  setGroupConfig: (id: string, a: Assignment) =>
    call<Assignment>(`/api/v1/groups/${id}/config`, { method: 'PUT', body: a }),
  deviceConfig: (id: string) => call<Assignment>(`/api/v1/devices/${id}/config`),
  setDeviceConfig: (id: string, a: Assignment) =>
    call<Assignment>(`/api/v1/devices/${id}/config`, { method: 'PUT', body: a }),
  /** Staged configuration rollouts of a group (ADR-0160). */
  configRollouts: (groupId: string) =>
    call<ConfigRollout[]>(`/api/v1/groups/${groupId}/config/rollouts`),
  configRollout: (groupId: string, id: string) =>
    call<ConfigRolloutDetail>(`/api/v1/groups/${groupId}/config/rollouts/${id}`),
  createConfigRollout: (groupId: string, input: ConfigRolloutInput) =>
    call<ConfigRollout>(`/api/v1/groups/${groupId}/config/rollouts`, {
      method: 'POST',
      body: input,
    }),
  configRolloutAction: (groupId: string, id: string, action: 'pause' | 'resume' | 'cancel') =>
    call<ConfigRollout>(`/api/v1/groups/${groupId}/config/rollouts/${id}/${action}`, {
      method: 'POST',
    }),
  groupDeploy: (id: string, message: string) =>
    call<DeployResult[]>(`/api/v1/groups/${id}/config/deploy`, {
      method: 'POST',
      body: { message },
    }),

  tenants: () => call<Tenant[]>('/api/v1/tenants'),
  createTenant: (body: TenantInput) => call<Tenant>('/api/v1/tenants', { method: 'POST', body }),
  updateTenant: (id: string, body: TenantInput) =>
    call<Tenant>(`/api/v1/tenants/${id}`, { method: 'PUT', body }),
  deleteTenant: (id: string) => call<void>(`/api/v1/tenants/${id}`, { method: 'DELETE' }),

  users: (provider = false) => call<User[]>(`${accounts(provider)}/users`),
  oidcProviders: () => call<OIDCProvider[]>('/api/v1/oidc-providers'),
  saveOIDCProvider: (id: string | null, body: OIDCProviderInput) =>
    id
      ? call<OIDCProvider>(`/api/v1/oidc-providers/${id}`, { method: 'PUT', body })
      : call<OIDCProvider>('/api/v1/oidc-providers', { method: 'POST', body }),
  deleteOIDCProvider: (id: string) =>
    call<void>(`/api/v1/oidc-providers/${id}`, { method: 'DELETE' }),
  samlProviders: () => call<SAMLProvider[]>('/api/v1/saml-providers'),
  samlKeys: () => call<SAMLKeys>('/api/v1/saml/sp-keys'),
  samlKeyStep: (step: 'prepare' | 'activate' | 'cancel' | 'retire') =>
    call<SAMLKeys>(`/api/v1/saml/sp-keys/${step}`, { method: 'POST' }),
  attestationPolicy: () => call<AttestationPolicy>('/api/v1/settings/webauthn-attestation'),
  setAttestationPolicy: (p: AttestationPolicy) =>
    call<AttestationPolicy>('/api/v1/settings/webauthn-attestation', { method: 'PUT', body: p }),
  fidoMetadata: () => call<FIDOMetadata>('/api/v1/settings/fido-metadata'),
  uploadFidoMetadata: (blob: string) =>
    call<FIDOMetadata>('/api/v1/settings/fido-metadata', { method: 'PUT', body: { blob } }),
  refreshFidoMetadata: () =>
    call<FIDOMetadata>('/api/v1/settings/fido-metadata/refresh', { method: 'POST' }),
  saveSAMLProvider: (id: string | null, body: SAMLProviderInput) =>
    id
      ? call<SAMLProvider>(`/api/v1/saml-providers/${id}`, { method: 'PUT', body })
      : call<SAMLProvider>('/api/v1/saml-providers', { method: 'POST', body }),
  deleteSAMLProvider: (id: string) =>
    call<void>(`/api/v1/saml-providers/${id}`, { method: 'DELETE' }),
  createUser: (
    body: {
      username: string
      display_name: string
      password: string
      bindings: Binding[]
    },
    provider = false,
  ) => call<User>(`${accounts(provider)}/users`, { method: 'POST', body }),
  setUserDisabled: (id: string, disabled: boolean, provider = false) =>
    call<User>(`${accounts(provider)}/users/${id}`, { method: 'PATCH', body: { disabled } }),
  setBindings: (id: string, bindings: Binding[], provider = false) =>
    call<User>(`${accounts(provider)}/users/${id}/bindings`, { method: 'PUT', body: bindings }),
  resetMfa: (id: string, provider = false) =>
    call<void>(`${accounts(provider)}/users/${id}/mfa`, { method: 'DELETE' }),
  deleteUser: (id: string, provider = false) =>
    call<void>(`${accounts(provider)}/users/${id}`, { method: 'DELETE' }),

  audit: (before?: number, filter: AuditQuery = {}, provider = false) =>
    call<{ entries: AuditEntry[] }>(`${accounts(provider)}/audit`, {
      query: { before, limit: 100, ...filter },
    }),
  compliance: () => call<Compliance>('/api/v1/compliance'),
  activeAlerts: () => call<Firing[]>('/api/v1/alerts'),
  alertEvents: () => call<AlertEvent[]>('/api/v1/alerts/events', { query: { limit: 200 } }),
  alertRules: () => call<AlertRule[]>('/api/v1/alert-rules'),
  createAlertRule: (body: {
    name: string
    kind: string
    params: Record<string, unknown>
    severity: string
    group_id: string | null
    channel_ids: string[]
  }) => call<AlertRule>('/api/v1/alert-rules', { method: 'POST', body }),
  deleteAlertRule: (id: string) => call<void>(`/api/v1/alert-rules/${id}`, { method: 'DELETE' }),
  alertChannels: () => call<AlertChannel[]>('/api/v1/alert-channels'),
  createAlertChannel: (body: { name: string; kind: string; config: unknown; secret?: string }) =>
    call<AlertChannel>('/api/v1/alert-channels', { method: 'POST', body }),
  flowCollector: () => call<FlowCollectorStatus>('/api/v1/flow-collector'),
  routers: () => call<RouterList>('/api/v1/ipdr-routers'),
  saveRouter: (id: string | undefined, body: RouterInput) =>
    id
      ? call<Router>(`/api/v1/ipdr-routers/${id}`, { method: 'PUT', body })
      : call<Router>('/api/v1/ipdr-routers', { method: 'POST', body }),
  deleteRouter: (id: string) => call<void>(`/api/v1/ipdr-routers/${id}`, { method: 'DELETE' }),
  testRouter: (id: string) =>
    call<{ sessions: number; leases: number; error?: string }>(`/api/v1/ipdr-routers/${id}/test`, {
      method: 'POST',
    }),
  routerConfig: (id: string, address: string) =>
    call<RouterSnippet[]>(`/api/v1/ipdr-routers/${id}/config`, { query: { address } }),
  flowSources: () => call<FlowSource[]>('/api/v1/flow-sources'),
  flowSource: (id: string) => call<FlowSource>(`/api/v1/flow-sources/${id}`),
  createFlowSource: (body: FlowSourceInput) =>
    call<FlowSource>('/api/v1/flow-sources', { method: 'POST', body }),
  updateFlowSource: (id: string, body: FlowSourceInput) =>
    call<FlowSource>(`/api/v1/flow-sources/${id}`, { method: 'PUT', body }),
  deleteFlowSource: (id: string) => call<void>(`/api/v1/flow-sources/${id}`, { method: 'DELETE' }),
  setFlowSourceSNMP: (id: string, body: SNMPInput) =>
    call<FlowSource>(`/api/v1/flow-sources/${id}/snmp`, { method: 'PUT', body }),
  deleteFlowSourceSNMP: (id: string) =>
    call<void>(`/api/v1/flow-sources/${id}/snmp`, { method: 'DELETE' }),
  pollFlowSourceSNMP: (id: string) =>
    call<void>(`/api/v1/flow-sources/${id}/snmp/poll`, { method: 'POST' }),
  flowSourceTraffic: (id: string, hours: number) =>
    call<FlowTraffic>(`/api/v1/flow-sources/${id}/traffic`, { query: { hours } }),
  reportTemplates: () => call<CentralReport[]>('/api/v1/report-templates'),
  createReportTemplate: (r: ReportTemplateInput) =>
    call<CentralReport>('/api/v1/report-templates', { method: 'POST', body: r }),
  updateReportTemplate: (id: string, r: ReportTemplateInput) =>
    call<CentralReport>(`/api/v1/report-templates/${id}`, { method: 'PUT', body: r }),
  deleteReportTemplate: (id: string) =>
    call<void>(`/api/v1/report-templates/${id}`, { method: 'DELETE' }),
  runReportTemplate: (id: string, run: ReportRunRequest) =>
    runReport(`/api/v1/report-templates/${id}/run`, run),
  previewReport: (run: ReportRunRequest) => runReport('/api/v1/reports/run', run),
  sendReportTemplate: (id: string) =>
    call<{ period: string; channels: number }>(`/api/v1/report-templates/${id}/send`, {
      method: 'POST',
    }),
  testAlertChannel: (id: string) =>
    call<void>(`/api/v1/alert-channels/${id}/test`, { method: 'POST' }),
  deleteAlertChannel: (id: string) =>
    call<void>(`/api/v1/alert-channels/${id}`, { method: 'DELETE' }),
  releaseStatus: () => call<ReleaseStatus>('/api/v1/releases/status'),
  releaseTargets: () => call<ReleaseTarget[]>('/api/v1/releases/targets'),
  rollouts: () => call<Rollout[]>('/api/v1/rollouts'),
  rollout: (id: string) => call<RolloutDetail>(`/api/v1/rollouts/${id}`),
  createRollout: (body: RolloutInput) =>
    call<Rollout>('/api/v1/rollouts', { method: 'POST', body }),
  transitionRollout: (id: string, action: 'pause' | 'resume' | 'cancel') =>
    call<Rollout>(`/api/v1/rollouts/${id}/${action}`, { method: 'POST' }),
  verifyAudit: (provider = false) =>
    call<{ entries: number; valid: boolean; error?: string }>(`${accounts(provider)}/audit/verify`),
}

/** Parses JSON typed by an operator; returns an error message instead of throwing. */
export function parseJSON(text: string): { value?: unknown; error?: string } {
  if (!text.trim()) return { value: {} }
  try {
    return { value: JSON.parse(text) as unknown }
  } catch (e) {
    return { error: e instanceof Error ? e.message : 'invalid JSON' }
  }
}

/** A router or switch whose NetFlow, IPFIX or sFlow Central collects (TEL-09, ADR-0125). */
export interface FlowSource {
  id: string
  name: string
  description: string
  addresses: string[]
  group_id?: string | null
  /** Override of the exported sampling rate; 0: as exported. */
  sampling_rate: number
  enabled: boolean
  /** Manual interface names by ifIndex. */
  interfaces: Record<string, string>
  snmp?: {
    version: '2c' | '3'
    address?: string
    port?: number
    user?: string
    auth_proto?: string
    priv_proto?: string
    set?: string[]
  } | null
  snmp_interfaces: Record<string, { name: string; alias?: string; mbps?: number }>
  snmp_polled_at?: string | null
  snmp_error?: string
  last_seen?: string | null
  last_flow_types: string[]
  last_sampling: number
  created_at: string
  updated_at: string
}

export interface FlowSourceInput {
  name: string
  description: string
  addresses: string[]
  group_id: string | null
  sampling_rate: number
  enabled: boolean
  interfaces: Record<string, string>
}

export interface SNMPInput {
  version: '2c' | '3'
  address?: string
  port?: number
  community?: string
  user?: string
  auth_proto?: string
  auth_pass?: string
  priv_proto?: string
  priv_pass?: string
}

export interface FlowCollectorStatus {
  enabled: boolean
  listen: { netflow?: string; sflow?: string }
  snmp: boolean
  unknown: Array<{
    address: string
    first_seen: string
    last_seen: string
    packets: number
    kind: 'netflow' | 'sflow'
  }>
  stats?: { packets: number; records: number; dropped: Record<string, number> }
}

export interface FlowTraffic {
  hours: number
  interfaces: Array<{
    if_index: number
    if_name: string
    bytes_in: number
    bytes_out: number
    flows: number
  }>
  conversations: Array<{
    src_addr: string
    dst_addr: string
    proto: number
    dst_port: number
    bytes: number
    packets: number
    flows: number
  }>
}
