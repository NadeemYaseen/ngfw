import { ApiError } from '../api/client'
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

export interface CallOptions {
  method?: string
  body?: unknown
  query?: Record<string, string | number | undefined>
  quiet401?: boolean
}

/** Calls the Central API with the session cookie; returns parsed JSON (undefined for 204). */
export async function call<T>(path: string, opts: CallOptions = {}): Promise<T> {
  const method = (opts.method ?? 'GET').toUpperCase()
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (opts.body !== undefined) headers['Content-Type'] = 'application/json'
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
      body: opts.body === undefined ? undefined : JSON.stringify(opts.body),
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

export type Role = 'auditor' | 'operator' | 'admin'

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
  restricted: boolean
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

export interface Provider {
  id: string
  name: string
}

export const api = {
  me: () => call<Me>('/api/v1/auth/me', { quiet401: true }),
  login: (username: string, password: string, otp?: string) =>
    call<{ restricted: boolean }>('/api/v1/auth/login', {
      method: 'POST',
      body: { username, password, otp: otp || undefined },
      quiet401: true,
    }),
  logout: () => call<void>('/api/v1/auth/logout', { method: 'POST' }),
  providers: () => call<Provider[]>('/api/v1/auth/oidc/providers', { quiet401: true }),
  groups: () => call<Group[]>('/api/v1/groups'),
  createGroup: (name: string, description: string) =>
    call<Group>('/api/v1/groups', { method: 'POST', body: { name, description } }),
  devices: () => call<Device[]>('/api/v1/devices'),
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
}
