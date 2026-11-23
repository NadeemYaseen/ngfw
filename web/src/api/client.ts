import type { ApiProblem, Problem } from './types'

/** Error thrown for non-2xx responses; mirrors RFC 9457 problem details from the agent. */
export class ApiError extends Error {
  readonly status: number
  readonly code: string
  readonly detail: string
  readonly problems: Problem[]
  readonly requestId?: string
  readonly body?: ApiProblem

  constructor(status: number, body?: ApiProblem, fallback = '') {
    super(body?.detail || body?.title || fallback || `HTTP ${status}`)
    this.name = 'ApiError'
    this.status = status
    this.code = body?.code ?? (status === 0 ? 'network' : `http.${status}`)
    this.detail = body?.detail ?? fallback
    this.problems = body?.problems ?? []
    this.requestId = body?.request_id
    this.body = body
  }
}

export const CSRF_HEADER = 'X-CSRF-Token'
const CSRF_KEY = 'gc.csrf'

let csrfToken: string | null = null

/** Remembers the CSRF token of the current cookie session (per tab). */
export function setCsrfToken(token: string | null) {
  csrfToken = token
  try {
    if (token) sessionStorage.setItem(CSRF_KEY, token)
    else sessionStorage.removeItem(CSRF_KEY)
  } catch {
    // storage unavailable (private mode); the in-memory copy still works
  }
}

export function getCsrfToken(): string | null {
  if (csrfToken) return csrfToken
  try {
    csrfToken = sessionStorage.getItem(CSRF_KEY)
  } catch {
    csrfToken = null
  }
  return csrfToken
}

/** Fired on window when the agent answers 401 to an authenticated call (session expired). */
export const UNAUTHORIZED_EVENT = 'gc:unauthorized'

export interface RequestOptions {
  method?: string
  body?: unknown
  /** Raw body (string/Blob) with its content type; bypasses JSON encoding. */
  raw?: { body: BodyInit; contentType: string }
  headers?: Record<string, string>
  query?: Record<string, string | number | boolean | undefined>
  /** Do not broadcast 401 (login/session probes). */
  quiet401?: boolean
  signal?: AbortSignal
}

function buildUrl(path: string, query?: RequestOptions['query']) {
  if (!query) return path
  const qs = new URLSearchParams()
  for (const [k, v] of Object.entries(query)) {
    if (v !== undefined && v !== '') qs.set(k, String(v))
  }
  const s = qs.toString()
  return s ? `${path}?${s}` : path
}

const SAFE = new Set(['GET', 'HEAD', 'OPTIONS'])

/** Performs a request against the agent API and returns the Response (checked for 2xx). */
export async function request(path: string, opts: RequestOptions = {}): Promise<Response> {
  const method = (opts.method ?? 'GET').toUpperCase()
  const headers: Record<string, string> = { Accept: 'application/json', ...opts.headers }
  let body: BodyInit | undefined
  if (opts.raw) {
    body = opts.raw.body
    headers['Content-Type'] = opts.raw.contentType
  } else if (opts.body !== undefined) {
    body = JSON.stringify(opts.body)
    headers['Content-Type'] = 'application/json'
  }
  if (!SAFE.has(method)) {
    const csrf = getCsrfToken()
    if (csrf) headers[CSRF_HEADER] = csrf
  }
  let res: Response
  try {
    res = await fetch(buildUrl(path, opts.query), {
      method,
      headers,
      body,
      credentials: 'same-origin',
      signal: opts.signal,
    })
  } catch (err) {
    throw new ApiError(0, undefined, err instanceof Error ? err.message : 'network error')
  }
  if (res.ok) return res
  let problem: ApiProblem | undefined
  const ct = res.headers.get('Content-Type') ?? ''
  if (ct.includes('json')) {
    try {
      problem = (await res.json()) as ApiProblem
    } catch {
      problem = undefined
    }
  }
  if (res.status === 401 && !opts.quiet401) {
    window.dispatchEvent(new Event(UNAUTHORIZED_EVENT))
  }
  throw new ApiError(res.status, problem, res.statusText)
}

/** Request returning parsed JSON (undefined for 204). */
export async function api<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const res = await request(path, opts)
  if (res.status === 204 || res.headers.get('Content-Length') === '0') return undefined as T
  // An empty body (e.g. 202 Accepted without Content-Length) carries no value.
  const text = await res.text()
  return (text ? JSON.parse(text) : undefined) as T
}

/** Reads the filename of an attachment response, with a fallback. */
export function attachmentName(res: Response, fallback: string): string {
  const cd = res.headers.get('Content-Disposition') ?? ''
  const m = /filename="?([^";]+)"?/.exec(cd)
  return m ? m[1] : fallback
}

/** Triggers a browser download of a Blob. */
export function saveBlob(blob: Blob, filename: string) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
