import { vi } from 'vitest'

export type Handler = (req: {
  method: string
  url: URL
  body: unknown
  headers: Headers
}) => Response | Promise<Response>

export function json(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json', ...headers },
  })
}

export function problem(
  status: number,
  code: string,
  detail = '',
  extra: Record<string, unknown> = {},
) {
  return new Response(
    JSON.stringify({ type: 'about:blank', title: 'err', status, code, detail, ...extra }),
    {
      status,
      headers: { 'Content-Type': 'application/problem+json' },
    },
  )
}

/**
 * Installs a fetch mock routed by "METHOD /path". Handlers receive the parsed JSON body (when
 * JSON) and the URL. Unmatched requests fail the test loudly.
 */
export function mockApi(routes: Record<string, Handler>) {
  const calls: Array<{
    method: string
    path: string
    query: URLSearchParams
    body: unknown
    headers: Headers
  }> = []
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url,
      'http://localhost',
    )
    const method = (init?.method ?? 'GET').toUpperCase()
    const headers = new Headers(init?.headers)
    let body: unknown = init?.body
    if (typeof body === 'string' && headers.get('Content-Type')?.includes('json')) {
      try {
        body = JSON.parse(body)
      } catch {
        // keep raw
      }
    }
    calls.push({ method, path: url.pathname, query: url.searchParams, body, headers })
    const key = `${method} ${url.pathname}`
    const h = routes[key] ?? routes[`${method} *`]
    if (!h) return problem(404, 'test.unrouted', `no mock for ${key}`)
    return h({ method, url, body, headers })
  })
  vi.stubGlobal('fetch', fetchMock)
  return { calls, fetchMock }
}

export const adminSession = {
  user: 'admin',
  role: 'admin',
  method: 'session',
  csrf_token: 'csrf-1',
  expires_at: '2026-11-15T00:00:00Z',
  permissions: [
    'self',
    'system:read',
    'config:read',
    'config:write',
    'config:commit',
    'audit:read',
    'events:read',
    'analytics:read',
    'capture:read',
    'apikeys:manage',
    'users:manage',
    'system:backup',
    'system:reset',
    'ipdr:use',
    'ipdr:manage',
  ],
}

export const version2 = {
  n: 2,
  hash: 'abc',
  kind: 'commit',
  author: 'admin',
  source: 'api',
  message: 'users',
  created_at: '2026-11-14T10:00:00Z',
  parent: 1,
  result: 'applied',
}
export const version1 = {
  n: 1,
  hash: 'def',
  kind: 'seed',
  author: 'system',
  source: 'system',
  message: 'factory default',
  created_at: '2026-11-14T09:00:00Z',
  parent: 0,
  result: 'seeded',
}
