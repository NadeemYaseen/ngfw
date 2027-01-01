import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { storage } from '../ipdr/storage'
import { json, mockApi, problem } from '../test/mockApi'
import { CentralApp } from './App'
import { CentralAuthProvider } from './auth'
import type { Me } from './api'

vi.mock('../design/charts/EChart', () => ({
  EChart: ({ ariaLabel }: { ariaLabel: string }) => <div role="img" aria-label={ariaLabel} />,
}))

afterEach(() => vi.unstubAllGlobals())

const user = (role: 'ipdr' | 'operator' | 'admin'): Me => ({
  kind: 'user',
  id: 'u1',
  name: 'ben',
  role,
  bindings: [{ role, group_id: null }],
  mfa_enabled: true,
  restricted: false,
})

const portalMe = (admin: boolean) => ({
  name: 'ben',
  admin,
  users: ['ben'],
  settings: { organisation: 'Example ISP', time_zone: 'UTC' },
})

function renderAt(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <CentralAuthProvider>
          <MemoryRouter initialEntries={[path]}>
            <CentralApp />
          </MemoryRouter>
        </CentralAuthProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
}

describe('IPDR in Central', () => {
  it('signs in at the tenant’s own page and shows the portal alone', async () => {
    let signedIn = false
    const tenant = '6f1c2a3e-1b2c-4d5e-8f90-00000000000b'
    mockApi({
      'GET /api/v1/auth/me': () => (signedIn ? json(user('ipdr')) : problem(401, 'auth.missing')),
      'GET /api/v1/auth/sso-providers': () => json([]),
      'GET /api/v1/auth/login-options': () => json({ passkeys: false }),
      'GET /api/v1/ipdr/branding': () => json({ organisation: 'Example ISP' }),
      'POST /api/v1/auth/login': () => {
        signedIn = true
        return json({ csrf_token: 'x' })
      },
      'GET /api/v1/ipdr/me': () => json(portalMe(false)),
    })
    const fetched = vi.mocked(fetch)
    renderAt(`/ipdr/login?tenant=${tenant}`)
    expect(await screen.findByText('Example ISP · IPDR')).toBeInTheDocument()
    const call = fetched.mock.calls.find(([u]) => String(u).includes('/ipdr/branding'))
    expect((call?.[1]?.headers as Record<string, string>)['X-Gencore-Tenant']).toBe(tenant)
    await userEvent.type(screen.getByLabelText('User name'), 'ben')
    await userEvent.type(screen.getByLabelText('Password'), 'secret')
    await userEvent.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('navigation', { name: 'IPDR pages' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Devices' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Settings' })).not.toBeInTheDocument()
  })

  it('sends a portal user away from the console', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(user('ipdr')),
      'GET /api/v1/ipdr/me': () => json(portalMe(false)),
    })
    renderAt('/devices')
    await waitFor(() => expect(document.querySelector('.ipdr-portal')).not.toBeNull())
  })

  it('shows an administrator the section inside the console, and an operator no entry', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(user('admin')),
      'GET /api/v1/ipdr/me': () => json(portalMe(true)),
    })
    const { unmount } = renderAt('/ipdr')
    expect(await screen.findByRole('link', { name: 'Settings' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Devices' })).toBeInTheDocument()
    unmount()
    mockApi({ 'GET /api/v1/auth/me': () => json(user('operator')) })
    renderAt('/account')
    expect(await screen.findByRole('link', { name: 'Devices' })).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'IPDR' })).not.toBeInTheDocument()
  })
})

describe('Routers', () => {
  it('adds a MikroTik without showing its password again, then shows its configuration', async () => {
    const router = {
      id: 'r1',
      name: 'mt1',
      description: '',
      addresses: ['192.0.2.1'],
      enabled: true,
      settings: { syslog: 'mikrotik', radius: false, api: { tls: true, user: 'ipdr' } },
      status: { records: 0, ignored: 0, unreadable: 0, sessions: 0, leases: 0 },
    }
    let saved = false
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(user('admin')),
      'GET /api/v1/ipdr/me': () => json(portalMe(true)),
      'GET /api/v1/ipdr-routers': () =>
        json({
          listen: { syslog: ':5514', netflow: true },
          unknown: [],
          routers: saved ? [router] : [],
        }),
      'POST /api/v1/ipdr-routers': () => {
        saved = true
        return json(router, 201)
      },
      'GET /api/v1/ipdr-routers/r1/config': () =>
        json([{ title: 'MikroTik: log', where: 'In a terminal.', text: '/system logging add' }]),
    })
    renderAt('/ipdr/routers')
    await userEvent.click(await screen.findByRole('button', { name: 'Add a router' }))
    await userEvent.type(screen.getByLabelText(/^Name/), 'mt1')
    await userEvent.type(screen.getByLabelText(/^Addresses/), '192.0.2.1, 192.0.2.2')
    await userEvent.click(screen.getByLabelText(/Read users and leases/))
    await userEvent.type(screen.getByLabelText(/^Password/), 'pa55')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(saved).toBe(true))
    const post = calls.find((c) => c.method === 'POST')
    expect(post?.body).toMatchObject({
      addresses: ['192.0.2.1', '192.0.2.2'],
      syslog: 'mikrotik',
      api: { user: 'ipdr', password: 'pa55', tls: true },
    })
    await userEvent.type(await screen.findByLabelText(/^Central's address/), '192.0.2.10')
    await userEvent.click(screen.getByRole('button', { name: 'Show' }))
    expect(await screen.findByText('/system logging add')).toBeInTheDocument()
    expect(screen.getByText('Nothing received')).toBeInTheDocument()
  })

  it('computes the disk a log needs', () => {
    expect(storage(2000, 5000, 365, 'both').bytes / 1e9).toBeCloseTo(180.3, 1)
    expect(storage(2000, 5000, 365, 'start').perSecond).toBeCloseTo(115.7, 1)
    expect(storage(2000, 5000, 365, 'blocks').bytes).toBeLessThan(1e9)
  })
})
