import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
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
