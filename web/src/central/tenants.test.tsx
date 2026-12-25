import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi, problem } from '../test/mockApi'
import { CentralApp } from './App'
import { CentralAuthProvider } from './auth'
import { currentTenant, selectTenant, TENANT_HEADER } from './api'
import type { Me, Tenant, TenantRef, User } from './api'

beforeEach(() => selectTenant(null))
afterEach(() => vi.unstubAllGlobals())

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

const DEF = '00000000-0000-0000-0000-000000000001'
const ACME = '7a1c2a3e-1b2c-4d5e-8f90-0000000000a1'
const refs: TenantRef[] = [
  { id: DEF, name: 'default', default: true, disabled: false },
  { id: ACME, name: 'Acme', default: false, disabled: false },
]
const tenant = (r: TenantRef, devices: number): Tenant => ({
  ...r,
  description: '',
  created_by: 'root',
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
  devices,
  users: 1,
})

const providerMe = (current: string): Me => ({
  kind: 'user',
  id: 'u1',
  name: 'root',
  role: 'admin',
  bindings: [{ role: 'admin', group_id: null }],
  mfa_enabled: true,
  restricted: false,
  provider: true,
  tenant_id: null,
  tenant: current,
  tenants: refs,
})

const user = (name: string, tenantID: string | null): User => ({
  id: name,
  username: name,
  display_name: '',
  email: '',
  source: 'local',
  disabled: false,
  mfa_enabled: false,
  locked_until: null,
  last_login: null,
  bindings: [{ role: 'admin', group_id: null }],
  tenant_id: tenantID,
})

describe('Central › Tenants (CEN-09)', () => {
  it('lists tenants, creates one and switches the session to it', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/me': ({ headers }) => json(providerMe(headers.get(TENANT_HEADER) ?? DEF)),
      'GET /api/v1/tenants': () => json([tenant(refs[0], 3), tenant(refs[1], 0)]),
      'POST /api/v1/tenants': ({ body }) =>
        json(
          tenant({ id: 'new', name: (body as Tenant).name, default: false, disabled: false }, 0),
          201,
        ),
      'GET /api/v1/devices': () => json([]),
    })
    const u = userEvent.setup()
    renderAt('/tenants')
    expect(await screen.findByText('Acme')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Tenants' })).toBeInTheDocument()

    await u.click(screen.getByRole('button', { name: 'New tenant' }))
    const dlg = within(await screen.findByRole('dialog'))
    await u.type(dlg.getByLabelText(/^Name/), 'Globex')
    await u.click(dlg.getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(calls.find((c) => c.method === 'POST')?.body).toEqual({
        name: 'Globex',
        description: '',
      }),
    )

    // Working in Acme sends its id on every later call; the default tenant sends none.
    await u.click(screen.getByRole('button', { name: 'Work in this tenant' }))
    await waitFor(() => expect(currentTenant()).toBe(ACME))
    await waitFor(() =>
      expect(
        calls.some((c) => c.path === '/api/v1/auth/me' && c.headers.get(TENANT_HEADER) === ACME),
      ).toBe(true),
    )
    await u.selectOptions(await screen.findByLabelText('Tenant'), 'default')
    await waitFor(() => expect(currentTenant()).toBeNull())
  })

  it('manages provider accounts and the current tenant’s separately', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(providerMe(DEF)),
      'GET /api/v1/provider/users': () => json([user('root', null)]),
      'GET /api/v1/users': () => json([user('alice', DEF)]),
      'GET /api/v1/groups': () => json([]),
      'DELETE /api/v1/users/alice': () => json(undefined, 204),
    })
    const u = userEvent.setup()
    renderAt('/users')
    expect(await screen.findByText('root')).toBeInTheDocument()
    await u.selectOptions(screen.getByLabelText('Accounts'), 'tenant')
    expect(await screen.findByText('alice')).toBeInTheDocument()
    await u.click(screen.getByRole('button', { name: 'Delete' }))
    await waitFor(() =>
      expect(calls.some((c) => c.method === 'DELETE' && c.path === '/api/v1/users/alice')).toBe(
        true,
      ),
    )
  })

  it('hides provider pages and the switcher from tenant principals', async () => {
    const me: Me = {
      ...providerMe(ACME),
      provider: false,
      tenant_id: ACME,
      tenants: [refs[1]],
    }
    mockApi({
      'GET /api/v1/auth/me': () => json(me),
      'GET /api/v1/devices': () => json([]),
    })
    renderAt('/devices')
    expect(await screen.findByText('Acme')).toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Tenants' })).toBeNull()
    expect(screen.queryByRole('link', { name: 'Sign-in providers' })).toBeNull()
    expect(screen.queryByLabelText('Tenant')).toBeNull()
  })

  it('falls back to the default tenant when the remembered one is gone', async () => {
    selectTenant(ACME)
    mockApi({
      'GET /api/v1/auth/me': ({ headers }) =>
        headers.get(TENANT_HEADER)
          ? problem(404, 'tenant.not_found', 'no such tenant')
          : json(providerMe(DEF)),
      'GET /api/v1/devices': () => json([]),
    })
    renderAt('/devices')
    expect(await screen.findByLabelText('Tenant')).toBeInTheDocument()
    expect(currentTenant()).toBeNull()
  })
})
