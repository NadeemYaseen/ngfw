import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi } from '../test/mockApi'
import { CentralApp } from './App'
import { CentralAuthProvider } from './auth'
import type { Me } from './api'

afterEach(() => vi.unstubAllGlobals())

const admin: Me = {
  kind: 'user',
  id: 'u1',
  name: 'root',
  role: 'admin',
  bindings: [{ role: 'admin', group_id: null }],
  mfa_enabled: true,
  restricted: false,
}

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

const pkg = {
  id: 'p1',
  name: 'branch',
  description: '',
  libraries: ['l1'],
  revision: 3,
  updated_by: 'op',
  updated_at: '2026-12-27T10:00:00Z',
  created_at: '2026-12-27T10:00:00Z',
  document: {
    schema_version: 1,
    zones: [{ name: 'lan', interfaces: ['lan0'] }],
    rules: [],
    defaults: { inter_zone_action: 'deny' },
  },
}
const tpl = {
  id: 't1',
  name: 'branch-box',
  description: '',
  defaults: {},
  revision: 1,
  updated_by: 'op',
  updated_at: '2026-12-27T10:00:00Z',
  created_at: '2026-12-27T10:00:00Z',
  document: {
    schema_version: 1,
    network: { interfaces: [{ name: 'lan0' }, { name: 'wan0' }] },
  },
}

describe('Central policy package editing with the policy pages (UI-08, ADR-0162)', () => {
  it('adds a zone with the template interfaces and stores the package revision-checked', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/policy-packages/p1': () => json(pkg),
      'GET /api/v1/templates': () => json([tpl]),
      'GET /api/v1/object-libraries': () => json([{ id: 'l1', name: 'corp-objects' }]),
      'PUT /api/v1/policy-packages/p1': ({ body }) =>
        json({ ...pkg, ...(body as object), revision: 4 }),
    })
    const user = userEvent.setup()
    renderAt('/config/packages/p1/policy/zones')
    expect(await screen.findByRole('heading', { name: 'branch' })).toBeInTheDocument()
    expect(screen.getByText(/libraries corp-objects/)).toBeInTheDocument()
    await user.click(await screen.findByRole('button', { name: 'Add zone' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'wan')
    await user.click(within(dialog).getByLabelText('wan0'))
    await user.click(within(dialog).getByRole('button', { name: 'Save package' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true))
    const put = calls.find((c) => c.method === 'PUT')!.body as {
      document: { zones: Array<{ name: string; interfaces: string[] }> }
      base_revision: number
      libraries: string[]
    }
    expect(put.base_revision).toBe(3)
    expect(put.libraries).toEqual(['l1'])
    expect(put.document.zones).toEqual([
      { name: 'lan', interfaces: ['lan0'] },
      { name: 'wan', interfaces: ['wan0'] },
    ])
    // The appliance's live endpoints are not called from Central.
    expect(calls.some((c) => c.path.startsWith('/api/v1/config'))).toBe(false)
  })

  it('offers the objects of the package libraries in the rule editor', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/policy-packages/p1': () => json(pkg),
      'GET /api/v1/templates': () => json([tpl]),
      'GET /api/v1/object-libraries': () =>
        json([
          {
            id: 'l1',
            name: 'corp-objects',
            document: { address_objects: [{ name: 'dns-servers', type: 'prefix', values: [] }] },
          },
        ]),
    })
    const user = userEvent.setup()
    renderAt('/config/packages/p1/policy')
    await user.click(await screen.findByRole('button', { name: 'Add rule' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getAllByLabelText('dns-servers').length).toBeGreaterThan(0)
  })

  it('shows a conflict when someone saved meanwhile', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/policy-packages/p1': () => json(pkg),
      'GET /api/v1/templates': () => json([tpl]),
      'GET /api/v1/object-libraries': () => json([]),
      'PUT /api/v1/policy-packages/p1': () =>
        json(
          {
            title: 'Conflict',
            status: 409,
            code: 'resource.conflict',
            detail: 'the package is at revision 4, the edit started from 3',
          },
          409,
        ),
    })
    const user = userEvent.setup()
    renderAt('/config/packages/p1/policy/zones')
    await user.click(await screen.findByRole('button', { name: 'Add zone' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'dmz')
    await user.click(within(dialog).getByRole('button', { name: 'Save package' }))
    expect(await within(dialog).findByText(/revision 4/)).toBeInTheDocument()
  })
})
