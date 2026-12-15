import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, version2 } from '../../test/mockApi'

vi.mock('../../design/charts/EChart', () => ({
  EChart: ({ ariaLabel }: { ariaLabel: string }) => <div role="img" aria-label={ariaLabel} />,
}))

afterEach(() => {
  vi.unstubAllGlobals()
  sessionStorage.clear()
})

function renderAt(path: string) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={[path]}>
            <App />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
}

const base = {
  schema_version: 1,
  system: { hostname: 'bo-fw-01' },
  network: {
    interfaces: [
      { name: 'mgmt0', addresses: ['10.10.0.1/24', '2001:db8:ff::1/64'], management: true },
      { name: 'wan0', addresses: ['192.0.2.2/24'] },
      { name: 'eth1', addresses: ['10.0.1.1/24', '2001:db8:1::1/64'] },
      { name: 'eth2', addresses: ['10.0.2.1/24', '2001:db8:2::1/64'] },
    ],
  },
}

function routes(config: object) {
  const patches: unknown[] = []
  mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config }),
    'GET /api/v1/config/candidate': () => json({ config, problems: [], base: 2 }),
    'GET /api/v1/dhcp/leases': () => json({ running: false, leases: [] }),
    'PATCH /api/v1/config/candidate': ({ body }) => {
      patches.push(typeof body === 'string' ? JSON.parse(body) : body)
      return json({ config, problems: [], base: 2 })
    },
  })
  return patches
}

describe('IPv6 router advertisements', () => {
  it('adds the first interface, offering only data interfaces with IPv6', async () => {
    const patches = routes(base)
    const user = userEvent.setup()
    renderAt('/network/dhcp')
    await user.click(await screen.findByRole('button', { name: 'Add interface' }))
    const dialog = screen.getByRole('dialog')
    const iface = within(dialog).getByLabelText('Interface')
    const names = within(iface)
      .getAllByRole('option')
      .map((o) => o.textContent)
    expect(names).toEqual(['eth1', 'eth2'])
    await user.selectOptions(iface, 'eth2')
    await user.type(within(dialog).getByLabelText('Search domains'), 'corp.example')
    await user.type(within(dialog).getByLabelText('Interval'), 'soon')
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled()
    await user.clear(within(dialog).getByLabelText('Interval'))
    await user.type(within(dialog).getByLabelText('Interval'), '5m')
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/network/router_advertisements',
        value: [{ interface: 'eth2', search_domains: ['corp.example'], interval: '5m' }],
      },
    ])
  })

  it('lists and removes an interface', async () => {
    const patches = routes({
      ...base,
      network: {
        ...base.network,
        router_advertisements: [{ interface: 'eth1', mode: 'router-only', dns: ['2001:db8::53'] }],
      },
    })
    const user = userEvent.setup()
    renderAt('/network/dhcp')
    const table = await screen.findByRole('table', { name: 'IPv6 router advertisements' })
    expect(await within(table).findByText('Router only (static addresses)')).toBeInTheDocument()
    expect(within(table).getByText('2001:db8::53')).toBeInTheDocument()
    await user.click(within(table).getByRole('button', { name: /Delete eth1/ }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'test', path: '/network/router_advertisements/0/interface', value: 'eth1' },
      { op: 'remove', path: '/network/router_advertisements' },
    ])
  })
})
