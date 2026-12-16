import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, version2 } from '../../test/mockApi'
import { inPrefix6, network6, str6, v6 } from './vpnutil'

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

function routes(config: object, leases: object[] = []) {
  const patches: unknown[] = []
  mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config }),
    'GET /api/v1/config/candidate': () => json({ config, problems: [], base: 2 }),
    'GET /api/v1/dhcp/leases': () => json({ running: true, leases }),
    'PATCH /api/v1/config/candidate': ({ body }) => {
      patches.push(typeof body === 'string' ? JSON.parse(body) : body)
      return json({ config, problems: [], base: 2 })
    },
  })
  return patches
}

describe('IPv6 helpers', () => {
  it('parses, prints and matches IPv6 prefixes', () => {
    expect(str6(v6('2001:0db8:0:0:1:0:0:1')!)).toBe('2001:db8::1:0:0:1')
    expect(str6(v6('::')!)).toBe('::')
    expect(v6('1::2::3')).toBeNull()
    expect(v6('10.0.0.1')).toBeNull()
    expect(network6('2001:db8:1::1/64')).toBe('2001:db8:1::/64')
    expect(inPrefix6('2001:db8:1::1000', '2001:db8:1::/64')).toBe(true)
    expect(inPrefix6('2001:db8:2::1', '2001:db8:1::/64')).toBe(false)
  })
})

describe('DHCPv6 server', () => {
  it('adds a subnet with the interface prefix and a default pool', async () => {
    const patches = routes(base)
    const user = userEvent.setup()
    renderAt('/network/dhcp')
    await user.click(await screen.findByRole('button', { name: 'Add IPv6 subnet' }))
    const dialog = screen.getByRole('dialog')
    const names = within(within(dialog).getByLabelText('Interface'))
      .getAllByRole('option')
      .map((o) => o.textContent)
    expect(names).toEqual(['eth1', 'eth2'])
    expect(within(dialog).getByLabelText('Subnet')).toHaveValue('2001:db8:1::/64')
    await user.selectOptions(within(dialog).getByLabelText('Interface'), 'eth2')
    expect(within(dialog).getByLabelText('Subnet')).toHaveValue('2001:db8:2::/64')
    await user.type(within(dialog).getByLabelText('Search domains'), 'corp.example')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/network/dhcp/server6',
        value: {
          subnets: [
            {
              interface: 'eth2',
              subnet: '2001:db8:2::/64',
              pools: ['2001:db8:2::1000-2001:db8:2::1fff'],
              search_domains: ['corp.example'],
            },
          ],
        },
      },
    ])
  })

  it('warns when no RA sends clients for addresses, and reserves a v6 lease by DUID', async () => {
    const patches = routes(
      {
        ...base,
        network: {
          ...base.network,
          router_advertisements: [{ interface: 'eth1' }],
          dhcp: {
            server6: {
              subnets: [
                {
                  interface: 'eth1',
                  subnet: '2001:db8:1::/64',
                  pools: ['2001:db8:1::1000-2001:db8:1::1fff'],
                },
              ],
            },
          },
        },
      },
      [
        {
          ip: '2001:db8:1::1000',
          mac: '',
          duid: '00:03:00:01:52:54:00:aa:bb:cc',
          hostname: 'pc',
          interface: 'eth1',
          expires: '2026-12-17T00:00:00Z',
        },
      ],
    )
    const user = userEvent.setup()
    renderAt('/network/dhcp')
    expect(await screen.findByText(/No router advertisement in DHCPv6 mode/)).toBeInTheDocument()
    const leases = await screen.findByRole('table', { name: 'Active leases' })
    expect(await within(leases).findByText('00:03:00:01:52:54:00:aa:bb:cc')).toBeInTheDocument()
    await user.click(within(leases).getByRole('button', { name: 'Reserve 2001:db8:1::1000' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/network/dhcp/server6/subnets/0/reservations',
        value: [
          { duid: '00:03:00:01:52:54:00:aa:bb:cc', address: '2001:db8:1::1000', hostname: 'pc' },
        ],
      },
    ])
  })
})
