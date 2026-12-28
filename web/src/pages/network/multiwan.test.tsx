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
      { name: 'mgmt0', addresses: ['10.10.0.1/24'], management: true },
      { name: 'wan0', addresses: ['192.0.2.2/24'] },
      { name: 'eth1', addresses: ['10.0.1.1/24'] },
    ],
  },
}

function routes(config: object) {
  const patches: unknown[] = []
  const api = mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config }),
    'GET /api/v1/config/candidate': () => json({ config, problems: [], base: 2 }),
    'GET /api/v1/network/links': () => json({ links: [] }),
    'GET /api/v1/network/wan-links': () =>
      json({
        links: [
          {
            name: 'fiber',
            interface: 'wan0',
            address: '192.0.2.2',
            gateway: '192.0.2.1',
            weight: 3,
            tier: 1,
            up: true,
            probing: true,
            loss_percent: 0,
            latency_ms: 12,
            pinned: true,
          },
          {
            name: 'cable',
            interface: 'eth2',
            weight: 1,
            tier: 1,
            up: false,
            probing: false,
            reason: 'no address or gateway yet',
            loss_percent: -1,
            latency_ms: -1,
            pinned: true,
          },
        ],
      }),
    'PATCH /api/v1/config/candidate': ({ body }) => {
      patches.push(typeof body === 'string' ? JSON.parse(body) : body)
      return json({ config, problems: [], base: 2 })
    },
  })
  return { ...api, patches }
}

describe('Multi-WAN', () => {
  it('adds the first link, creating network.multi_wan', async () => {
    const { patches } = routes(base)
    const user = userEvent.setup()
    renderAt('/network')
    await user.click(await screen.findByRole('button', { name: 'Add a link' }))
    const dialog = screen.getByRole('dialog')
    const iface = within(dialog).getByLabelText('Interface')
    expect(within(iface).queryByRole('option', { name: 'mgmt0' })).not.toBeInTheDocument()
    await user.selectOptions(iface, 'wan0')
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled() // no name yet
    await user.type(within(dialog).getByLabelText('Name'), 'fiber')
    await user.type(within(dialog).getByLabelText('Gateway'), '192.0.2.1')
    await user.type(within(dialog).getByLabelText('Weight'), '300')
    expect(save).toBeDisabled() // weight over 100
    await user.clear(within(dialog).getByLabelText('Weight'))
    await user.type(within(dialog).getByLabelText('Weight'), '3')
    await user.type(within(dialog).getByLabelText('Health check targets'), '9.9.9.9 1.1.1.1')
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/network/multi_wan',
        value: {
          links: [
            {
              name: 'fiber',
              interface: 'wan0',
              gateway: '192.0.2.1',
              weight: 3,
              monitor: { targets: ['9.9.9.9', '1.1.1.1'] },
            },
          ],
        },
      },
    ])
  })

  it('shows each link with its health', async () => {
    routes({
      ...base,
      network: {
        ...base.network,
        interfaces: [...base.network.interfaces, { name: 'eth2', dhcp_client: true }],
        multi_wan: {
          links: [
            { name: 'fiber', interface: 'wan0', gateway: '192.0.2.1', weight: 3 },
            { name: 'cable', interface: 'eth2' },
          ],
        },
      },
    })
    renderAt('/network')
    const table = await screen.findByRole('table', { name: 'Multi-WAN' })
    expect(await within(table).findByText('0% / 12 ms')).toBeInTheDocument()
    expect(within(table).getByText('Up')).toBeInTheDocument()
    expect(within(table).getByText('Down')).toBeInTheDocument()
    expect(within(table).getByText('from DHCP or PPPoE')).toBeInTheDocument()
  })
})

describe('Multi-WAN IPv6 (ADR-0171)', () => {
  const v6 = {
    ...base,
    network: {
      ...base.network,
      interfaces: [...base.network.interfaces, { name: 'eth2', dhcp_client: true }],
      multi_wan: {
        links: [
          {
            name: 'fiber',
            interface: 'wan0',
            gateway: '192.0.2.1',
            ipv6_prefix: '2001:db8:a::/48',
          },
          { name: 'cable', interface: 'eth2' },
        ],
      },
    },
  }

  it("sets the LANs' prefix and a link's IPv6 prefix and gateway", async () => {
    const { patches } = routes(v6)
    const user = userEvent.setup()
    renderAt('/network')
    const lan = await screen.findByLabelText('IPv6 prefix of the LANs')
    await user.type(lan, '2001:db8:a::/72')
    expect(
      screen.getByText('An IPv6 prefix from /16 to /64, such as 2001:db8:a::/48'),
    ).toBeInTheDocument()
    await user.clear(lan)
    await user.type(lan, '2001:db8:a::/48')
    await user.click(lan.closest('.gc-form')!.querySelector('button')!)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'add', path: '/network/multi_wan/ipv6_prefix', value: '2001:db8:a::/48' },
    ])

    await user.click(screen.getByRole('button', { name: 'Edit cable' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('IPv6 prefix'), '2001:db8:b::/48')
    await user.type(within(dialog).getByLabelText('IPv6 gateway'), 'fe80::1')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(2))
    expect(patches[1]).toContainEqual({
      op: 'replace',
      path: '/network/multi_wan/links/1',
      value: {
        name: 'cable',
        interface: 'eth2',
        ipv6_prefix: '2001:db8:b::/48',
        ipv6_gateway: 'fe80::1',
      },
    })
  })
})
