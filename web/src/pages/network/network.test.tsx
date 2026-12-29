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

const running = {
  schema_version: 1,
  system: { hostname: 'bo-fw-01' },
  network: {
    interfaces: [
      { name: 'mgmt0', addresses: ['10.10.0.1/24'], management: true },
      { name: 'wan0', addresses: ['203.0.113.2/30'] },
      { name: 'eth1' },
    ],
    bonds: [{ name: 'bond0', mode: 'lacp', members: ['eth1'] }],
    vlans: [{ name: 'bond0.10', parent: 'bond0', id: 10, addresses: ['10.20.10.1/24'] }],
    static_routes: [{ prefix: '0.0.0.0/0', next_hop: '203.0.113.1' }],
    dns: { resolver: { listen_interfaces: ['bond0.10'], upstreams: ['1.1.1.1'] } },
  },
}

interface Patch {
  ops: unknown
  contentType: string | null
}

function routes(opts: { candidate?: boolean; problems?: unknown[]; session?: object } = {}) {
  const patches: Patch[] = []
  let hasCandidate = !!opts.candidate
  const api = mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(opts.session ?? adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: hasCandidate, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config: running }),
    'GET /api/v1/config/candidate': () =>
      json({ config: running, problems: opts.problems ?? [], base: 2 }),
    'GET /api/v1/network/links': () =>
      json({
        links: [
          { name: 'wan0', admin_up: true, link_up: false },
          { name: 'eth1', admin_up: true, link_up: true, speed_mbps: 10000 },
        ],
      }),
    'GET /api/v1/network/bonds': () =>
      json({
        bonds: [
          {
            name: 'bond0',
            mode: 'lacp',
            active_members: 0,
            members: [{ port: 'eth1', link_up: true, in_use: false, no_lacp_partner: true }],
          },
        ],
      }),
    'PATCH /api/v1/config/candidate': ({ body, headers }) => {
      patches.push({
        ops: typeof body === 'string' ? JSON.parse(body) : body,
        contentType: headers.get('Content-Type'),
      })
      hasCandidate = true
      return json({ config: running, problems: [], base: 2 })
    },
  })
  return { ...api, patches }
}

describe('Network pages', () => {
  it('lists interfaces and saves an edit as a guarded JSON Patch', async () => {
    const { patches } = routes()
    const user = userEvent.setup()
    renderAt('/network')
    await screen.findAllByText('bond0.10')
    const table = screen.getByRole('table', { name: 'Interfaces' })
    expect(within(table).getByText('management')).toBeInTheDocument()
    expect(screen.getByText(/Showing the running configuration/)).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Edit wan0' }))
    const dialog = screen.getByRole('dialog')
    const addr = within(dialog).getByLabelText('Addresses')
    await user.clear(addr)
    await user.type(addr, '203.0.113.6/30{enter}2001:db8:ffff::2/64')
    await user.type(within(dialog).getByLabelText('MTU'), '1400')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0].contentType).toBe('application/json-patch+json')
    expect(patches[0].ops).toEqual([
      { op: 'test', path: '/network/interfaces/1/name', value: 'wan0' },
      {
        op: 'replace',
        path: '/network/interfaces/1',
        value: { name: 'wan0', addresses: ['203.0.113.6/30', '2001:db8:ffff::2/64'], mtu: 1400 },
      },
    ])
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
  })

  it('adds a VLAN on a bond and rejects duplicates', async () => {
    const { patches } = routes()
    const user = userEvent.setup()
    renderAt('/network')
    await user.click(await screen.findByRole('button', { name: 'Add VLAN' }))
    const dialog = screen.getByRole('dialog')
    await user.selectOptions(within(dialog).getByLabelText('Parent'), 'bond0')
    await user.type(within(dialog).getByLabelText('VLAN ID'), '10')
    expect(within(dialog).getByRole('alert')).toHaveTextContent('bond0.10 already exists.')
    expect(within(dialog).getByRole('button', { name: 'Save to candidate' })).toBeDisabled()
    await user.clear(within(dialog).getByLabelText('VLAN ID'))
    await user.type(within(dialog).getByLabelText('VLAN ID'), '30')
    await user.type(within(dialog).getByLabelText('Addresses'), '10.20.30.1/24')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0].ops).toEqual([
      {
        op: 'add',
        path: '/network/vlans/-',
        value: { name: 'bond0.30', parent: 'bond0', id: 30, addresses: ['10.20.30.1/24'] },
      },
    ])
  })

  it('shows an interface without link', async () => {
    routes()
    renderAt('/network')
    const row = (await screen.findByText('wan0')).closest('tr')!
    expect(within(row).getByText('No link')).toBeInTheDocument()
    const eth1 = screen.getByText('eth1').closest('tr')!
    expect(within(eth1).getByText(/10 Gbit\/s/)).toBeInTheDocument()
  })

  it('shows the live state of a bond port', async () => {
    routes()
    renderAt('/network')
    expect(await screen.findByText('eth1: no LACP partner')).toBeInTheDocument()
  })

  it('adds a bond over free ports only', async () => {
    const { patches } = routes()
    const user = userEvent.setup()
    renderAt('/network')
    await user.click(await screen.findByRole('button', { name: 'Add bond' }))
    const dialog = screen.getByRole('dialog')
    // bond0 exists, so the next free name is proposed; eth1 is in bond0, mgmt0 is management.
    expect(within(dialog).getByLabelText('Name')).toHaveValue('bond1')
    expect(within(dialog).queryByLabelText('eth1')).not.toBeInTheDocument()
    expect(within(dialog).queryByLabelText('mgmt0')).not.toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'Save to candidate' })).toBeDisabled()
    await user.click(within(dialog).getByLabelText('wan0'))
    await user.click(within(dialog).getByLabelText(/^Fast LACP rate/))
    await user.type(within(dialog).getByLabelText('Addresses'), '10.9.0.1/24')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0].ops).toEqual([
      {
        op: 'add',
        path: '/network/bonds/-',
        value: {
          name: 'bond1',
          mode: 'lacp',
          members: ['wan0'],
          lacp_fast: true,
          addresses: ['10.9.0.1/24'],
        },
      },
    ])
  })

  it('adds a bridge over free ports, VLANs and bonds', async () => {
    const { patches } = routes()
    const user = userEvent.setup()
    renderAt('/network')
    await user.click(await screen.findByRole('button', { name: 'Add bridge' }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByLabelText('Name')).toHaveValue('br0')
    // eth1 is in bond0 and mgmt0 is management; the VLAN and the bond itself may join.
    expect(within(dialog).queryByLabelText('eth1')).not.toBeInTheDocument()
    expect(within(dialog).queryByLabelText('mgmt0')).not.toBeInTheDocument()
    await user.click(within(dialog).getByLabelText('wan0'))
    await user.click(within(dialog).getByLabelText('bond0.10'))
    await user.type(within(dialog).getByLabelText('Addresses'), '10.30.0.1/24')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0].ops).toEqual([
      {
        op: 'add',
        path: '/network/bridges/-',
        value: { name: 'br0', members: ['wan0', 'bond0.10'], addresses: ['10.30.0.1/24'] },
      },
    ])
  })

  it('turns filtering on for a bridge', async () => {
    const net = running.network as Record<string, unknown>
    net.bridges = [{ name: 'br1', members: ['bond0.10'], addresses: ['10.40.0.1/24'] }]
    try {
      const { patches } = routes()
      const user = userEvent.setup()
      renderAt('/network')
      await user.click(await screen.findByRole('button', { name: 'Edit br1' }))
      const dialog = screen.getByRole('dialog')
      await user.click(within(dialog).getByLabelText(/Filter traffic between members/))
      await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
      await waitFor(() => expect(patches).toHaveLength(1))
      expect(patches[0].ops).toEqual([
        { op: 'test', path: '/network/bridges/0/name', value: 'br1' },
        {
          op: 'replace',
          path: '/network/bridges/0',
          value: {
            name: 'br1',
            members: ['bond0.10'],
            addresses: ['10.40.0.1/24'],
            filtering: true,
          },
        },
      ])
    } finally {
      delete net.bridges
    }
  })

  it('adds a static route once it has a target', async () => {
    const { patches } = routes()
    const user = userEvent.setup()
    renderAt('/network/routes')
    expect(await screen.findByText('0.0.0.0/0')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add route' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Destination'), '10.30.0.0/16')
    const saveBtn = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(saveBtn).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Next hop'), '10.20.10.254')
    await user.click(saveBtn)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0].ops).toEqual([
      {
        op: 'add',
        path: '/network/static_routes/-',
        value: { prefix: '10.30.0.0/16', next_hop: '10.20.10.254' },
      },
    ])
  })

  it('adds a VRF with the next free table id', async () => {
    const { patches } = routes()
    const user = userEvent.setup()
    renderAt('/network/routes')
    expect(
      await screen.findByText('No VRFs: everything uses the default routing table.'),
    ).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add VRF' }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByLabelText('Table ID')).toHaveValue('1')
    await user.type(within(dialog).getByLabelText('Name'), '9bad')
    expect(
      within(dialog).getByText('A letter, then up to 31 letters, digits, - or _.'),
    ).toBeInTheDocument()
    await user.clear(within(dialog).getByLabelText('Name'))
    await user.type(within(dialog).getByLabelText('Name'), 'guest')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0].ops).toEqual([
      { op: 'add', path: '/network/vrfs/-', value: { name: 'guest', table_id: 1 } },
    ])
  })

  it('turns on the DHCP relay with checked servers', async () => {
    const { patches } = routes()
    const user = userEvent.setup()
    renderAt('/network/dhcp')
    await user.click(await screen.findByLabelText('Relay DHCP requests'))
    await user.click(screen.getByRole('checkbox', { name: 'bond0.10' }))
    // bond0.10 is not served by the appliance: no warning (ADR-0166).
    expect(screen.queryByText(/This appliance also serves DHCP on/)).toBeNull()
    expect(
      screen.getByText(/Clients renew their leases directly with the server/),
    ).toBeInTheDocument()
    const servers = screen.getByLabelText('DHCP servers')
    await user.type(servers, 'dhcp1')
    expect(screen.getByText('dhcp1 is not an IP address.')).toBeInTheDocument()
    await user.clear(servers)
    // An IPv6 server relays DHCPv6 (ADR-0133 addendum 2026-12-26), with its note.
    await user.type(servers, '10.0.0.5{enter}10.0.0.6{enter}2001:db8::53')
    expect(screen.getByText(/DHCPv6 is relayed from each client interface/)).toBeInTheDocument()
    const card = screen.getByText('Relay DHCP requests').closest('section') ?? document.body
    await user.click(within(card as HTMLElement).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0].ops).toEqual([
      {
        op: 'add',
        path: '/network/dhcp/relay',
        value: { interfaces: ['bond0.10'], servers: ['10.0.0.5', '10.0.0.6', '2001:db8::53'] },
      },
    ])
  })

  it('saves the DNS resolver form', async () => {
    const { patches } = routes()
    const user = userEvent.setup()
    renderAt('/network/dns')
    const upstreams = await screen.findByLabelText('Upstream servers')
    await user.clear(upstreams)
    await user.type(upstreams, '9.9.9.9{enter}dns.quad9.net')
    await user.click(screen.getByLabelText('Use DNS over TLS to upstreams'))
    await user.click(screen.getByLabelText('wan0'))
    await user.click(screen.getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0].ops).toEqual([
      {
        op: 'replace',
        path: '/network/dns/resolver',
        value: {
          listen_interfaces: ['bond0.10', 'wan0'],
          upstreams: ['9.9.9.9', 'dns.quad9.net'],
          dot: true,
        },
      },
    ])
  })

  it('shows candidate errors and per-row problems', async () => {
    routes({
      candidate: true,
      problems: [
        {
          path: '/network/static_routes/0/next_hop',
          code: 'net.route_nexthop_unreachable',
          message: 'unreachable',
          severity: 'error',
        },
      ],
    })
    renderAt('/network/routes')
    expect(
      await screen.findByText('The candidate has 1 validation error(s) that block a commit.'),
    ).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Review and commit' })).toHaveAttribute(
      'href',
      '/system/config',
    )
    expect(await screen.findByText('1 error(s)')).toBeInTheDocument()
  })

  it('is read-only for auditors', async () => {
    routes({
      session: {
        ...adminSession,
        user: 'aud',
        role: 'auditor',
        permissions: ['self', 'config:read'],
      },
    })
    renderAt('/network')
    await screen.findAllByText('bond0.10')
    expect(screen.queryByRole('button', { name: /Edit/ })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add VLAN' })).not.toBeInTheDocument()
  })
})
