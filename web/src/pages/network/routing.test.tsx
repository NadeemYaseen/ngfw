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

function setup(withBGP: boolean) {
  const cfg = {
    schema_version: 1,
    system: { hostname: 'fw' },
    network: {
      interfaces: [
        { name: 'lan', addresses: ['10.1.0.1/24'] },
        { name: 'wan', addresses: ['10.2.0.1/24'] },
      ],
      dhcp: {
        server: {
          subnets: [{ interface: 'lan', subnet: '10.1.0.0/24', pools: ['10.1.0.100-10.1.0.150'] }],
        },
      },
      ...(withBGP
        ? {
            routing: {
              bgp: {
                asn: 65001,
                neighbors: [{ address: '10.2.0.10', remote_asn: 65002, description: 'isp' }],
              },
            },
          }
        : {}),
    },
  }
  return mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config: cfg }),
    'PATCH /api/v1/config/candidate': () => json({ config: cfg, problems: [], base: 2 }),
    'PUT /api/v1/secrets/bgp-10-2-0-20-password': () =>
      json({ id: 'bgp-10-2-0-20-password', referenced_by: [] }),
    'GET /api/v1/dhcp/leases': () =>
      json({
        running: true,
        leases: [
          {
            ip: '10.1.0.101',
            mac: 'aa:bb:cc:dd:ee:01',
            hostname: 'laptop',
            interface: 'lan',
            expires: '2026-12-03T06:00:00Z',
          },
          {
            ip: '10.1.0.100',
            mac: '52:54:00:9c:01:02',
            hostname: 'printer',
            interface: 'lan',
            expires: '2026-12-03T06:00:00Z',
          },
        ],
      }),
    'GET /api/v1/routing/status': () =>
      json(
        withBGP
          ? {
              running: true,
              router_id: '10.2.0.1',
              local_as: 65001,
              bgp: [
                {
                  address: '10.2.0.10',
                  family: 'ipv4',
                  remote_as: 65002,
                  description: 'isp',
                  state: 'Established',
                  uptime_seconds: 3725,
                  prefixes_received: 12,
                  prefixes_sent: 2,
                },
              ],
              ospf: [],
              taken_at: '2026-11-27T00:00:00Z',
            }
          : { running: false, bgp: [], ospf: [], taken_at: '2026-11-27T00:00:00Z' },
      ),
  })
}

describe('DHCP leases', () => {
  it('lists leases and reserves one in its subnet', async () => {
    const { calls } = setup(false)
    const user = userEvent.setup()
    renderAt('/network/dhcp')
    const table = await screen.findByRole('table', { name: 'Active leases' })
    expect(await within(table).findByText('printer')).toBeInTheDocument()
    await user.click(within(table).getByRole('button', { name: 'Reserve 10.1.0.100' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    expect(calls.find((c) => c.method === 'PATCH')!.body).toEqual([
      {
        op: 'add',
        path: '/network/dhcp/server/subnets/0/reservations',
        value: [{ mac: '52:54:00:9c:01:02', address: '10.1.0.100', hostname: 'printer' }],
      },
    ])
  })
})

describe('Dynamic routing', () => {
  it('adds an OSPF area with BFD', async () => {
    const { calls } = setup(false)
    const user = userEvent.setup()
    renderAt('/network/routing')
    await user.click(await screen.findByRole('button', { name: 'Add area' }))
    const dialog = screen.getByRole('dialog')
    const boxes = within(dialog).getAllByRole('checkbox')
    await user.click(boxes[0])
    await user.click(within(dialog).getByLabelText(/^Fast failure detection/))
    expect(within(dialog).getByText(/instead of the dead interval/)).toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    const [op] = calls.find((c) => c.method === 'PATCH')!.body as Array<{
      value: { ospf: { areas: Array<{ id: string; interfaces: string[]; bfd?: boolean }> } }
    }>
    const area = op.value.ospf.areas[0]
    expect(area.id).toBe('0')
    expect(area.interfaces).toHaveLength(1)
    expect(area.bfd).toBe(true)
  })

  it('enables BGP by adding the routing section', async () => {
    const { calls } = setup(false)
    const user = userEvent.setup()
    renderAt('/network/routing')
    expect(await screen.findByText('No dynamic routing is configured.')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Enable BGP' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Local AS'), '65001')
    await user.type(within(dialog).getByLabelText(/^Networks to announce/), '10.1.0.0/24')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    expect(calls.find((c) => c.method === 'PATCH')!.body).toEqual([
      {
        op: 'add',
        path: '/network/routing',
        value: { bgp: { asn: 65001, networks: ['10.1.0.0/24'] } },
      },
    ])
  })

  it('shows sessions and adds a neighbor whose password goes to the secret store', async () => {
    const { calls } = setup(true)
    const user = userEvent.setup()
    renderAt('/network/routing')
    const sessions = await screen.findByRole('table', { name: 'BGP sessions' })
    expect(within(sessions).getByText('Established')).toBeInTheDocument()
    expect(within(sessions).getByText('1h 2m')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add neighbor' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Neighbor address'), '10.2.0.10')
    expect(within(dialog).getByText('10.2.0.10 already exists.')).toBeInTheDocument()
    await user.clear(within(dialog).getByLabelText('Neighbor address'))
    await user.type(within(dialog).getByLabelText('Neighbor address'), '10.2.0.20')
    await user.type(within(dialog).getByLabelText('Remote AS'), '65003')
    await user.type(within(dialog).getByLabelText(/^Password/), 'md5-secret')
    await user.click(within(dialog).getByLabelText(/^Fast failure detection/))
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    const put = calls.find((c) => c.method === 'PUT')
    expect(put?.path).toBe('/api/v1/secrets/bgp-10-2-0-20-password')
    expect(put?.body).toEqual({ value: 'md5-secret' })
    expect(calls.find((c) => c.method === 'PATCH')!.body).toEqual([
      {
        op: 'add',
        path: '/network/routing/bgp/neighbors/-',
        value: {
          address: '10.2.0.20',
          remote_asn: 65003,
          password: 'secret://bgp-10-2-0-20-password',
          bfd: true,
        },
      },
    ])
  })

  it('edits a neighbor into the primary link with a prefix filter (ADR-0082)', async () => {
    const { calls } = setup(true)
    const user = userEvent.setup()
    renderAt('/network/routing')
    await user.click(await screen.findByRole('button', { name: 'Edit 10.2.0.10' }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByLabelText('Neighbor address')).toHaveValue('10.2.0.10')
    await user.selectOptions(within(dialog).getByLabelText('Accept from neighbor'), 'prefixes')
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled()
    const list = within(dialog).getByLabelText('Accepted prefixes')
    await user.type(list, '10.0.0.0/16 le 8')
    expect(within(dialog).getByText(/the le length must be between/)).toBeInTheDocument()
    await user.clear(list)
    await user.type(list, '10.0.0.0/8 le 24{enter}192.0.2.0/24{enter}2001:db8::/32 le 48')
    await user.type(within(dialog).getByLabelText(/^Local preference/), '200')
    await user.type(within(dialog).getByLabelText(/^AS-path prepend/), '11')
    expect(save).toBeDisabled()
    await user.clear(within(dialog).getByLabelText(/^AS-path prepend/))
    await user.click(save)
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    expect(calls.find((c) => c.method === 'PATCH')!.body).toEqual([
      { op: 'test', path: '/network/routing/bgp/neighbors/0/address', value: '10.2.0.10' },
      {
        op: 'replace',
        path: '/network/routing/bgp/neighbors/0',
        value: {
          address: '10.2.0.10',
          remote_asn: 65002,
          description: 'isp',
          accept: 'prefixes',
          accept_prefixes: [
            { prefix: '10.0.0.0/8', max_length: 24 },
            { prefix: '192.0.2.0/24' },
            { prefix: '2001:db8::/32', max_length: 48 },
          ],
          local_preference: 200,
        },
      },
    ])
  })
})
