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

const SERVER = 'GRbD78d3UCRYnTFMoPjbDzdvH/oQrGGkvJ+5nevzSSA='

function setup(
  withTunnel: boolean,
  peer: { established: boolean; latest_handshake_seconds?: number } = { established: true },
  resolverOnTunnel = false,
) {
  const cfg = {
    schema_version: 1,
    system: { hostname: 'fw' },
    network: {
      interfaces: [
        { name: 'lan', addresses: ['10.1.0.1/24'] },
        { name: 'wan', addresses: ['203.0.113.2/29'] },
      ],
      static_routes: [{ prefix: '0.0.0.0/0', next_hop: '203.0.113.1' }],
      ...(resolverOnTunnel ? { dns: { resolver: { listen_interfaces: ['lan', 'wg0'] } } } : {}),
    },
    policy: {
      schema_version: 1,
      zones: [
        { name: 'lan', interfaces: ['lan'] },
        { name: 'wan', interfaces: ['wan'] },
        ...(withTunnel ? [{ name: 'vpn', interfaces: ['wg0'] }] : []),
      ],
      rules: [
        {
          id: 'r1',
          name: 'vpn to lan',
          enabled: true,
          from: ['vpn'],
          to: ['lan'],
          action: 'allow',
        },
      ],
    },
    vpn: withTunnel
      ? {
          wireguard: [
            {
              name: 'wg0',
              listen_port: 51820,
              private_key: 'secret://wg0-key',
              addresses: ['10.99.9.1/24'],
              peers: [
                { name: 'phone', public_key: 'A'.repeat(43) + '=', allowed_ips: ['10.99.9.2/32'] },
              ],
            },
          ],
        }
      : {},
  }
  return mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config: cfg }),
    'PATCH /api/v1/config/candidate': () => json({ config: cfg, problems: [], base: 2 }),
    'POST /api/v1/secrets/wg0-key/wireguard-key': () => json({ id: 'wg0-key', public_key: SERVER }),
    'GET /api/v1/secrets/wg0-key/wireguard-key': () => json({ id: 'wg0-key', public_key: SERVER }),
    'POST /api/v1/vpn/wireguard/keypair': () =>
      json({
        private_key: 'P'.repeat(43) + '=',
        public_key: 'C'.repeat(43) + '=',
        preshared_key: 'S'.repeat(43) + '=',
      }),
    'PUT /api/v1/secrets/wg0-laptop-psk': () => json({ id: 'wg0-laptop-psk', referenced_by: [] }),
    'PUT /api/v1/secrets/ipsec-branch-psk': () =>
      json({ id: 'ipsec-branch-psk', referenced_by: [] }),
    'PUT /api/v1/secrets/ipsec-hq-cert': () => json({ id: 'ipsec-hq-cert', referenced_by: [] }),
    'GET /api/v1/vpn/status': () =>
      json({
        ipsec: [],
        wireguard: [{ interface: 'wg0', public_key: 'A'.repeat(43) + '=', ...peer }],
        at: '2026-11-27T00:00:00Z',
      }),
  })
}

describe('VPN', () => {
  it('shows a peer as not connected with its last handshake, and edits it', async () => {
    const { calls } = setup(true, { established: false, latest_handshake_seconds: 7200 })
    const user = userEvent.setup()
    renderAt('/network/vpn')
    expect(await screen.findByText('last handshake 2 h ago')).toBeInTheDocument()
    expect(screen.getByText('not connected')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Edit phone' }))
    const dialog = screen.getByRole('dialog')
    const name = within(dialog).getByLabelText('Name')
    await user.clear(name)
    await user.type(name, 'phone-anna')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    const ops = calls.find((c) => c.method === 'PATCH')!.body as Array<{
      op: string
      path: string
      value: unknown
    }>
    expect(ops).toEqual([
      { op: 'test', path: '/vpn/wireguard/0/peers/0/public_key', value: 'A'.repeat(43) + '=' },
      {
        op: 'replace',
        path: '/vpn/wireguard/0/peers/0',
        value: {
          name: 'phone-anna',
          public_key: 'A'.repeat(43) + '=',
          allowed_ips: ['10.99.9.2/32'],
        },
      },
    ])
  })

  it('adds a tunnel with a generated key and puts it in a new zone', async () => {
    const { calls } = setup(false)
    const user = userEvent.setup()
    renderAt('/network/vpn')
    await user.click(await screen.findByRole('button', { name: 'Add tunnel' }))
    const dialog = screen.getByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    expect(
      calls.some((c) => c.method === 'POST' && c.path === '/api/v1/secrets/wg0-key/wireguard-key'),
    ).toBe(true)
    const ops = calls.find((c) => c.method === 'PATCH')!.body as Array<{
      path: string
      value: unknown
    }>
    expect(ops[0]).toMatchObject({
      path: '/vpn/wireguard',
      value: [
        {
          name: 'wg0',
          listen_port: 51820,
          private_key: 'secret://wg0-key',
          addresses: ['10.99.9.1/24'],
        },
      ],
    })
    expect(ops[1]).toMatchObject({
      path: '/policy/zones/-',
      value: { name: 'vpn', interfaces: ['wg0'] },
    })
  })

  it('gives a full-tunnel client the appliance as DNS when the resolver listens on the tunnel', async () => {
    setup(true, { established: true }, true)
    const user = userEvent.setup()
    renderAt('/network/vpn')
    await user.click(await screen.findByRole('button', { name: 'Add client' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'laptop')
    await user.click(within(dialog).getByLabelText(/Send all the client's traffic/))
    await user.click(within(dialog).getByRole('button', { name: 'Create client' }))
    const conf = (await within(dialog).findByLabelText(
      'Configuration for laptop',
    )) as HTMLTextAreaElement
    expect(conf.value).toContain('DNS = 10.99.9.1')
  })

  it('sends all traffic through the tunnel: public DNS and a rule to the Internet', async () => {
    const { calls } = setup(true)
    const user = userEvent.setup()
    renderAt('/network/vpn')
    await user.click(await screen.findByRole('button', { name: 'Add client' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'laptop')
    await user.click(within(dialog).getByLabelText(/Send all the client's traffic/))
    expect(within(dialog).getByText(/No firewall rule allows zone vpn/)).toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Create client' }))
    const conf = (await within(dialog).findByLabelText(
      'Configuration for laptop',
    )) as HTMLTextAreaElement
    expect(conf.value).toContain('AllowedIPs = 0.0.0.0/0')
    expect(conf.value).toContain('DNS = 1.1.1.1, 9.9.9.9')
    const patch = calls.find((c) => c.method === 'PATCH')!.body as Array<{
      path: string
      value: unknown
    }>
    expect(patch[1]).toMatchObject({
      path: '/policy/rules/-',
      value: {
        name: 'vpn to Internet',
        enabled: true,
        from: ['vpn'],
        to: ['wan'],
        action: 'allow',
      },
    })
  })

  it('creates a client and shows its configuration once', async () => {
    const { calls } = setup(true)
    const user = userEvent.setup()
    renderAt('/network/vpn')
    expect(await screen.findByText(SERVER)).toBeInTheDocument()
    expect(screen.getByText('phone')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add client' }))
    const dialog = screen.getByRole('dialog')
    // The next free tunnel address and the Internet address are proposed.
    expect(within(dialog).getByLabelText('Tunnel address of the client')).toHaveValue('10.99.9.3')
    expect(within(dialog).getByLabelText('Public address of the appliance')).toHaveValue(
      '203.0.113.2',
    )
    expect(
      within(dialog).getByLabelText('Networks the client reaches through the tunnel'),
    ).toHaveValue('10.1.0.0/24, 10.99.9.0/24')
    await user.type(within(dialog).getByLabelText('Name'), 'laptop')
    await user.click(within(dialog).getByRole('button', { name: 'Create client' }))
    const conf = (await within(dialog).findByLabelText(
      'Configuration for laptop',
    )) as HTMLTextAreaElement
    expect(conf.value).toContain(`PublicKey = ${SERVER}`)
    expect(
      within(dialog).getByAltText('Scan with the WireGuard app on the phone of laptop'),
    ).toHaveAttribute('src', expect.stringMatching(/^data:image\/gif;base64,/))
    expect(conf.value).toContain('Endpoint = 203.0.113.2:51820')
    expect(conf.value).toContain('Address = 10.99.9.3/32')
    const patch = calls.find((c) => c.method === 'PATCH')!.body as Array<{
      path: string
      value: unknown
    }>
    expect(patch[0]).toMatchObject({
      path: '/vpn/wireguard/0/peers/-',
      value: {
        name: 'laptop',
        public_key: 'C'.repeat(43) + '=',
        preshared_key: 'secret://wg0-laptop-psk',
        allowed_ips: ['10.99.9.3/32'],
      },
    })
    expect(
      calls.some((c) => c.method === 'PUT' && c.path === '/api/v1/secrets/wg0-laptop-psk'),
    ).toBe(true)
  })

  it('shows a connected peer and adds an IPsec connection with its key in the secret store', async () => {
    const { calls } = setup(true)
    const user = userEvent.setup()
    renderAt('/network/vpn')
    expect(await screen.findByText('connected')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add IPsec connection' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'branch')
    await user.type(within(dialog).getByLabelText('Peer address'), '198.51.100.7')
    await user.type(within(dialog).getByLabelText('Local network (empty = all)'), '10.1.0.0/24')
    await user.type(
      within(dialog).getByLabelText('Remote network (empty = all)'),
      '192.168.60.0/24',
    )
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    const put = calls.find(
      (c) => c.method === 'PUT' && c.path === '/api/v1/secrets/ipsec-branch-psk',
    )!
    expect((put.body as { value: string }).value.length).toBeGreaterThanOrEqual(16)
    const ops = calls.find((c) => c.method === 'PATCH')!.body as Array<{
      path: string
      value: unknown
    }>
    expect(ops[0]).toMatchObject({
      path: '/vpn/ipsec',
      value: [
        {
          name: 'branch',
          remote_addr: '198.51.100.7',
          psk: 'secret://ipsec-branch-psk',
          local_ts: ['10.1.0.0/24'],
          remote_ts: ['192.168.60.0/24'],
          interface: 'ipsec0',
        },
      ],
    })
    // The vpn zone exists (the WireGuard tunnel's): the IPsec interface joins it.
    expect(ops[1]).toMatchObject({ path: '/policy/zones/2/interfaces/-', value: 'ipsec0' })
  })

  it('adds a connection with certificates: peer CA, identity, imported bundle (ADR-0083)', async () => {
    const { calls } = setup(true)
    const user = userEvent.setup()
    renderAt('/network/vpn')
    await user.click(await screen.findByRole('button', { name: 'Add IPsec connection' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'hq')
    await user.type(within(dialog).getByLabelText('Peer address'), 'hq.example.com')
    await user.selectOptions(within(dialog).getByLabelText('Authentication'), 'certificate')
    expect(within(dialog).queryByLabelText('Pre-shared key')).not.toBeInTheDocument()
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    const ca = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----'
    await user.type(within(dialog).getByLabelText("Peer's CA certificate"), ca)
    // A peer by host name: its identity is required.
    expect(within(dialog).getByText(/needs its identity/)).toBeInTheDocument()
    expect(save).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Peer identity'), 'hq.example.com')
    expect(save).toBeEnabled()
    await user.selectOptions(
      within(dialog).getByLabelText("This appliance's certificate"),
      'import',
    )
    expect(save).toBeDisabled()
    const bundle = ca + '\n-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----'
    await user.type(within(dialog).getByLabelText('Certificate bundle'), bundle)
    await user.click(save)
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    const put = calls.find((c) => c.method === 'PUT' && c.path === '/api/v1/secrets/ipsec-hq-cert')
    expect((put?.body as { value: string }).value).toBe(bundle)
    expect(calls.some((c) => c.path.endsWith('-psk'))).toBe(false)
    const ops = calls.find((c) => c.method === 'PATCH')!.body as Array<{ value: unknown }>
    expect(ops[0].value).toEqual([
      {
        name: 'hq',
        remote_addr: 'hq.example.com',
        auth: 'certificate',
        certificate: 'secret://ipsec-hq-cert',
        peer_ca: ca + '\n',
        remote_id: 'hq.example.com',
        interface: 'ipsec0',
      },
    ])
  })
})
