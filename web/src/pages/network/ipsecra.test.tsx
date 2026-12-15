import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, version2 } from '../../test/mockApi'
import { defaultPool, poolGateway, userSecretId } from './vpnutil'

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

const RA = {
  interface: 'ipsec0',
  server_name: 'vpn.example.com',
  pool: '10.97.0.0/24',
  dns: ['1.1.1.1'],
  users: [{ name: 'alice', password: 'secret://vpn-user-alice' }],
}

function setup(withRA: boolean, resolverOnTunnel = false) {
  const cfg = {
    schema_version: 1,
    system: { hostname: 'fw' },
    network: {
      interfaces: [
        { name: 'lan', addresses: ['10.1.0.1/24'] },
        { name: 'wan', addresses: ['203.0.113.2/29'] },
      ],
      static_routes: [{ prefix: '0.0.0.0/0', next_hop: '203.0.113.1' }],
      ...(resolverOnTunnel ? { dns: { resolver: { listen_interfaces: ['lan', 'ipsec0'] } } } : {}),
    },
    policy: {
      schema_version: 1,
      zones: [
        { name: 'lan', interfaces: ['lan'] },
        { name: 'wan', interfaces: ['wan'] },
        ...(withRA ? [{ name: 'vpn', interfaces: ['ipsec0'] }] : []),
      ],
      rules: [],
    },
    vpn: withRA ? { ipsec_remote_access: RA } : {},
  }
  return mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config: cfg }),
    'PATCH /api/v1/config/candidate': () => json({ config: cfg, problems: [], base: 2 }),
    'PUT /api/v1/secrets/vpn-user-alice': () => json({ id: 'vpn-user-alice', referenced_by: [] }),
    'PUT /api/v1/secrets/vpn-user-bob_example.com': () =>
      json({ id: 'vpn-user-bob_example.com', referenced_by: [] }),
    'GET /api/v1/vpn/ipsec/ca': () => json({ pem: '-----BEGIN CERTIFICATE-----\n' }),
    'POST /api/v1/vpn/ipsec/clients/alice/disconnect': () => new Response(null, { status: 204 }),
    'GET /api/v1/vpn/status': () =>
      json({
        ipsec: [],
        wireguard: [],
        ipsec_clients: withRA
          ? [
              {
                user: 'alice',
                address: '10.97.0.1',
                remote: '198.51.100.9',
                established_seconds: 90,
              },
            ]
          : [],
        ipsec_problems: [],
        at: '2026-12-15T00:00:00Z',
      }),
  })
}

describe('IPsec remote access', () => {
  it('sets up the server with a first user whose password is shown once', async () => {
    const { calls } = setup(false)
    const user = userEvent.setup()
    renderAt('/network/vpn')
    await user.click(await screen.findByRole('button', { name: 'Set up remote access' }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByLabelText('Server name')).toHaveValue('203.0.113.2')
    expect(within(dialog).getByLabelText('Client addresses')).toHaveValue('10.97.0.0/24')
    await user.clear(within(dialog).getByLabelText('Server name'))
    await user.type(within(dialog).getByLabelText('Server name'), 'vpn.example.com')
    await user.type(within(dialog).getByLabelText('First user'), 'alice')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    const put = calls.find(
      (c) => c.method === 'PUT' && c.path === '/api/v1/secrets/vpn-user-alice',
    )!
    const pw = (put.body as { value: string }).value
    expect(pw).toHaveLength(20)
    const ops = calls.find((c) => c.method === 'PATCH')!.body as Array<{
      path: string
      value: unknown
    }>
    expect(ops[0]).toMatchObject({
      path: '/vpn/ipsec_remote_access',
      value: {
        interface: 'ipsec0',
        server_name: 'vpn.example.com',
        pool: '10.97.0.0/24',
        dns: ['1.1.1.1', '9.9.9.9'],
        users: [{ name: 'alice', password: 'secret://vpn-user-alice' }],
      },
    })
    expect(ops[1]).toMatchObject({
      path: '/policy/zones/-',
      value: { name: 'vpn', interfaces: ['ipsec0'] },
    })
    expect(await screen.findByTestId('ra-password')).toHaveTextContent(pw)
  })

  it('lists connected users, disconnects one, adds a user and downloads the CA', async () => {
    const { calls } = setup(true)
    const user = userEvent.setup()
    const created = vi.fn(() => 'blob:ca')
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: created, revokeObjectURL: vi.fn() }))
    renderAt('/network/vpn')
    expect(await screen.findByText(/10\.97\.0\.1 from 198\.51\.100\.9/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Disconnect' }))
    await waitFor(() =>
      expect(calls.some((c) => c.path === '/api/v1/vpn/ipsec/clients/alice/disconnect')).toBe(true),
    )
    // The last user cannot be deleted (remote access needs one).
    expect(screen.getByRole('button', { name: 'Delete alice' })).toBeDisabled()

    await user.click(screen.getByRole('button', { name: 'Download CA certificate' }))
    await waitFor(() => expect(created).toHaveBeenCalled())

    await user.click(screen.getByRole('button', { name: 'Add user' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('User'), 'bob@example.com')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    const ops = calls.find((c) => c.method === 'PATCH')!.body as Array<{
      path: string
      value: unknown
    }>
    expect(ops[0]).toMatchObject({
      path: '/vpn/ipsec_remote_access/users/-',
      value: { name: 'bob@example.com', password: 'secret://vpn-user-bob_example.com' },
    })
    expect(await screen.findByTestId('ra-password')).toBeInTheDocument()
  })
})

describe('remote-access DNS', () => {
  it('offers the tunnel address as DNS when the resolver listens on the tunnel', async () => {
    const { calls } = setup(true, true)
    const user = userEvent.setup()
    renderAt('/network/vpn')
    await user.click(await screen.findByRole('button', { name: 'Give clients this DNS server' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    const ops = calls.find((c) => c.method === 'PATCH')!.body as Array<{
      path: string
      value: unknown
    }>
    expect(ops[0]).toMatchObject({
      op: 'replace',
      path: '/vpn/ipsec_remote_access/dns',
      value: ['10.97.0.1'],
    })
  })
})

describe('remote-access helpers', () => {
  it('picks a pool no interface uses and a valid secret id', () => {
    const cfg = {
      schema_version: 1,
      system: { hostname: 'fw' },
      network: { interfaces: [{ name: 'lan', addresses: ['10.97.0.1/24'] }] },
    }
    expect(defaultPool(cfg as never)).toBe('10.98.0.0/24')
    expect(poolGateway('10.97.0.0/24')).toBe('10.97.0.1')
    expect(userSecretId('bob@example.com')).toBe('vpn-user-bob_example.com')
  })
})
