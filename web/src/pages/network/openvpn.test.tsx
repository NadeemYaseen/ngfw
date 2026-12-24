import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, version2 } from '../../test/mockApi'
import { openvpnPool, openvpnPoolOk } from './vpnutil'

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

const OV = {
  interface: 'ovpn0',
  server_name: 'vpn.example.com',
  pool: '10.8.0.0/24',
  directory_groups: ['*'],
}

function setup(withOV: boolean) {
  const cfg = {
    schema_version: 1,
    system: { hostname: 'fw' },
    network: {
      interfaces: [
        { name: 'lan', addresses: ['10.1.0.1/24'] },
        { name: 'wan', addresses: ['203.0.113.2/29'] },
      ],
    },
    identity: { groups: [{ name: 'staff' }] },
    policy: {
      schema_version: 1,
      zones: [
        { name: 'lan', interfaces: ['lan'] },
        { name: 'wan', interfaces: ['wan'] },
        ...(withOV ? [{ name: 'vpn', interfaces: ['ovpn0'] }] : []),
      ],
      rules: [],
    },
    vpn: withOV ? { openvpn: OV } : {},
  }
  return mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config: cfg }),
    'PATCH /api/v1/config/candidate': () => json({ config: cfg, problems: [], base: 2 }),
    'PUT /api/v1/secrets/openvpn-radius-10-1-0-5': () =>
      json({ id: 'openvpn-radius-10-1-0-5', referenced_by: [] }),
    'GET /api/v1/vpn/status': () =>
      json({ ipsec: [], wireguard: [], ipsec_clients: [], at: '2026-12-24T00:00:00Z' }),
    'GET /api/v1/vpn/openvpn': () =>
      json({
        configured: withOV,
        running: withOV,
        clients: withOV
          ? [
              {
                id: 7,
                user: 'alice',
                address: '198.51.100.7:51000',
                virtual: '10.8.0.2',
                bytes_in: 2048,
                bytes_out: 4096,
                since: '2026-12-24T10:00:00Z',
                cipher: 'AES-256-GCM',
              },
            ]
          : [],
      }),
    'GET /api/v1/vpn/openvpn/profile': () =>
      new Response('client\n', {
        status: 200,
        headers: {
          'Content-Type': 'application/x-openvpn-profile',
          'Content-Disposition': 'attachment; filename="vpn.example.com.ovpn"',
        },
      }),
    'POST /api/v1/vpn/openvpn/clients/7/disconnect': () => new Response(null, { status: 204 }),
  })
}

describe('OpenVPN server', () => {
  it('sets up the server with a RADIUS server and a zone', async () => {
    const { calls } = setup(false)
    const user = userEvent.setup()
    renderAt('/network/vpn')
    await user.click(await screen.findByRole('button', { name: 'Set up OpenVPN' }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByLabelText('Client address pool')).toHaveValue('10.8.0.0/24')
    await user.type(within(dialog).getByLabelText('Server name'), 'vpn.example.com')
    await user.selectOptions(within(dialog).getByLabelText('Protocol'), 'tcp')
    await user.clear(within(dialog).getByLabelText('Port'))
    await user.type(within(dialog).getByLabelText('Port'), '443')
    await user.type(within(dialog).getByLabelText('RADIUS server (optional)'), '10.1.0.5')
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled() // the new RADIUS server needs its secret
    await user.type(within(dialog).getByLabelText('RADIUS shared secret'), 'testing123')
    await user.click(save)
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    const ops = calls.find((c) => c.method === 'PATCH')!.body as Array<{
      path: string
      value: unknown
    }>
    expect(ops[0]).toMatchObject({
      path: '/vpn/openvpn',
      value: {
        interface: 'ovpn0',
        server_name: 'vpn.example.com',
        protocol: 'tcp',
        port: 443,
        pool: '10.8.0.0/24',
        directory_groups: ['*'],
        radius: [{ address: '10.1.0.5', secret: 'secret://openvpn-radius-10-1-0-5' }],
      },
    })
    expect(ops[1]).toMatchObject({
      path: '/policy/zones/-',
      value: { name: 'vpn', interfaces: ['ovpn0'] },
    })
  })

  it('lists clients, disconnects one and downloads the profile', async () => {
    const { calls } = setup(true)
    const user = userEvent.setup()
    const created = vi.fn(() => 'blob:ovpn')
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: created, revokeObjectURL: vi.fn() }))
    renderAt('/network/vpn')
    expect(await screen.findByText('10.8.0.2')).toBeInTheDocument()
    expect(screen.getByText('2.0 KiB / 4.0 KiB')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Disconnect' }))
    await waitFor(() =>
      expect(calls.some((c) => c.path === '/api/v1/vpn/openvpn/clients/7/disconnect')).toBe(true),
    )
    await user.click(screen.getByRole('button', { name: 'Download profile' }))
    await waitFor(() => expect(created).toHaveBeenCalled())
  })
})

describe('OpenVPN helpers', () => {
  it('picks a free pool and checks pools', () => {
    const cfg = {
      schema_version: 1,
      system: { hostname: 'fw' },
      network: { interfaces: [{ name: 'lan', addresses: ['10.8.0.1/24'] }] },
    }
    expect(openvpnPool(cfg as never)).toBe('10.9.0.0/24')
    expect(openvpnPoolOk('10.8.0.0/24')).toBe(true)
    expect(openvpnPoolOk('10.8.0.1/24')).toBe(false)
    expect(openvpnPoolOk('10.8.0.0/30')).toBe(false)
  })
})
