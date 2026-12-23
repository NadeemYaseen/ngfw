import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, version2 } from '../../test/mockApi'
import { poolOk } from './vpnutil'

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
      { name: 'eth1' },
    ],
  },
}

const server = {
  name: 'subs',
  interfaces: ['eth1'],
  address: '100.64.255.1',
  directory_groups: ['*'],
  default_profile: 'home',
  profiles: [{ name: 'home', pool: '100.64.0.0/20', download_kbps: 20000 }],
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
    'GET /api/v1/network/pppoe-server': () =>
      json({
        state: 'running',
        sessions: [
          {
            interface: 'ppp0',
            user: 'alice',
            mac: '02:00:00:00:00:aa',
            address: '100.64.0.9',
            profile: 'home',
            session_id: 3,
            since: '2026-12-23T10:00:00Z',
          },
        ],
      }),
    'POST /api/v1/network/pppoe-server/sessions/ppp0/disconnect': () =>
      new Response(null, { status: 204 }),
    'PATCH /api/v1/config/candidate': ({ body }) => {
      patches.push(typeof body === 'string' ? JSON.parse(body) : body)
      return json({ config, problems: [], base: 2 })
    },
  })
  return { ...api, patches }
}

describe('PPPoE server', () => {
  it('sets up a server with its first profile', async () => {
    const { patches } = routes(base)
    const user = userEvent.setup()
    renderAt('/network')
    await user.click(await screen.findByRole('button', { name: 'Set up PPPoE server' }))
    const dialog = screen.getByRole('dialog')
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    // Management interfaces cannot serve subscribers.
    expect(within(dialog).queryByLabelText('mgmt0')).not.toBeInTheDocument()
    await user.click(within(dialog).getByLabelText('eth1'))
    await user.type(within(dialog).getByLabelText(/^Appliance address/), '100.64.255.1')
    await user.clear(within(dialog).getByLabelText('Default profile'))
    await user.type(within(dialog).getByLabelText('Default profile'), 'home')
    // A pool that holds the appliance address is refused.
    await user.type(within(dialog).getByLabelText(/^Address pool/), '100.64.0.0/16')
    expect(save).toBeDisabled()
    await user.clear(within(dialog).getByLabelText(/^Address pool/))
    await user.type(within(dialog).getByLabelText(/^Address pool/), '100.64.0.0/20')
    await user.type(within(dialog).getByLabelText(/^Access concentrator/), 'bad name')
    expect(save).toBeDisabled()
    await user.clear(within(dialog).getByLabelText(/^Access concentrator/))
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/network/pppoe_server',
        value: {
          name: 'subs',
          interfaces: ['eth1'],
          address: '100.64.255.1',
          directory_groups: ['*'],
          profiles: [{ name: 'home', pool: '100.64.0.0/20' }],
          default_profile: 'home',
        },
      },
    ])
  })

  it('lists profiles and sessions and disconnects a session', async () => {
    const cfg = { ...base, network: { ...base.network, pppoe_server: server } }
    const { calls } = routes(cfg)
    const user = userEvent.setup()
    renderAt('/network')
    const profiles = await screen.findByRole('table', { name: 'Profiles' })
    expect(within(profiles).getByText('100.64.0.0/20')).toBeInTheDocument()
    expect(within(profiles).getByText('20000 kbit/s')).toBeInTheDocument()
    const sessions = await screen.findByRole('table', { name: 'PPPoE server sessions' })
    expect(await within(sessions).findByText('alice')).toBeInTheDocument()
    expect(within(sessions).getByText('100.64.0.9')).toBeInTheDocument()
    await user.click(within(sessions).getByRole('button', { name: 'Disconnect alice' }))
    await waitFor(() =>
      expect(
        calls.some(
          (c) =>
            c.method === 'POST' &&
            c.path === '/api/v1/network/pppoe-server/sessions/ppp0/disconnect',
        ),
      ).toBe(true),
    )
  })

  it('adds a profile with rates', async () => {
    const cfg = { ...base, network: { ...base.network, pppoe_server: server } }
    const { patches } = routes(cfg)
    const user = userEvent.setup()
    renderAt('/network')
    await user.click(await screen.findByRole('button', { name: 'Add profile' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'biz')
    await user.type(within(dialog).getByLabelText(/^Address pool/), '100.65.0.0/24')
    await user.type(within(dialog).getByLabelText(/^Upload/), '5000')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/network/pppoe_server/profiles/-',
        value: { name: 'biz', pool: '100.65.0.0/24', upload_kbps: 5000 },
      },
    ])
  })
})

describe('poolOk', () => {
  it('takes /16 to /30 networks only', () => {
    expect(poolOk('100.64.0.0/20')).toBe(true)
    expect(poolOk('100.64.0.1/20')).toBe(false)
    expect(poolOk('100.64.0.0/31')).toBe(false)
    expect(poolOk('10.0.0.0/8')).toBe(false)
    expect(poolOk('nonsense')).toBe(false)
  })
})
