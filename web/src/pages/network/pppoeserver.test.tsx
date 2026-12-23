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
    'GET /api/v1/network/pppoe-server/usage': () =>
      json({
        users: [
          {
            user: 'alice',
            profile: 'home',
            current: 'slow',
            online: true,
            daily_mb: 2000,
            day: '2026-12-23',
            day_bytes: 2_500_000_000,
            day_seconds: 3600,
            month: '2026-12',
            month_bytes: 12_000_000_000,
            month_seconds: 7200,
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

  it('sets a quota with a slower profile and shows usage', async () => {
    const quota = {
      ...server,
      profiles: [
        { ...server.profiles[0], quota: { daily_mb: 2000 }, over_quota_profile: 'slow' },
        { name: 'slow', pool: '100.65.0.0/24', download_kbps: 1000 },
      ],
    }
    const cfg = { ...base, network: { ...base.network, pppoe_server: quota } }
    const { patches } = routes(cfg)
    const user = userEvent.setup()
    renderAt('/network')
    const usage = await screen.findByRole('table', { name: 'Subscriber usage' })
    expect(await within(usage).findByText('home → slow')).toBeInTheDocument()
    expect(within(usage).getByText('2500 / 2000')).toBeInTheDocument()
    expect(within(usage).getByText('12000')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Edit slow' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Monthly traffic, MB'), '50000')
    await user.selectOptions(within(dialog).getByLabelText(/^When a quota is reached/), 'home')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'test', path: '/network/pppoe_server/profiles/1/name', value: 'slow' },
      {
        op: 'replace',
        path: '/network/pppoe_server/profiles/1',
        value: {
          name: 'slow',
          pool: '100.65.0.0/24',
          download_kbps: 1000,
          quota: { monthly_mb: 50000 },
          over_quota_profile: 'home',
        },
      },
    ])
  })

  it('sets the notice page and an accounting server', async () => {
    const cfg = { ...base, network: { ...base.network, pppoe_server: server } }
    const { patches } = routes(cfg)
    const user = userEvent.setup()
    renderAt('/network')
    await user.click(await screen.findByRole('button', { name: 'Server settings' }))
    const dialog = screen.getByRole('dialog')
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    // Inside a pool: refused.
    await user.type(within(dialog).getByLabelText(/^Notice page address/), '100.64.0.5')
    expect(save).toBeDisabled()
    await user.clear(within(dialog).getByLabelText(/^Notice page address/))
    await user.type(within(dialog).getByLabelText(/^Notice page address/), '100.64.255.2')
    await user.type(within(dialog).getByLabelText(/^Notice page message/), 'Call 0800 to renew')
    await user.click(within(dialog).getByRole('button', { name: 'Add accounting server' }))
    await user.type(within(dialog).getByLabelText('Accounting server 1'), '192.0.2.10')
    await user.type(within(dialog).getByLabelText(/^Shared secret/), 'plain')
    expect(save).toBeDisabled()
    await user.clear(within(dialog).getByLabelText(/^Shared secret/))
    await user.type(within(dialog).getByLabelText(/^Shared secret/), 'secret://acct')
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'test', path: '/network/pppoe_server/name', value: 'subs' },
      {
        op: 'replace',
        path: '/network/pppoe_server',
        value: {
          ...server,
          notice_address: '100.64.255.2',
          notice_message: 'Call 0800 to renew',
          accounting_servers: [{ address: '192.0.2.10', secret: 'secret://acct' }],
        },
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
