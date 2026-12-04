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
      { name: 'wan0' },
      { name: 'eth1', addresses: ['10.0.1.1/24'] },
    ],
  },
}

function routes(config: object) {
  const patches: unknown[] = []
  const secrets: Array<{ id: string; body: unknown }> = []
  const api = mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config }),
    'GET /api/v1/config/candidate': () => json({ config, problems: [], base: 2 }),
    'GET /api/v1/network/links': () => json({ links: [] }),
    'GET /api/v1/network/pppoe': () =>
      json({
        interfaces: [
          {
            name: 'pppoe0',
            source: 'wan0',
            state: 'connected',
            session: {
              session_id: 7,
              peer_mac: '6a:ba:11:39:c4:ea',
              local: '100.64.7.9',
              peer: '100.64.0.1',
              dns: ['100.64.0.53'],
              since: '2026-12-03T10:00:00Z',
            },
          },
        ],
      }),
    'PUT /api/v1/secrets/pppoe-pppoe0': ({ body }) => {
      secrets.push({ id: 'pppoe-pppoe0', body })
      return json({ id: 'pppoe-pppoe0', referenced_by: [] })
    },
    'PATCH /api/v1/config/candidate': ({ body }) => {
      patches.push(typeof body === 'string' ? JSON.parse(body) : body)
      return json({ config, problems: [], base: 2 })
    },
  })
  return { ...api, patches, secrets }
}

describe('PPPoE', () => {
  it('adds a connection with its password in the secret store', async () => {
    const { patches, secrets } = routes(base)
    const user = userEvent.setup()
    renderAt('/network')
    await user.click(await screen.findByRole('button', { name: 'Add PPPoE' }))
    const dialog = screen.getByRole('dialog')
    // Management interfaces cannot carry the session.
    const source = within(dialog).getByLabelText('Over interface')
    expect(within(source).queryByRole('option', { name: 'mgmt0' })).not.toBeInTheDocument()
    await user.selectOptions(source, 'wan0')
    await user.type(within(dialog).getByLabelText('User name'), 'customer@isp')
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled() // no password yet
    await user.type(within(dialog).getByLabelText('Password'), 's3cret')
    await user.type(within(dialog).getByLabelText('Service name'), 'bad"name')
    expect(save).toBeDisabled()
    await user.clear(within(dialog).getByLabelText('Service name'))
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(secrets).toEqual([{ id: 'pppoe-pppoe0', body: { value: 's3cret' } }])
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/network/pppoe',
        value: [
          {
            name: 'pppoe0',
            source: 'wan0',
            username: 'customer@isp',
            password: 'secret://pppoe-pppoe0',
          },
        ],
      },
    ])
  })

  it('shows the live session and keeps the stored password on edit', async () => {
    const cfg = {
      ...base,
      network: {
        ...base.network,
        pppoe: [
          { name: 'pppoe0', source: 'wan0', username: 'u', password: 'secret://pppoe-pppoe0' },
        ],
      },
    }
    const { patches, secrets } = routes(cfg)
    const user = userEvent.setup()
    renderAt('/network')
    const table = await screen.findByRole('table', { name: 'PPPoE' })
    expect(await within(table).findByText('Connected')).toBeInTheDocument()
    expect(within(table).getByText('100.64.7.9 → 100.64.0.1')).toBeInTheDocument()
    expect(within(table).getByText('100.64.0.53')).toBeInTheDocument()
    // One connection per appliance: no second one can be added.
    expect(screen.queryByRole('button', { name: 'Add PPPoE' })).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Edit pppoe0' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('MTU'), '1480')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(secrets).toHaveLength(0)
    expect(patches[0]).toEqual([
      { op: 'test', path: '/network/pppoe/0/name', value: 'pppoe0' },
      {
        op: 'replace',
        path: '/network/pppoe/0',
        value: {
          name: 'pppoe0',
          source: 'wan0',
          username: 'u',
          password: 'secret://pppoe-pppoe0',
          mtu: 1480,
        },
      },
    ])
  })
})
