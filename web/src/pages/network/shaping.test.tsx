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

const tin = (c: string, sent: number, delay: number) => ({
  class: c,
  sent_packets: sent,
  sent_bytes: sent * 1000,
  codel_drops: 0,
  overflow_drops: 0,
  ecn_marks: 0,
  backlog_packets: 0,
  backlog_bytes: 0,
  max_delay_us: delay,
})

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
    'GET /api/v1/network/shapers': () =>
      json({
        available: true,
        shapers: [
          {
            interface: 'wan0',
            direction: 'upload',
            rate_kbps: 90000,
            overhead_bytes: 38,
            thread: 1,
            limit_bytes: 2812500,
            classes: [
              tin('voice', 1200, 900),
              tin('video', 0, 0),
              tin('best_effort', 50000, 4200),
              tin('bulk', 0, 0),
            ],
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

describe('Shaping', () => {
  it('shapes the WAN interface, creating the list', async () => {
    const { patches } = routes(base)
    const user = userEvent.setup()
    renderAt('/network')
    await user.click(await screen.findByRole('button', { name: 'Shape an interface' }))
    const dialog = screen.getByRole('dialog')
    const iface = within(dialog).getByLabelText('Interface')
    expect(within(iface).queryByRole('option', { name: 'mgmt0' })).not.toBeInTheDocument()
    await user.selectOptions(iface, 'wan0')
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled() // no rate yet
    await user.type(within(dialog).getByLabelText('Upload (kbit/s)'), '32')
    expect(save).toBeDisabled() // under 64 kbit/s
    await user.clear(within(dialog).getByLabelText('Upload (kbit/s)'))
    await user.type(within(dialog).getByLabelText('Upload (kbit/s)'), '90000')
    await user.type(within(dialog).getByLabelText('Download (kbit/s)'), '450000')
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/network/shapers',
        value: [{ interface: 'wan0', upload_kbps: 90000, download_kbps: 450000 }],
      },
    ])
  })

  it('shows the classes with traffic and their queue delay', async () => {
    routes({
      ...base,
      network: { ...base.network, shapers: [{ interface: 'wan0', upload_kbps: 90000 }] },
    })
    renderAt('/network')
    const table = await screen.findByRole('table', { name: 'Shaper classes' })
    expect(within(table).getByText('Voice')).toBeInTheDocument()
    expect(within(table).getByText('4.2 ms')).toBeInTheDocument()
    expect(within(table).queryByText('Bulk')).not.toBeInTheDocument()
    const shapers = screen.getByRole('table', { name: 'Shaping' })
    expect(within(shapers).getByText('90 Mbit/s')).toBeInTheDocument()
  })
})
