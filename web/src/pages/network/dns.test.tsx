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

const config = {
  schema_version: 1,
  system: { hostname: 'bo-fw-01' },
  network: {
    interfaces: [
      { name: 'mgmt0', addresses: ['10.10.0.1/24'], management: true },
      { name: 'eth1', addresses: ['10.0.1.1/24'] },
    ],
    dns: {
      resolver: {
        listen_interfaces: ['eth1'],
        rpz: [{ name: 'guestblock', url: 'https://lists.example/g.rpz', zones: ['guest'] }],
      },
    },
  },
}

function routes() {
  const patches: unknown[] = []
  mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config }),
    'GET /api/v1/config/candidate': () => json({ config, problems: [], base: 2 }),
    'GET /api/v1/analytics/dns/blocks': () =>
      json({
        window: '24h',
        total: 3,
        names: [{ key: 'x.bad.example', blocks: 3, clients: 2 }],
        clients: [{ key: '10.0.1.20', blocks: 2 }],
        lists: [
          { key: 'kids', list_kind: 'feed', blocks: 2 },
          { key: 'gambling', list_kind: 'category', blocks: 1 },
        ],
        recent: [
          {
            ts: 1798336875123,
            client: '10.0.1.20',
            name: 'x.bad.example',
            type: 'A',
            list_kind: 'feed',
            list: 'kids',
            rule: '*.bad.example',
            action: 'nxdomain',
          },
        ],
      }),
    'PATCH /api/v1/config/candidate': ({ body }) => {
      patches.push(typeof body === 'string' ? JSON.parse(body) : body)
      return json({ config, problems: [], base: 2 })
    },
  })
  return patches
}

describe('DNS resolver', () => {
  it('limits a filtering feed to policy zones', async () => {
    const patches = routes()
    const user = userEvent.setup()
    renderAt('/network/dns')
    const feeds = await screen.findByLabelText('Filtering feeds (RPZ)')
    expect(feeds).toHaveValue('guestblock https://lists.example/g.rpz zones=guest')
    await user.clear(feeds)
    await user.type(feeds, 'kids https://lists.example/k.rpz drop zones=guest,lan')
    await user.click(screen.getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    const value = (patches[0] as { value: { rpz: unknown } }[])[0].value
    expect(value.rpz).toEqual([
      { name: 'kids', url: 'https://lists.example/k.rpz', action: 'drop', zones: ['guest', 'lan'] },
    ])
  })

  it("forwards to the ISP's DNS servers only without upstreams", async () => {
    const patches = routes()
    const user = userEvent.setup()
    renderAt('/network/dns')
    const isp = await screen.findByRole('checkbox', { name: /^Use the ISP's DNS servers/ })
    await user.click(isp)
    await user.click(screen.getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect((patches[0] as { value: { isp_dns?: boolean } }[])[0].value.isp_dns).toBe(true)
    // Upstreams take precedence: the setting cannot be changed beside them.
    await user.type(screen.getByLabelText('Upstream servers'), '9.9.9.9')
    expect(isp).toBeDisabled()
  })

  it('shows what the resolver blocked', async () => {
    routes()
    renderAt('/network/dns')
    const names = await screen.findByRole('table', { name: 'Most blocked names' })
    expect(await within(names).findByText('x.bad.example')).toBeInTheDocument()
    const recent = screen.getByRole('table', { name: 'Latest blocks' })
    expect(within(recent).getByRole('link', { name: '10.0.1.20' })).toHaveAttribute(
      'href',
      '/clients/10.0.1.20',
    )
    expect(screen.getByText('category gambling: 1')).toBeInTheDocument()
  })
})
