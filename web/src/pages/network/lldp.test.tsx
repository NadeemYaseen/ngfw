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
      { name: 'eth2' },
    ],
    lldp: { interfaces: ['eth1'] },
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
    'GET /api/v1/network/links': () => json({ links: [] }),
    'GET /api/v1/network/wan-links': () => json({ links: [] }),
    'GET /api/v1/network/lldp': () =>
      json({
        neighbors: [
          {
            interface: 'eth1',
            chassis: '02:00:00:aa:bb:cc',
            port: 'Gi0/7',
            ttl_seconds: 120,
            age_seconds: 4.2,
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

describe('LLDP', () => {
  it('lists the neighbours and changes the ports', async () => {
    const patches = routes()
    const user = userEvent.setup()
    renderAt('/network')
    const table = await screen.findByRole('table', { name: 'Neighbours' })
    expect(await within(table).findByText('Gi0/7')).toBeInTheDocument()
    expect(within(table).getByText('02:00:00:aa:bb:cc')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Choose ports' }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).queryByLabelText('mgmt0')).not.toBeInTheDocument()
    await user.click(within(dialog).getByLabelText('eth2'))
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'replace', path: '/network/lldp', value: { interfaces: ['eth1', 'eth2'] } },
    ])
  })
})
