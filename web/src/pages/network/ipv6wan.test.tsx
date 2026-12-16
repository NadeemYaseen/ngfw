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
    'GET /api/v1/network/wan-links': () => json({ links: [] }),
    'PATCH /api/v1/config/candidate': ({ body }) => {
      patches.push(typeof body === 'string' ? JSON.parse(body) : body)
      return json({ config, problems: [], base: 2 })
    },
  })
  return { ...api, patches }
}

describe('IPv6 from the ISP (ADR-0079)', () => {
  it('turns on the ISP client with prefix delegation on the WAN', async () => {
    const { patches } = routes(base)
    const user = userEvent.setup()
    renderAt('/network')
    await user.click(await screen.findByRole('button', { name: 'Edit wan0' }))
    const dialog = screen.getByRole('dialog')
    await user.selectOptions(within(dialog).getByLabelText('IPv6'), 'client')
    expect(within(dialog).getByLabelText('Also request an address with DHCPv6')).toBeChecked()
    await user.click(within(dialog).getByLabelText('Also request an address with DHCPv6'))
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect((patches[0] as { value: unknown }[])[1].value).toEqual({
      name: 'wan0',
      addresses: ['192.0.2.2/24'],
      ipv6_client: { prefix_delegation: true },
    })
  })

  it('numbers a LAN from the delegated prefix, with a hex subnet ID', async () => {
    const { patches } = routes({
      ...base,
      network: {
        interfaces: [
          base.network.interfaces[0],
          { ...base.network.interfaces[1], ipv6_client: { prefix_delegation: true } },
          base.network.interfaces[2],
        ],
      },
    })
    const user = userEvent.setup()
    renderAt('/network')
    expect(await screen.findByText('IPv6 + prefix from ISP')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Edit eth1' }))
    const dialog = screen.getByRole('dialog')
    const mode = within(dialog).getByLabelText('IPv6')
    await user.selectOptions(mode, 'delegated')
    expect(within(dialog).getByLabelText('Delegated by')).toHaveValue('wan0')
    const subnet = within(dialog).getByLabelText('Subnet ID (hex)')
    await user.clear(subnet)
    await user.type(subnet, 'g1')
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled()
    await user.clear(subnet)
    await user.type(subnet, '1a')
    expect(within(dialog).getByText(/<prefix>:1a::1\/64/)).toBeInTheDocument()
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect((patches[0] as { value: unknown }[])[1].value).toEqual({
      name: 'eth1',
      addresses: ['10.0.1.1/24'],
      ipv6_delegated: { from: 'wan0', subnet_id: 26 },
    })
  })

  it('offers no ISP client on the management interface or a bridge', async () => {
    routes(base)
    const user = userEvent.setup()
    renderAt('/network')
    await user.click(await screen.findByRole('button', { name: 'Edit mgmt0' }))
    expect(within(screen.getByRole('dialog')).queryByLabelText('IPv6')).not.toBeInTheDocument()
  })
})
