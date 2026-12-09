import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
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

const cfg = { schema_version: 1, system: { hostname: 'fw1', api: {} }, network: {} }

describe('System › Management access (ADR-0070)', () => {
  it('saves the management networks and a host service', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/setup': () => json({ required: false }),
      'GET /api/v1/auth/session': () => json(adminSession),
      'GET /api/v1/config/status': () =>
        json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
      'GET /api/v1/config/running': () => json({ version: version2, config: cfg }),
      'PATCH /api/v1/config/candidate': () => json({ config: cfg, problems: [], base: 2 }),
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={['/system/management']}>
              <App />
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>
      </QueryClientProvider>,
    )
    const user = userEvent.setup()
    expect(await screen.findByText(/Commit-confirmed/)).toBeInTheDocument()
    await user.type(screen.getByLabelText('Management networks'), '192.0.2.0/24, 2001:db8:1::/48')
    await user.click(screen.getByRole('button', { name: 'Add service' }))
    await user.type(screen.getByLabelText('Name'), 'node-exporter')
    await user.type(screen.getByLabelText('Ports'), '9100')
    const save = screen.getByRole('button', { name: 'Save to candidate' })
    await user.type(screen.getByLabelText('Sources'), 'not-a-prefix')
    expect(save).toBeDisabled()
    await user.clear(screen.getByLabelText('Sources'))
    await user.type(screen.getByLabelText('Sources'), '192.0.2.10/32')
    await user.click(save)
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual([
      { op: 'add', path: '/system/api/allowed_cidrs', value: ['192.0.2.0/24', '2001:db8:1::/48'] },
      {
        op: 'add',
        path: '/system/api/host_services',
        value: [
          { name: 'node-exporter', protocol: 'tcp', ports: [9100], sources: ['192.0.2.10/32'] },
        ],
      },
    ])
  })
})
