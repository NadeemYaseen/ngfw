import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import type { LicenseStatus } from '../../api/types'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, problem } from '../../test/mockApi'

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

const session = (permissions = adminSession.permissions) => ({
  'GET /api/v1/auth/setup': () => json({ required: false }),
  'GET /api/v1/auth/session': () => json({ ...adminSession, permissions }),
})

const features = ['ips_updates', 'threat_intel', 'geoip_updates', 'central', 'support']

const unlicensed: LicenseStatus = {
  state: 'unlicensed',
  warnings: ['No licence is installed. The appliance works fully.'],
  device_id: '1b6487ef-1123-446a-bb93-720dd830fd4e',
  entitlements: features.map((f) => ({ feature: f, allowed: true, reason: 'unlicensed' })),
  enforced: false,
  errors: [],
}

const installed = (over: Partial<LicenseStatus> = {}): LicenseStatus => ({
  state: 'grace',
  days_left: -5,
  grace_days_left: 25,
  expires_at: '2027-01-01T00:00:00Z',
  grace_ends_at: '2027-01-31T00:00:00Z',
  warnings: ['Licence GC-1 expired on 2027-01-01. Subscription updates stop in 25 days.'],
  source: 'local',
  license: {
    id: 'GC-1',
    customer: 'Example Ltd',
    kind: 'appliance',
    tier: 'virtual',
    appliances: 1,
    features: ['ips_updates', 'support'],
    issued_at: '2026-01-01T00:00:00Z',
    not_before: '2026-01-01T00:00:00Z',
    expires_at: '2027-01-01T00:00:00Z',
    grace_days: 30,
    key_id: '0123456789abcdef',
    sha256: 'ab'.repeat(32),
  },
  device_id: '1b6487ef-1123-446a-bb93-720dd830fd4e',
  entitlements: features.map((f) => ({
    feature: f,
    allowed: f === 'ips_updates' || f === 'support',
    reason: f === 'ips_updates' || f === 'support' ? '' : `licence GC-1 does not include ${f}`,
  })),
  enforced: true,
  errors: [],
  ...over,
})

describe('System › Licence', () => {
  it('says nothing is withheld without a licence, and installs a pasted file', async () => {
    let state = unlicensed
    const { calls } = mockApi({
      ...session(),
      'GET /api/v1/system/license': () => json(state),
      'PUT /api/v1/system/license': ({ body }) => {
        if ((body as { license: string }).license === 'bad') {
          return problem(422, 'license.signature', 'signature does not verify')
        }
        state = installed()
        return json(state)
      },
    })
    const user = userEvent.setup()
    renderAt('/system/license')
    expect(await screen.findByText(/No licence is installed/)).toBeInTheDocument()
    expect(screen.getAllByText('Not enforced while no licence is installed')).toHaveLength(5)

    await user.type(screen.getByLabelText('Licence text'), 'bad')
    await user.click(screen.getByRole('button', { name: 'Install licence' }))
    expect(await screen.findByText(/signature does not verify/)).toBeInTheDocument()

    await user.clear(screen.getByLabelText('Licence text'))
    await user.type(screen.getByLabelText('Licence text'), '{{"format":"gencore-license-v1"}')
    await user.click(screen.getByRole('button', { name: 'Install licence' }))
    expect(await screen.findByText('Licence GC-1 installed.')).toBeInTheDocument()
    expect(screen.getByText('Grace period', { selector: '.gc-badge' })).toBeInTheDocument()
    expect(screen.getByText(/expired 5 days ago/)).toBeInTheDocument()
    expect(screen.getByText('licence GC-1 does not include threat_intel')).toBeInTheDocument()
    expect(calls.filter((c) => c.method === 'PUT').at(-1)?.body).toEqual({
      license: '{"format":"gencore-license-v1"}',
    })
  })

  it('removes a local licence after confirmation', async () => {
    let state = installed({ state: 'valid', warnings: [] })
    mockApi({
      ...session(),
      'GET /api/v1/system/license': () => json(state),
      'DELETE /api/v1/system/license': () => {
        state = unlicensed
        return json(state)
      },
    })
    const user = userEvent.setup()
    renderAt('/system/license')
    expect(await screen.findByText('Example Ltd')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Remove local licence' }))
    const d = within(await screen.findByRole('dialog'))
    await user.click(d.getByRole('button', { name: 'Remove local licence' }))
    expect(await screen.findByText(/No licence is installed/)).toBeInTheDocument()
  })

  it('shows a licence from Central read-only to operators', async () => {
    mockApi({
      ...session(adminSession.permissions.filter((p) => p !== 'system:reset')),
      'GET /api/v1/system/license': () =>
        json(
          installed({
            state: 'valid',
            warnings: [],
            source: 'central',
            local: { ...installed().license!, id: 'GC-OLD' },
          }),
        ),
    })
    renderAt('/system/license')
    expect(await screen.findByText(/Gencore Central assigned this licence/)).toHaveTextContent(
      'GC-OLD',
    )
    expect(screen.queryByRole('button', { name: 'Install licence' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Remove local licence' })).not.toBeInTheDocument()
  })
})
