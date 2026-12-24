import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, version2 } from '../../test/mockApi'
import type { RetentionStatus } from '../../api/types'

vi.mock('../../design/charts/EChart', () => ({
  EChart: ({ ariaLabel }: { ariaLabel: string }) => <div role="img" aria-label={ariaLabel} />,
}))

afterEach(() => {
  vi.unstubAllGlobals()
  sessionStorage.clear()
})

const GB = 1024 ** 3
const status: RetentionStatus = {
  datasets: [
    // 10 GB over 10 days held: 1 GB a day.
    {
      id: 'flows',
      configured_days: 0,
      effective_days: 30,
      bytes: 10 * GB,
      rows: 1e8,
      oldest: '2026-12-14T00:00:00Z',
      bytes_per_day: GB,
    },
    {
      id: 'alerts',
      configured_days: 0,
      effective_days: 180,
      bytes: 0.2 * GB,
      rows: 1e5,
      oldest: '2026-11-01T00:00:00Z',
      bytes_per_day: 0.004 * GB,
    },
    {
      id: 'summaries',
      configured_days: 0,
      effective_days: 730,
      bytes: 0,
      rows: 0,
      bytes_per_day: 0,
    },
  ],
  disk_free: 100 * GB,
  disk_total: 200 * GB,
}

function renderWith(config: object) {
  const api = mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config }),
    'PATCH /api/v1/config/candidate': () => json({ config, problems: [], base: 2 }),
    'GET /api/v1/analytics/retention': () => json(status),
  })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={['/system/retention']}>
            <App />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
  return api
}

describe('Data retention', () => {
  it('estimates the disk a change needs and saves the days', async () => {
    const { calls } = renderWith({
      schema_version: 1,
      system: { hostname: 'fw1' },
      network: {},
      telemetry: { retention: { alerts_days: 90, captures_days: 7 } },
    })
    const user = userEvent.setup()
    const flows = await screen.findByLabelText('Days to keep Flow records')
    expect(screen.getByLabelText('Days to keep Alerts')).toHaveValue('90')
    expect(screen.getByText('≈ 30 GB')).toBeInTheDocument() // 30 days x 1 GB
    // 200 days: 200 GB, 190 GB more than held, past the free 100 GB.
    await user.type(flows, '200')
    expect(screen.getByText(/more than the free disk allows/)).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Save to candidate' })).toBeDisabled()
    await user.clear(flows)
    await user.type(flows, '800')
    expect(screen.getByText('1 to 730 days')).toBeInTheDocument()
    await user.clear(flows)
    await user.type(flows, '60')
    expect(screen.getByText(/about 50 GB more/)).toBeInTheDocument()
    await user.type(screen.getByLabelText('Days to keep Alerts'), '{Backspace}{Backspace}30')
    expect(screen.getByText(/deletes older records of Alerts/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Save to candidate' }))
    const patch = calls.filter((c) => c.method === 'PATCH').map((c) => c.body)
    expect(patch).toEqual([
      [
        {
          op: 'add',
          path: '/telemetry/retention',
          value: { flows_days: 60, alerts_days: 30, captures_days: 7 },
        },
      ],
    ])
  })
})
