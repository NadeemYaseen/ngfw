import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../App'
import { AuthProvider } from '../auth/AuthProvider'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { adminSession, json, mockApi, version2 } from '../test/mockApi'

vi.mock('../design/charts/EChart', () => ({
  EChart: ({ ariaLabel }: { ariaLabel: string }) => <div role="img" aria-label={ariaLabel} />,
}))

afterEach(() => {
  vi.unstubAllGlobals()
  sessionStorage.clear()
})

const config = {
  schema_version: 1,
  system: {
    hostname: 'fw1',
    notifications: { email: { host: 'smtp', port: 587, from: 'fw@x.com', to: ['ops@x.com'] } },
  },
  network: {},
  policy: { zones: [{ name: 'lan' }, { name: 'guest' }] },
  telemetry: {
    reports: [{ name: 'weekly', title: 'Weekly overview', schedule: 'weekly', zones: ['lan'] }],
  },
}

function renderWith() {
  const api = mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config }),
    'PATCH /api/v1/config/candidate': () => json({ config, problems: [], base: 2 }),
    'GET /api/v1/reports/status': () =>
      json({
        reports: [
          {
            name: 'weekly',
            schedule: 'weekly',
            last_period: 'Week 51: 14 Dec to 20 Dec 2026',
            last_sent: '2026-12-21T01:00:00Z',
            next_due: '2026-12-28T01:00:00Z',
          },
        ],
      }),
    'POST /api/v1/reports/weekly/send': () =>
      json({ period: 'Week 51: 14 Dec to 20 Dec 2026', to: ['ops@x.com'] }),
    'POST /api/v1/reports/run': () =>
      new Response('%PDF-1.4', {
        status: 200,
        headers: {
          'Content-Type': 'application/pdf',
          'Content-Disposition': 'attachment; filename="gencore-weekly-2026-11.pdf"',
        },
      }),
  })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={['/reports']}>
            <App />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
  return api
}

describe('Reports', () => {
  it('lists, creates, sends and downloads reports', async () => {
    const createObjectURL = vi.fn(() => 'blob:x')
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() }))
    const { calls } = renderWith()
    const user = userEvent.setup()
    expect(await screen.findByText('Weekly overview')).toBeInTheDocument()
    expect(screen.getByText('All sections · zones lan')).toBeInTheDocument()
    expect(await screen.findByText(/Week 51: 14 Dec to 20 Dec 2026, sent/)).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Send Weekly overview now' }))
    expect(
      await screen.findByText('Report for Week 51: 14 Dec to 20 Dec 2026 sent to ops@x.com.'),
    ).toBeInTheDocument()

    // Download a month's PDF.
    await user.click(screen.getByRole('button', { name: 'Download Weekly overview' }))
    let dialog = screen.getByRole('dialog')
    await user.selectOptions(within(dialog).getByLabelText('Period'), 'monthly')
    await user.type(within(dialog).getByLabelText('Containing the date'), '2026-11-15')
    await user.click(within(dialog).getByRole('button', { name: 'Download PDF' }))
    await vi.waitFor(() => expect(createObjectURL).toHaveBeenCalled())
    const run = calls.find((c) => c.path === '/api/v1/reports/run')
    expect(run?.body).toEqual({
      report: config.telemetry.reports[0],
      period: 'monthly',
      date: '2026-11-15',
      format: 'pdf',
    })
    await user.click(within(dialog).getAllByRole('button', { name: 'Close' })[0])

    // A new daily report for the guest zone, mailed as PDF and CSV.
    await user.click(screen.getByRole('button', { name: 'New report' }))
    dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'guest daily')
    expect(within(dialog).getByText('1 to 32 letters, digits, - or _')).toBeInTheDocument()
    await user.clear(within(dialog).getByLabelText('Name'))
    await user.type(within(dialog).getByLabelText('Name'), 'guest-daily')
    await user.click(within(dialog).getByLabelText('Top sites'))
    await user.click(within(dialog).getByLabelText('Blocked traffic'))
    await user.click(within(dialog).getByLabelText('guest'))
    await user.type(within(dialog).getByLabelText('Only these clients'), '10.9.0.0/24, nope')
    expect(within(dialog).getByText(/Enter addresses or networks/)).toBeInTheDocument()
    await user.clear(within(dialog).getByLabelText('Only these clients'))
    await user.type(within(dialog).getByLabelText('Only these clients'), '10.9.0.0/24')
    await user.selectOptions(within(dialog).getByLabelText('Schedule'), 'daily')
    await user.click(within(dialog).getByLabelText('CSV (one file per section)'))
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    const patch = calls.filter((c) => c.method === 'PATCH').map((c) => c.body)
    expect(patch).toEqual([
      [
        {
          op: 'add',
          path: '/telemetry/reports/-',
          value: {
            name: 'guest-daily',
            sections: ['sites', 'blocked'],
            clients: ['10.9.0.0/24'],
            zones: ['guest'],
            schedule: 'daily',
            formats: ['pdf', 'csv'],
          },
        },
      ],
    ])
  })
})
