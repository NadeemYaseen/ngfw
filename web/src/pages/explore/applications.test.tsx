import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi } from '../../test/mockApi'

vi.mock('../../design/charts/EChart', () => ({
  EChart: ({ ariaLabel }: { ariaLabel: string }) => <div role="img" aria-label={ariaLabel} />,
}))

afterEach(() => {
  vi.unstubAllGlobals()
  sessionStorage.clear()
})

describe('Applications', () => {
  it('lists applications with share and clients, filters, and links to their sessions', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/setup': () => json({ required: false }),
      'GET /api/v1/auth/session': () => json(adminSession),
      'GET /api/v1/analytics/applications': () =>
        json({
          window: '24h',
          generated_at: '2026-11-27T00:00:00Z',
          applications: [
            { app: 'TLS.YouTube', category: 'Media', bytes: 75000, flows: 12, clients: 3 },
            { app: 'DNS', category: 'Network', bytes: 25000, flows: 400, clients: 9 },
          ],
          top: [{ name: 'TLS.YouTube', points: [[1, 2]] }],
        }),
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={['/applications']}>
              <App />
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>
      </QueryClientProvider>,
    )
    const link = await screen.findByRole('link', { name: 'Sessions of TLS.YouTube' })
    expect(link).toHaveAttribute('href', '/clients?view=sessions&app=TLS.YouTube&window=24h')
    expect(screen.getByText('75.0 %')).toBeInTheDocument()
    expect(
      screen.getByRole('img', { name: 'Five largest applications over time' }),
    ).toBeInTheDocument()
    expect(
      calls.find((c) => c.path === '/api/v1/analytics/applications')?.query.get('window'),
    ).toBe('24h')
    const user = userEvent.setup()
    await user.type(screen.getByLabelText('Filter'), 'network')
    expect(screen.queryByText('TLS.YouTube')).not.toBeInTheDocument()
    expect(screen.getByText('DNS')).toBeInTheDocument()
  })
})
