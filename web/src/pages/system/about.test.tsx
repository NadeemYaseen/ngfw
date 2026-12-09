import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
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

describe('System › About (DOC-02)', () => {
  it('shows the version, links the notices and credits DB-IP', async () => {
    mockApi({
      'GET /api/v1/auth/setup': () => json({ required: false }),
      'GET /api/v1/auth/session': () => json(adminSession),
      'GET /api/v1/system/version': () =>
        json({ version: 'v0.0.3', commit: 'abc1234', build_date: '2026-12-09' }),
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={['/system/about']}>
              <App />
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>
      </QueryClientProvider>,
    )
    expect(await screen.findByText('v0.0.3')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Show third-party notices' })).toHaveAttribute(
      'href',
      '/api/v1/system/notices',
    )
    expect(screen.getByRole('link', { name: 'DB-IP' })).toHaveAttribute('href', 'https://db-ip.com')
    expect(screen.getByRole('link', { name: 'About' })).toBeInTheDocument()
  })
})
