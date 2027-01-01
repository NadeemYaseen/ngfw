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

const cfg = { schema_version: 1, system: { hostname: 'fw1' }, network: {} }

describe('Notifications', () => {
  it('tests and saves e-mail settings with the password in the secret store', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/setup': () => json({ required: false }),
      'GET /api/v1/auth/session': () => json(adminSession),
      'GET /api/v1/config/status': () =>
        json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
      'GET /api/v1/config/running': () => json({ version: version2, config: cfg }),
      'PUT /api/v1/secrets/smtp-password': () => json({ id: 'smtp-password', referenced_by: [] }),
      'POST /api/v1/system/notifications/test': () => json({ sent: true }),
      'PATCH /api/v1/config/candidate': () => json({ config: cfg, problems: [], base: 2 }),
    })
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={['/system/notifications']}>
              <App />
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>
      </QueryClientProvider>,
    )
    const user = userEvent.setup()
    await user.type(await screen.findByLabelText('Mail server'), 'smtp.example.com')
    await user.type(screen.getByLabelText('User name (optional)'), 'fw')
    await user.type(screen.getByLabelText('Password'), 'mail-password')
    await user.type(screen.getByLabelText('Sender address'), 'fw@example.com')
    await user.type(screen.getByLabelText('Recipients'), 'noc@example.com, it@example.com')
    await user.click(screen.getByLabelText(/Intrusion alerts/))
    await user.click(screen.getByRole('button', { name: 'Send test mail' }))
    expect(
      await screen.findByText(/Test mail sent to noc@example.com, it@example.com/),
    ).toBeInTheDocument()
    const want = {
      email: {
        host: 'smtp.example.com',
        port: 587,
        username: 'fw',
        password: 'secret://smtp-password',
        from: 'fw@example.com',
        to: ['noc@example.com', 'it@example.com'],
      },
      events: ['health', 'vpn', 'network', 'l2', 'subscribers', 'license', 'ipdr'],
    }
    expect(calls.find((c) => c.path === '/api/v1/system/notifications/test')?.body).toEqual(want)
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ value: 'mail-password' })
    await user.click(screen.getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual([
      { op: 'add', path: '/system/notifications', value: want },
    ])
  })
})
