import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import type { CentralInfo } from '../../api/types'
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

const linked = (over: Partial<NonNullable<CentralInfo['link']>> = {}): CentralInfo => ({
  enrolled: true,
  link: {
    central_url: 'https://central.example.com:8443',
    device_id: '1b6487ef-1123-446a-bb93-720dd830fd4e',
    cert_not_after: '2027-02-21T19:02:06Z',
    last_contact: '2026-11-23T19:02:12Z',
    applied_version: 3,
    local_override: null,
    ...over,
  },
})

describe('System › Central', () => {
  it('explains an appliance that is not enrolled', async () => {
    mockApi({ ...session(), 'GET /api/v1/system/central': () => json({ enrolled: false }) })
    renderAt('/system/central')
    expect(await screen.findByText(/not enrolled in Gencore Central/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /local override/ })).not.toBeInTheDocument()
  })

  it('turns the override on with a reason, then off again', async () => {
    let state = linked()
    const { calls } = mockApi({
      ...session(),
      'GET /api/v1/system/central': () => json(state),
      'PUT /api/v1/system/central/override': ({ body }) => {
        const b = body as { enabled: boolean; reason?: string }
        state = linked({
          local_override: b.enabled
            ? { since: '2026-11-23T20:00:00Z', by: 'admin', reason: b.reason }
            : null,
        })
        return json(state)
      },
    })
    const user = userEvent.setup()
    renderAt('/system/central')
    expect(await screen.findByText('https://central.example.com:8443')).toBeInTheDocument()
    expect(screen.getByText('v3')).toBeInTheDocument()
    expect(screen.getByText('Off')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Turn on local override' }))
    const d = within(await screen.findByRole('dialog'))
    expect(d.getByText(/can no longer change/)).toBeInTheDocument()
    await user.type(d.getByLabelText('Reason'), 'change freeze')
    await user.click(d.getByRole('button', { name: 'Turn on local override' }))

    expect(
      await screen.findByText('Local override is on: Central changes are not applied'),
    ).toBeInTheDocument()
    expect(screen.getByText(/set by admin/)).toHaveTextContent('change freeze')
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({
      enabled: true,
      reason: 'change freeze',
    })

    await user.click(screen.getByRole('button', { name: 'Turn off local override' }))
    const off = within(await screen.findByRole('dialog'))
    expect(off.getByText(/Local changes made during the override are replaced/)).toBeInTheDocument()
    await user.click(off.getByRole('button', { name: 'Turn off local override' }))
    expect(await screen.findByText('Off')).toBeInTheDocument()
    expect(calls.filter((c) => c.method === 'PUT').at(-1)?.body).toEqual({ enabled: false })
  })

  it('shows the override but no switch without admin rights', async () => {
    mockApi({
      ...session(adminSession.permissions.filter((p) => p !== 'system:reset')),
      'GET /api/v1/system/central': () =>
        json(
          linked({
            local_override: { since: '2026-11-23T20:00:00Z', by: 'admin', reason: 'incident' },
            last_error: 'dial tcp: connection refused',
            pending_version: 4,
          }),
        ),
    })
    renderAt('/system/central')
    expect(await screen.findByText(/set by admin/)).toBeInTheDocument()
    expect(screen.getByText('dial tcp: connection refused')).toBeInTheDocument()
    expect(screen.getByText('Confirming')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: /local override/ })).not.toBeInTheDocument()
  })
})
