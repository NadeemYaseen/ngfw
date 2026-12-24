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

function renderAt(path: string, config: object, access?: object) {
  const api = mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config }),
    'PATCH /api/v1/config/candidate': () => json({ config, problems: [], base: 2 }),
    'GET /api/v1/identity/logins': () => json({ logins: [] }),
    'PUT /api/v1/secrets/portal-radius-10-0-0-5': () => new Response(null, { status: 204 }),
    'GET /api/v1/access': () => json(access ?? { enabled: false, devices: [], sessions: [] }),
    'POST /api/v1/access/devices/02:00:00:00:00:01/approve': () =>
      json({ mac: '02:00:00:00:00:01', by: 'admin', at: '2026-12-24T10:00:00Z' }),
    'DELETE /api/v1/access/sessions/s1': () => new Response(null, { status: 204 }),
  })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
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
  return api
}

const base = {
  schema_version: 1,
  system: { hostname: 'fw1' },
  network: {},
  policy: {
    zones: [{ name: 'lan' }, { name: 'guest' }],
    address_objects: [{ name: 'printer', type: 'mac', values: ['02:00:00:00:00:09'] }],
  },
  identity: { groups: [{ name: 'staff' }] },
}

describe('Network access control', () => {
  it('turns it on for the guest zone with portal sign-in by group and RADIUS', async () => {
    const { calls } = renderAt('/policy/users', base)
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'Turn on' }))
    const dialog = screen.getByRole('dialog')
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled() // no zone yet
    await user.click(within(dialog).getByLabelText('guest'))
    expect(within(dialog).getByText(/Nobody can sign in/)).toBeInTheDocument()
    await user.click(within(dialog).getByLabelText('printer'))
    await user.click(within(dialog).getByLabelText('staff'))
    await user.type(within(dialog).getByLabelText('Terms of use'), 'Be nice.')
    await user.clear(within(dialog).getByLabelText('Sign-in lasts (hours)'))
    await user.type(within(dialog).getByLabelText('Sign-in lasts (hours)'), '2')
    await user.type(within(dialog).getByLabelText('RADIUS server (optional)'), '10.0.0.5')
    expect(within(dialog).getByText('A new server needs its shared secret')).toBeInTheDocument()
    await user.type(within(dialog).getByLabelText('Shared secret'), 'testing123')
    await user.click(save)
    await vi.waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    const secret = calls.find((c) => c.method === 'PUT')
    expect(secret?.path).toBe('/api/v1/secrets/portal-radius-10-0-0-5')
    expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual([
      {
        op: 'add',
        path: '/identity/access_control',
        value: {
          zones: ['guest'],
          exempt: ['printer'],
          portal: {
            terms: 'Be nice.',
            session_minutes: 120,
            directory_groups: ['staff'],
            radius: [{ address: '10.0.0.5', secret: 'secret://portal-radius-10-0-0-5' }],
          },
        },
      },
    ])
  })

  it('lists devices, approves a waiting one and signs a user out', async () => {
    const cfg = { ...base, identity: { access_control: { zones: ['guest'] } } }
    const { calls } = renderAt('/clients?view=access', cfg, {
      enabled: true,
      mode: 'approval_or_portal',
      devices: [
        { mac: '02:00:00:00:00:01', addrs: ['10.0.2.50'], status: 'pending' },
        {
          mac: '02:00:00:00:00:02',
          addrs: ['10.0.2.60'],
          status: 'logged_in',
          session: {
            id: 's1',
            mac: '02:00:00:00:00:02',
            addr: '10.0.2.60',
            user: 'sara',
            method: 'directory',
            since: '2026-12-24T09:00:00Z',
            expires: '2026-12-24T17:00:00Z',
          },
        },
        { mac: '02:00:00:00:00:09', addrs: ['10.0.2.9'], status: 'exempt' },
      ],
      sessions: [
        {
          id: 's1',
          mac: '02:00:00:00:00:02',
          addr: '10.0.2.60',
          user: 'sara',
          method: 'directory',
          since: '2026-12-24T09:00:00Z',
          expires: '2026-12-24T17:00:00Z',
        },
      ],
    })
    const user = userEvent.setup()
    expect(await screen.findByText(/1 waiting for approval/)).toBeInTheDocument()
    expect(screen.getByText('Exempt')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Approve 02:00:00:00:00:01' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'Front desk laptop')
    await user.selectOptions(within(dialog).getByLabelText('For'), '24')
    await user.click(within(dialog).getByRole('button', { name: 'Approve' }))
    await vi.waitFor(() =>
      expect(calls.find((c) => c.path.endsWith('/approve'))?.body).toEqual({
        name: 'Front desk laptop',
        hours: 24,
      }),
    )
    await user.click(screen.getByRole('button', { name: 'Sign out sara' }))
    await vi.waitFor(() =>
      expect(
        calls.some((c) => c.method === 'DELETE' && c.path === '/api/v1/access/sessions/s1'),
      ).toBe(true),
    )
  })

  it('says how to turn it on when it is off', async () => {
    renderAt('/clients?view=access', base)
    expect(await screen.findByText(/Network access control is off/)).toBeInTheDocument()
  })
})
