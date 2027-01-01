import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../App'
import { AuthProvider } from '../auth/AuthProvider'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { adminSession, json, mockApi, problem } from '../test/mockApi'
import type { Handler } from '../test/mockApi'

vi.mock('../design/charts/EChart', () => ({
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

const ipdrSession = {
  ...adminSession,
  user: 'ben',
  role: 'ipdr',
  permissions: ['self', 'ipdr:use'],
}
const me = {
  name: 'ben',
  admin: false,
  settings: { organisation: 'Example ISP' },
  time_zone: 'Asia/Karachi',
  host: 'fw1',
  devices: [{ id: 'd', name: 'fw1' }],
  users: ['ben', 'root'],
  key_id: 'k1',
  public_key: 'pk',
}
const AT = Date.UTC(2027, 0, 1, 9, 0, 0)
const search = {
  id: 's1',
  kind: 'lookup',
  by: 'ben',
  reason: 'letter 7',
  created: AT,
  status: 'done',
  title: '203.0.113.5:1024',
  items: 1,
  done: 1,
  found: 1,
  sha256: 'abc',
}
const answer = {
  request: { kind: 'public', address: '203.0.113.5', port: 1024, at: AT },
  status: 'match',
  candidates: [
    {
      device_id: 'd',
      device: 'fw1',
      method: 'nat_log',
      certainty: 'exact',
      user: 'alice',
      mac: '02:00:00:00:00:01',
      hostname: '',
      inside: '100.64.0.1',
      inside_port: 4000,
      public: '203.0.113.5',
      public_port: 1024,
      start: AT - 1000,
      end: AT + 1000,
      contact: { name: 'Alice Smith' },
    },
  ],
  notes: ['The server contacted was not named.'],
  searched: ['fw1'],
}

const base: Record<string, Handler> = {
  'GET /api/v1/auth/setup': () => json({ required: false }),
  'GET /api/v1/auth/session': () => json(ipdrSession),
  'GET /api/v1/ipdr/me': () => json(me),
  'GET /api/v1/ipdr/cases': () => json([]),
  'GET /api/v1/ipdr/overview': () => json({ online: 12, attention: [], recent_searches: [] }),
}

describe('IPDR portal', () => {
  it('has its own sign-in page with the operator’s name', async () => {
    mockApi({
      ...base,
      'GET /api/v1/auth/session': () => problem(401, 'auth.required'),
      'GET /api/v1/ipdr/branding': () => json({ organisation: 'Example ISP', logo: '' }),
    })
    renderAt('/ipdr/cases')
    expect(await screen.findByText('Example ISP · IPDR')).toBeInTheDocument()
    expect(screen.getByLabelText('User name')).toBeInTheDocument()
  })

  it('shows the ipdr role nothing but the portal', async () => {
    mockApi(base)
    renderAt('/dashboard')
    expect(await screen.findByText('12')).toBeInTheDocument()
    const nav = screen.getByRole('navigation', { name: 'IPDR pages' })
    expect(within(nav).getByRole('link', { name: 'Search' })).toBeInTheDocument()
    expect(within(nav).queryByRole('link', { name: 'Settings' })).not.toBeInTheDocument()
    expect(screen.queryByRole('link', { name: 'Policy' })).not.toBeInTheDocument()
  })

  it('is a section of the console for an administrator', async () => {
    mockApi({
      ...base,
      'GET /api/v1/auth/session': () => json(adminSession),
      'GET /api/v1/ipdr/me': () => json({ ...me, admin: true }),
    })
    renderAt('/ipdr')
    expect(await screen.findByRole('link', { name: 'Policy' })).toBeInTheDocument()
    const nav = screen.getByRole('navigation', { name: 'IPDR pages' })
    expect(await within(nav).findByRole('link', { name: 'Settings' })).toBeInTheDocument()
  })

  it('searches only with a reason, in the portal’s time zone', async () => {
    const { calls } = mockApi({
      ...base,
      'POST /api/v1/ipdr/searches': () => json({ search, answers: [answer] }),
      'GET /api/v1/ipdr/searches/s1': () => json({ search, answers: [answer] }),
    })
    const user = userEvent.setup()
    renderAt('/ipdr/search')
    await user.type(await screen.findByLabelText('Public address'), '203.0.113.5')
    await user.type(screen.getByLabelText('Public port'), '1024')
    const at = screen.getByLabelText('Time')
    await user.type(at, '2027-01-01T14:00:00')
    const go = screen.getByRole('button', { name: 'Search' })
    expect(go).toBeDisabled()
    await user.type(screen.getByLabelText('Reason'), 'letter 7')
    expect(go).toBeEnabled()
    await user.click(go)
    expect(await screen.findByRole('link', { name: 'alice' })).toBeInTheDocument()
    expect(screen.getByText('Alice Smith')).toBeInTheDocument()
    expect(screen.getByText('The server contacted was not named.')).toBeInTheDocument()
    expect(screen.getAllByText(/2027-01-01 14:00:00/).length).toBeGreaterThan(0)
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({
      reason: 'letter 7',
      requests: [{ kind: 'public', address: '203.0.113.5', port: 1024, at: AT }],
    })
  })

  it('reads a pasted request and searches what was ticked', async () => {
    const item = (port: number) => ({
      request: { kind: 'public', address: '203.0.113.5', port, at: AT },
      format: 'table',
      raw: 'x',
    })
    const { calls } = mockApi({
      ...base,
      'POST /api/v1/ipdr/parse': () =>
        json({ items: [item(1), item(2)], unparsed: [{ raw: 'junk 1.2.3.4', error: 'no time' }] }),
      'POST /api/v1/ipdr/searches': () => json({ search, answers: [answer] }),
      'GET /api/v1/ipdr/searches/s1': () => json({ search, answers: [answer] }),
    })
    const user = userEvent.setup()
    renderAt('/ipdr/search')
    await user.type(await screen.findByLabelText('Reason'), 'letter 7')
    await user.click(screen.getByRole('tab', { name: 'Paste a request' }))
    await user.type(screen.getByLabelText('Text of the request'), 'table')
    await user.click(screen.getByRole('button', { name: 'Read the request' }))
    expect(await screen.findByText('junk 1.2.3.4')).toBeInTheDocument()
    await user.click(screen.getByRole('checkbox', { name: /203.0.113.5:1,/ }))
    await user.click(screen.getByRole('button', { name: 'Search 1' }))
    await waitFor(() =>
      expect(calls.find((c) => c.path.endsWith('/searches') && c.method === 'POST')?.body).toEqual({
        reason: 'letter 7',
        requests: [item(2).request],
      }),
    )
  })

  it('opens a case and works on it', async () => {
    const one = {
      id: 'c1',
      number: '2027-0001',
      title: 'Letter 7',
      status: 'open',
      owner: 'ben',
      assignees: [],
      created: AT,
      updated: AT,
      events: [{ at: AT, by: 'ben', kind: 'created' }],
      revision: 1,
    }
    let status = 'open'
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/ipdr/cases/c1': () => json({ case: { ...one, status }, searches: [] }),
      'POST /api/v1/ipdr/cases': () => json({ case: one, searches: [] }),
      'PATCH /api/v1/ipdr/cases/c1': () => {
        status = 'closed'
        return json({ case: { ...one, status, revision: 2 }, searches: [] })
      },
    })
    const user = userEvent.setup()
    renderAt('/ipdr/cases')
    await user.click(await screen.findByRole('button', { name: 'New case' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Title'), 'Letter 7')
    await user.click(within(dialog).getByRole('button', { name: 'Open the case' }))
    expect(
      await screen.findByRole('heading', { level: 1, name: '2027-0001 · Letter 7' }),
    ).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Close the case' }))
    await user.click(
      within(screen.getByRole('dialog')).getByRole('button', { name: 'Close the case' }),
    )
    expect(await screen.findByRole('button', { name: 'Open again' })).toBeInTheDocument()
    expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ revision: 1, status: 'closed' })
  })
})
