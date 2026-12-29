import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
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

function renderAt(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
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

// A record as the agent returns it from the real Zeek http.log line in
// agent/internal/zeek/testdata (ADR-0126).
const httpRecord = {
  ts: 1798152792561,
  uid: 'C7bBB732EdjaNKe7h2',
  src: '10.0.1.2',
  src_port: 58366,
  dst: '10.0.2.2',
  dst_port: 8080,
  fields: {
    method: 'GET',
    host: '10.0.2.2:8080',
    uri: '/zeek-e2e-1',
    status_code: '200',
    user_agent: 'gencore-e2e/1.0',
  },
}

function routes(patches: unknown[], zeek: object | undefined) {
  return {
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/security/zeek': () =>
      json({
        enabled: !!zeek,
        zones: [],
        unit: zeek ? 'active' : '',
        interfaces: zeek ? ['host-eth1'] : [],
        collecting: !!zeek,
        records: zeek ? { zeek_conn: 1200, zeek_http: 34 } : {},
        errors: {},
        backlog_bytes: 0,
      }),
    'GET /api/v1/analytics/zeek': ({ url }: { url: URL }) =>
      json({
        log: url.searchParams.get('log') ?? 'conn',
        records: url.searchParams.get('log') === 'http' ? [httpRecord] : [],
      }),
    'GET /api/v1/captures': ({ url }: { url: URL }) =>
      json({
        sessions:
          url.searchParams.get('peer') === '10.0.2.2'
            ? [
                {
                  session_id: '42',
                  profile: 'web',
                  profile_index: 0,
                  trigger: 'policy',
                  first: '2026-12-22T10:13:12Z',
                  last: '2026-12-22T10:13:13Z',
                  packets: 12,
                  bytes: 4000,
                  stored: 4000,
                  proto: 6,
                  src: '10.0.1.2:58366',
                  dst: '10.0.2.2:8080',
                  segments: 1,
                },
              ]
            : [],
      }),
    'GET /api/v1/config/status': () => json({ has_candidate: false }),
    'GET /api/v1/config/running': () =>
      json({
        version: { n: 3 },
        config: {
          security: zeek ? { zeek } : {},
          policy: { zones: [{ name: 'lan' }, { name: 'wan' }, { name: 'dmz' }], rules: [] },
        },
      }),
    'PATCH /api/v1/config/candidate': ({ body }: { body: unknown }) => {
      patches.push(body)
      return json({ problems: [] })
    },
  }
}

describe('Threats › Network logs (Zeek)', () => {
  it('turns the sensor on for chosen zones', async () => {
    const patches: unknown[] = []
    mockApi(routes(patches, undefined))
    const user = userEvent.setup()
    renderAt('/threats?view=zeek')
    expect(await screen.findByTestId('zeek-status')).toHaveTextContent('The sensor is off.')
    const on = await screen.findByLabelText(/Run the Zeek sensor/)
    await user.click(on)
    await user.click(screen.getByLabelText('lan'))
    await user.click(screen.getByLabelText('dmz'))
    await user.click(screen.getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() =>
      expect(patches[0]).toEqual([
        { op: 'add', path: '/security/zeek', value: { enabled: true, zones: ['lan', 'dmz'] } },
      ]),
    )
  })

  it('shows the state, filters a log and follows one connection', async () => {
    const { calls } = mockApi(routes([], { enabled: true }))
    const user = userEvent.setup()
    renderAt('/threats')
    await user.click(await screen.findByRole('link', { name: 'Network logs (Zeek)' }))
    expect(await screen.findByTestId('zeek-status')).toHaveTextContent(
      'Zeek is active, watching host-eth1; 1,234 records stored',
    )
    await user.selectOptions(screen.getByLabelText('Log'), 'http')
    const table = await screen.findByRole('table', { name: 'Zeek network logs' })
    expect(await within(table).findByText('/zeek-e2e-1')).toBeInTheDocument()
    expect(within(table).getByText('10.0.1.2:58366')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Port'), '8080')
    await user.click(within(table).getByRole('button', { name: 'C7bBB732EdjaNKe7h2' }))
    await waitFor(() => {
      const last = calls.filter((c) => c.path === '/api/v1/analytics/zeek').at(-1)
      expect(last?.query.get('log')).toBe('http')
      expect(last?.query.get('port')).toBe('8080')
      expect(last?.query.get('uid')).toBe('C7bBB732EdjaNKe7h2')
      expect(last?.query.get('window')).toBe('24h')
    })
    // The record's details open in a dialog with every field.
    await user.click(within(table).getAllByRole('button')[0])
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText('gencore-e2e/1.0')).toBeInTheDocument()
    // Its connection's packets, when the appliance captured them (IDS-10).
    await user.click(within(dialog).getByRole('button', { name: 'Find packet capture' }))
    expect(await within(dialog).findByRole('button', { name: /42/ })).toBeInTheDocument()
    expect(within(dialog).getByText(/12 packets captured \(policy\)/)).toBeInTheDocument()
    const find = calls.filter((c) => c.path === '/api/v1/captures').at(-1)
    expect(find?.query.get('addr')).toBe('10.0.1.2')
    expect(find?.query.get('peer')).toBe('10.0.2.2')
    expect(find?.query.get('port')).toBe('8080')
    expect(new Date(find?.query.get('since') ?? '').getTime()).toBe(httpRecord.ts - 60_000)
  })
})
