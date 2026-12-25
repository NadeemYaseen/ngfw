import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from './App'
import { AuthProvider } from './auth/AuthProvider'
import { ThemeProvider } from './design/theme/ThemeProvider'
import { adminSession, json, mockApi, problem, version1, version2 } from './test/mockApi'

// jsdom has no canvas; replace the echarts wrapper with an accessible stub.
vi.mock('./design/charts/EChart', () => ({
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

const dashboard = {
  window: '1h',
  generated_at: '2026-11-16T12:00:00Z',
  traffic: [
    {
      name: 'lan',
      points: [
        [1763290800000, 800],
        [1763290860000, 900],
      ],
    },
  ],
  top_apps: [{ label: 'TLS.YouTube', value: 9000 }],
  top_clients: [{ label: '10.20.10.5', value: 9000 }],
  top_countries: [{ label: 'US', value: 9500 }],
  alerts: [
    {
      ts: 1763290800000,
      severity: 1,
      signature: 'ET EXPLOIT test',
      category: 'Attempted Admin',
      src: '203.0.113.9',
      dst: '10.20.10.5',
      dst_port: 445,
      action: 'blocked',
      sid: 2024217,
    },
  ],
  totals: {
    bytes_window: 10060,
    flows_window: 3,
    sessions_window: 4321,
    alerts_24h: 1,
    blocked_24h: 1,
    current_bps: 900,
    active_clients: 2,
  },
}

const authenticated = {
  'GET /api/v1/auth/setup': () => json({ required: false }),
  'GET /api/v1/auth/session': () => json(adminSession),
  'GET /api/v1/analytics/dashboard': () => json(dashboard),
}

describe('App shell (authenticated)', () => {
  it('redirects / to the dashboard and shows the signed-in user', async () => {
    mockApi(authenticated)
    renderAt('/')
    expect(await screen.findByRole('heading', { level: 1, name: 'Dashboard' })).toBeInTheDocument()
    expect(await screen.findByRole('img', { name: /Traffic by zone/ })).toBeInTheDocument()
    expect(screen.getByText('ET EXPLOIT test')).toBeInTheDocument()
    expect(screen.getByLabelText('Severity critical')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: /admin/ })).toHaveAttribute('href', '/system/account')
  })

  it('shows the Internet links on the dashboard when multi-WAN is configured', async () => {
    const link = (name: string, up: boolean) => ({
      name,
      interface: name,
      weight: 1,
      tier: 1,
      up,
      probing: true,
      loss_percent: up ? 0 : 100,
      latency_ms: up ? 10 : -1,
      pinned: true,
    })
    mockApi({
      ...authenticated,
      'GET /api/v1/network/wan-links': () =>
        json({ links: [link('fiber', true), link('lte', false)] }),
    })
    renderAt('/dashboard')
    const tile = (await screen.findByText('Internet links')).closest(
      '[role="group"]',
    ) as HTMLElement
    expect(within(tile).getByText('1 of 2 up')).toBeInTheDocument()
    expect(within(tile).getByText('Down: lte')).toBeInTheDocument()
  })

  it('navigates via the primary navigation and marks the active link', async () => {
    mockApi(authenticated)
    const user = userEvent.setup()
    renderAt('/dashboard')
    await screen.findByRole('heading', { level: 1, name: 'Dashboard' })
    await user.click(screen.getByRole('link', { name: 'Policy' }))
    expect(screen.getByRole('heading', { level: 1, name: 'Policy' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'Policy' })).toHaveAttribute('aria-current', 'page')
  })

  it('renders a not-found page for unknown routes', async () => {
    mockApi(authenticated)
    renderAt('/nope')
    expect(
      await screen.findByRole('heading', { level: 1, name: 'Page not found' }),
    ).toBeInTheDocument()
  })

  it('logs out from the header and lands on the login page', async () => {
    const { calls } = mockApi({
      ...authenticated,
      'POST /api/v1/auth/logout': () => json(undefined, 204),
    })
    const user = userEvent.setup()
    renderAt('/dashboard')
    await screen.findByRole('heading', { level: 1, name: 'Dashboard' })
    await user.click(screen.getByRole('button', { name: 'Log out' }))
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    const logout = calls.find((c) => c.path === '/api/v1/auth/logout')
    expect(logout?.headers.get('X-CSRF-Token')).toBe('csrf-1')
  })
})

describe('Authentication flows', () => {
  it('sends anonymous visitors to the login page and signs them in', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/setup': () => json({ required: false }),
      'GET /api/v1/auth/session': () => problem(401, 'auth.required'),
      'POST /api/v1/auth/login': ({ body }) => {
        const b = body as { username: string; password: string }
        if (b.password !== 'correct-horse-battery')
          return problem(401, 'auth.invalid_credentials', 'invalid')
        return json({
          token: 'gst_x',
          csrf_token: 'csrf-2',
          user: 'admin',
          role: 'admin',
          expires_at: '2026-11-15T00:00:00Z',
          permissions: adminSession.permissions,
        })
      },
    })
    const user = userEvent.setup()
    renderAt('/system/config')
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument()
    await user.type(screen.getByLabelText('User name'), 'admin')
    await user.type(screen.getByLabelText('Password'), 'wrong-password-1')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('Invalid user name or password.')
    await user.clear(screen.getByLabelText('Password'))
    await user.type(screen.getByLabelText('Password'), 'correct-horse-battery')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    // Returns to the page that was requested before login.
    await waitFor(() =>
      expect(screen.getByRole('heading', { level: 1, name: 'System' })).toBeInTheDocument(),
    )
    expect(calls.filter((c) => c.path === '/api/v1/auth/login')).toHaveLength(2)
    expect(sessionStorage.getItem('gc.csrf')).toBe('csrf-2')
  })

  it('runs the first-boot wizard when setup is required', async () => {
    let setupDone = false
    const { calls } = mockApi({
      'GET /api/v1/auth/setup': () =>
        json(setupDone ? { required: false } : { required: true, users: ['admin'] }),
      'GET /api/v1/auth/session': () => problem(401, 'auth.required'),
      'POST /api/v1/auth/setup': () => {
        setupDone = true
        return json(undefined, 204)
      },
      'POST /api/v1/auth/login': () =>
        json({
          token: 'gst_x',
          csrf_token: 'csrf-3',
          user: 'admin',
          role: 'admin',
          expires_at: '2026-11-15T00:00:00Z',
          permissions: adminSession.permissions,
        }),
    })
    const user = userEvent.setup()
    renderAt('/')
    expect(
      await screen.findByRole('heading', { name: 'Welcome to Gencore NGFW' }),
    ).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Next' }))
    const submit = screen.getByRole('button', { name: 'Set password and sign in' })
    expect(submit).toBeDisabled()
    await user.type(screen.getByLabelText('Password'), 'short')
    expect(screen.getByRole('alert')).toHaveTextContent('At least 12 characters are required.')
    await user.clear(screen.getByLabelText('Password'))
    await user.type(screen.getByLabelText('Password'), 'a-long-admin-passphrase')
    await user.type(screen.getByLabelText('Confirm password'), 'a-long-admin-passphrase')
    expect(submit).toBeEnabled()
    await user.click(submit)
    expect(await screen.findByRole('heading', { level: 1, name: 'Dashboard' })).toBeInTheDocument()
    const setup = calls.find((c) => c.method === 'POST' && c.path === '/api/v1/auth/setup')
    expect(setup?.body).toEqual({ username: 'admin', password: 'a-long-admin-passphrase' })
  })
})

describe('System pages', () => {
  it('shows configuration versions and commits the candidate', async () => {
    let hasCandidate = true
    const { calls } = mockApi({
      ...authenticated,
      'GET /api/v1/config/status': () =>
        json({ running: version2, has_candidate: hasCandidate, schema_version: 1, versions: 2 }),
      'GET /api/v1/config/versions': () => json({ versions: [version2, version1], total: 2 }),
      'GET /api/v1/config/candidate': () =>
        hasCandidate
          ? json({ config: {}, problems: [], base: 2 })
          : problem(404, 'config.no_candidate'),
      'GET /api/v1/config/snapshots': () => json({ snapshots: [] }),
      'POST /api/v1/config/commit': ({ body }) => {
        hasCandidate = false
        expect(body).toEqual({ message: 'rename', confirm_timeout: '5m' })
        return json({ ...version2, n: 3, message: 'rename' })
      },
    })
    const user = userEvent.setup()
    renderAt('/system/config')
    expect(await screen.findByRole('table', { name: 'Versions' })).toBeInTheDocument()
    expect(await screen.findByText(/v2 · running/)).toBeInTheDocument()
    expect(await screen.findByText('No validation findings.')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Commit message'), 'rename')
    await user.selectOptions(screen.getByLabelText('Commit-confirmed'), '5m')
    await user.click(screen.getByRole('button', { name: 'Commit' }))
    expect(await screen.findByText('Committed as version 3.')).toBeInTheDocument()
    const commit = calls.find((c) => c.path === '/api/v1/config/commit')
    expect(commit?.headers.get('X-CSRF-Token')).toBe('csrf-1')
    await waitFor(() => expect(screen.getByText('No candidate configuration')).toBeInTheDocument())
  })

  it('creates an API key and shows the token once', async () => {
    mockApi({
      ...authenticated,
      'GET /api/v1/auth/api-keys': () => json({ keys: [] }),
      'POST /api/v1/auth/api-keys': ({ body }) => {
        expect(body).toEqual({ name: 'central', role: 'operator', ttl: '720h' })
        return json(
          {
            key: {
              id: 'abcd1234',
              name: 'central',
              role: 'operator',
              created_by: 'admin',
              created_at: '2026-11-14T10:00:00Z',
            },
            token: 'gak_abcd1234_secret',
          },
          201,
        )
      },
    })
    const user = userEvent.setup()
    renderAt('/system/api-keys')
    await user.click(await screen.findByRole('button', { name: 'Create key' }))
    const dialog = screen.getByRole('dialog')
    await user.type(screen.getByLabelText('Name'), 'central')
    await user.selectOptions(screen.getByLabelText('Role'), 'operator')
    await user.selectOptions(screen.getByLabelText('Expires after'), '720h')
    await user.click(dialog.querySelector('footer button.gc-btn--primary') as HTMLElement)
    expect(await screen.findByLabelText('API key token')).toHaveTextContent('gak_abcd1234_secret')
  })

  it('hides admin-only sections from an auditor', async () => {
    mockApi({
      'GET /api/v1/auth/setup': () => json({ required: false }),
      'GET /api/v1/auth/session': () =>
        json({
          ...adminSession,
          user: 'aud',
          role: 'auditor',
          permissions: ['self', 'system:read', 'config:read', 'audit:read', 'events:read'],
        }),
      'GET /api/v1/config/status': () =>
        json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
      'GET /api/v1/system/health': () =>
        json({ status: 'ready', checks: [{ name: 'config', ok: true }] }),
      'GET /api/v1/system/version': () =>
        json({ version: 'dev', commit: 'none', build_date: 'unknown' }),
      'GET /api/v1/system/dataplane': () =>
        json({
          taken_at: '2026-11-16T12:00:00Z',
          system: {
            vector_rate: 4,
            input_rate: 120000,
            workers: 2,
            vector_rate_per_worker: [3, 5],
            heartbeat: 1,
          },
          interfaces: [
            {
              index: 1,
              name: 'eth0',
              rx_packets: 100,
              rx_bytes: 6400,
              tx_packets: 90,
              tx_bytes: 5760,
              rx_errors: 0,
              tx_errors: 0,
              drops: 3,
              punts: 0,
              rx_no_buf: 0,
              rx_miss: 0,
            },
          ],
          errors: [],
          buffers: [],
        }),
    })
    renderAt('/system')
    const nav = await screen.findByRole('navigation', { name: 'System sections' })
    expect(nav).toHaveTextContent('Configuration')
    expect(nav).toHaveTextContent('Audit log')
    expect(nav).not.toHaveTextContent('Users')
    expect(nav).not.toHaveTextContent('Backup')
    expect(await screen.findByText('v2')).toBeInTheDocument()
    expect(await screen.findByRole('table', { name: 'Data-plane interfaces' })).toHaveTextContent(
      'eth0',
    )
  })
})

describe('Dashboard', () => {
  it('shows an explanatory notice and empty states when analytics are unavailable', async () => {
    mockApi({
      'GET /api/v1/auth/setup': () => json({ required: false }),
      'GET /api/v1/auth/session': () => json(adminSession),
      'GET /api/v1/analytics/dashboard': () => problem(503, 'analytics.unavailable', 'down'),
    })
    renderAt('/dashboard')
    expect(await screen.findByText('Analytics unavailable')).toBeInTheDocument()
    expect(screen.getAllByText('No flow data in this window yet.').length).toBe(4)
  })

  it('shows live interface rates and asks only for newer points', async () => {
    const { calls } = mockApi({
      ...authenticated,
      'GET /api/v1/analytics/live/clients': () =>
        json({
          at: '2026-12-09T10:00:00Z',
          clients: [
            {
              ip: '10.0.1.20',
              hostname: 'laptop',
              zone: 'lan',
              up_bps: 1000,
              down_bps: 16_000_000,
              up_pps: 1,
              down_pps: 1400,
              flows: 2,
            },
            { ip: '198.51.100.7', up_bps: 500, down_bps: 500, up_pps: 1, down_pps: 1, flows: 1 },
          ],
        }),
      'GET /api/v1/system/dataplane/rates': () =>
        json({
          interval_ms: 1000,
          now: 2000,
          interfaces: [
            {
              name: 'lan',
              rx_bps: 1000,
              tx_bps: 2_000_000,
              rx_pps: 1,
              tx_pps: 200,
              points: [[1000, 1000, 2_000_000]],
            },
            {
              name: 'wan',
              rx_bps: 3_000_000,
              tx_bps: 1000,
              rx_pps: 300,
              tx_pps: 1,
              points: [[1000, 3_000_000, 1000]],
            },
          ],
        }),
    })
    renderAt('/dashboard')
    expect(await screen.findByText('now, all interfaces')).toBeInTheDocument()
    // Active clients: local ones by default (the Internet host is listed under All).
    const top = await screen.findByRole('table', { name: 'Active clients' })
    expect(within(top).getByText('laptop (10.0.1.20)')).toBeInTheDocument()
    expect(within(top).getByText('16 Mbps')).toBeInTheDocument()
    expect(within(top).queryByText('198.51.100.7')).not.toBeInTheDocument()
    expect(screen.getByText('Active clients (1)')).toBeInTheDocument()
    await userEvent.setup().selectOptions(screen.getByLabelText('Zone'), 'all')
    expect(within(top).getByText('198.51.100.7')).toBeInTheDocument()
    expect(within(top).getByRole('link', { name: 'laptop (10.0.1.20)' })).toHaveAttribute(
      'href',
      '/clients/10.0.1.20',
    )
    // The tile sums what every interface received: 3 Mbps + 1 kbps.
    expect(screen.getAllByText('3 Mbps')[0]).toBeInTheDocument()
    expect(screen.getByText('4,321')).toBeInTheDocument()
    expect(screen.getByRole('img', { name: 'Live traffic, wan' })).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'lan' })).toBeInTheDocument()
    await waitFor(
      () =>
        expect(
          calls.some(
            (c) => c.path === '/api/v1/system/dataplane/rates' && c.query.get('after') === '1000',
          ),
        ).toBe(true),
      { timeout: 3000 },
    )
  })

  it('requests the selected window', async () => {
    const { calls } = mockApi(authenticated)
    const user = userEvent.setup()
    renderAt('/dashboard')
    await screen.findByText('ET EXPLOIT test')
    await user.selectOptions(screen.getByLabelText('Window'), '24h')
    await waitFor(() =>
      expect(
        calls.some((c) => c.path === '/api/v1/analytics/dashboard' && c.headers !== undefined),
      ).toBe(true),
    )
    await waitFor(() => expect(screen.getAllByText('last 24 hours').length).toBeGreaterThan(0))
  })
})

describe('Two-factor authentication', () => {
  it('asks for the authenticator code after a correct password', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/setup': () => json({ required: false }),
      'GET /api/v1/auth/session': () => problem(401, 'auth.required'),
      'GET /api/v1/analytics/dashboard': () => json(dashboard),
      'POST /api/v1/auth/login': ({ body }) => {
        const b = body as { otp?: string }
        if (!b.otp) return problem(401, 'auth.mfa_required', 'enter the code')
        if (b.otp !== '123456') return problem(401, 'auth.invalid_otp', 'bad')
        return json({
          token: 'gst_x',
          csrf_token: 'c',
          user: 'admin',
          role: 'admin',
          expires_at: '2026-11-17T00:00:00Z',
          permissions: adminSession.permissions,
        })
      },
    })
    const user = userEvent.setup()
    renderAt('/dashboard')
    await user.type(await screen.findByLabelText('User name'), 'admin')
    await user.type(screen.getByLabelText('Password'), 'correct-horse-battery')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    const otp = await screen.findByLabelText('Authenticator code')
    await user.type(otp, '000000')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('alert')).toHaveTextContent('That code is not valid')
    await user.type(screen.getByLabelText('Authenticator code'), '12a3456')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'Dashboard' })).toBeInTheDocument()
    const logins = calls
      .filter((c) => c.path === '/api/v1/auth/login')
      .map((c) => (c.body as { otp?: string }).otp)
    expect(logins).toEqual([undefined, '000000', '123456'])
  })

  it('sends a restricted admin session to enrolment and confirms the code', async () => {
    let restricted = true
    const { calls } = mockApi({
      'GET /api/v1/auth/setup': () => json({ required: false }),
      'GET /api/v1/auth/session': () =>
        json({ ...adminSession, mfa_enrollment_required: restricted }),
      'GET /api/v1/auth/mfa': () =>
        json({ enabled: !restricted, required: true, enrollment_required: restricted }),
      'POST /api/v1/auth/mfa/enroll': () =>
        json({
          secret: 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
          uri: 'otpauth://totp/Gencore%20NGFW:admin@fw?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP',
          expires_at: '2026-11-16T12:10:00Z',
        }),
      'POST /api/v1/auth/mfa/confirm': () => {
        restricted = false
        return json({ enabled: true, required: true, enrollment_required: false })
      },
      'GET /api/v1/analytics/dashboard': () => json(dashboard),
    })
    const user = userEvent.setup()
    renderAt('/policy')
    expect(await screen.findByText(/requires two-factor authentication/)).toBeInTheDocument()
    expect(screen.getByRole('heading', { level: 1, name: 'System' })).toBeInTheDocument()
    await user.click(await screen.findByRole('button', { name: 'Set up authenticator' }))
    expect(await screen.findByLabelText('Key')).toHaveTextContent('JBSW Y3DP EHPK 3PXP')
    await user.type(screen.getByLabelText('Current code'), '654321')
    await user.click(screen.getByRole('button', { name: 'Confirm' }))
    expect(await screen.findByText('Two-factor authentication is enabled.')).toBeInTheDocument()
    const confirm = calls.find((c) => c.path === '/api/v1/auth/mfa/confirm')
    expect(confirm?.body).toEqual({ code: '654321' })
    await waitFor(() =>
      expect(screen.queryByText(/requires two-factor authentication/)).not.toBeInTheDocument(),
    )
  })
})

describe('Hardware and support pages', () => {
  it('shows the detected tier, plan and NICs', async () => {
    mockApi({
      ...authenticated,
      'GET /api/v1/system/hardware': () =>
        json({
          inventory: {
            cpus: Array.from({ length: 16 }, (_, i) => ({
              id: i,
              core: i,
              socket: 0,
              sibling: false,
            })),
            memory_mb: 65536,
            hugepage_kb: 1048576,
            virtual: false,
            devices: [
              {
                pci: '0000:3b:00.0',
                driver: 'ice',
                vendor: '8086',
                device_id: '1592',
                numa_node: 0,
                if_name: 'ens1f0',
                mac: '',
                max_queues: 64,
              },
            ],
          },
          auto_tier: 'enterprise',
          tier: 'virtual',
          override: 'VIRT',
          plan: {
            tier: 'virtual',
            main_core: 0,
            vpp_workers: [1, 2, 3, 4],
            suricata_workers: [5, 6],
            service_cores: [7, 8, 9, 10, 11],
            hugepage_mb: 4096,
            hugepage_size_kb: 1048576,
            run_clickhouse: false,
            devices: [],
            warnings: ['no NIC supports RSS'],
          },
        }),
    })
    renderAt('/system/hardware')
    expect(await screen.findByText('1-4')).toBeInTheDocument()
    expect(screen.getByText('7-11')).toBeInTheDocument()
    expect(
      screen.getByText(/set by system.hw_profile_override \(VIRT\); detection suggests enterprise/),
    ).toBeInTheDocument()
    expect(screen.getByText('no NIC supports RSS')).toBeInTheDocument()
    expect(screen.getByRole('table', { name: 'Network devices' })).toHaveTextContent('0000:3b:00.0')
  })

  it('downloads a support bundle', async () => {
    const createObjectURL = vi.fn(() => 'blob:x')
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() }))
    const { calls } = mockApi({
      ...authenticated,
      'POST /api/v1/system/support-bundle': () =>
        new Response('tgz', {
          status: 200,
          headers: {
            'Content-Type': 'application/gzip',
            'Content-Disposition': 'attachment; filename="gencore-support-fw-1.tar.gz"',
          },
        }),
    })
    const user = userEvent.setup()
    renderAt('/system/support')
    await user.click(await screen.findByRole('button', { name: 'Create support bundle' }))
    expect(await screen.findByText('Downloaded gencore-support-fw-1.tar.gz.')).toBeInTheDocument()
    expect(createObjectURL).toHaveBeenCalled()
    expect(
      calls.find((c) => c.path === '/api/v1/system/support-bundle')?.headers.get('X-CSRF-Token'),
    ).toBe('csrf-1')
  })
})
