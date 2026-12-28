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

const base = {
  'GET /api/v1/auth/setup': () => json({ required: false }),
  'GET /api/v1/auth/session': () => json(adminSession),
}

const alert = {
  ts: 1763290800000,
  severity: 1,
  signature: 'ET EXPLOIT SMB',
  category: 'Attempted Admin',
  src: '203.0.113.9',
  src_port: 4444,
  dst: '10.20.10.5',
  dst_port: 445,
  action: 'blocked',
  sid: 2024217,
  flow_id: '42',
  proto: 'TCP',
  app_proto: 'smb',
  ruleset: 'et-open',
  payload_printable: 'SMB payload',
}

const session = {
  session_id: '6281185939831494068',
  start: 1763290800000,
  end: 1763290820000,
  closed: 0,
  close_reason: '',
  in_zone: 'lan',
  out_zone: 'wan',
  proto: 6,
  src: '10.20.10.5',
  src_port: 51000,
  dst: '142.250.1.1',
  dst_port: 443,
  nat_src: '203.0.113.2',
  rule_name: 'lan to internet',
  verdict: 'allow',
  app: 'TLS.YouTube',
  sni: 'www.youtube.com',
  dpi_risks: [],
  client_host: 'laptop-1',
  client_mac: '52:54:00:12:34:56',
  client_user: '',
  bytes_fwd: 2000,
  bytes_rev: 90000,
  ids_alert_count: 1,
  ids_max_severity: 2,
  ips_action: 'drop',
}

describe('Explorers', () => {
  it('filters alerts and opens the detail', async () => {
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/analytics/alerts': () => json({ alerts: [alert] }),
    })
    const user = userEvent.setup()
    renderAt('/threats')
    await user.click(await screen.findByRole('button', { name: 'ET EXPLOIT SMB' }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByText('SMB payload')).toBeInTheDocument()
    expect(
      within(dialog).getByRole('link', { name: 'Show sessions to this destination' }),
    ).toHaveAttribute('href', '/clients?view=sessions&ip=10.20.10.5&port=445')
    await user.click(within(dialog).getByRole('button', { name: 'Close' }))
    await user.selectOptions(screen.getByLabelText('Severity'), '1')
    await waitFor(() => {
      const last = calls.filter((c) => c.path === '/api/v1/analytics/alerts').at(-1)
      expect(last?.query.get('severity')).toBe('1')
      expect(last?.query.get('window')).toBe('24h')
    })
  })

  it('lists the noisiest signatures and suppresses one for its only source', async () => {
    const patches: unknown[] = []
    mockApi({
      ...base,
      'GET /api/v1/analytics/alerts': () => json({ alerts: [] }),
      'GET /api/v1/analytics/signatures': () =>
        json({
          signatures: [
            {
              sid: 2013028,
              gid: 1,
              signature: 'ET POLICY curl User-Agent',
              category: 'Policy',
              severity: 3,
              alerts: 420,
              blocked: 0,
              sources: 1,
              destinations: 12,
              top_source: '10.20.10.9',
              top_destination: '1.1.1.1',
              last: 1763290820000,
            },
          ],
        }),
      'GET /api/v1/config/status': () => json({ has_candidate: false }),
      'GET /api/v1/config/running': () => json({ version: 3, config: { security: {} } }),
      'PATCH /api/v1/config/candidate': (req) => {
        patches.push(req.body)
        return json({ problems: [] })
      },
    })
    const user = userEvent.setup()
    renderAt('/threats')
    const table = await screen.findByRole('table', { name: 'Noisiest signatures' })
    expect(within(table).getByText('1 → 12 (most from 10.20.10.9)')).toBeInTheDocument()
    await user.click(within(table).getByRole('button', { name: 'Suppress signature 2013028' }))
    const dialog = await screen.findByRole('dialog', { name: 'Suppress signature 2013028' })
    expect(within(dialog).getByLabelText('Addresses')).toHaveValue('10.20.10.9')
    await user.type(within(dialog).getByLabelText('Note'), 'build server')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/security/suppressions',
        value: [{ sid: 2013028, track: 'by_src', ips: ['10.20.10.9'], note: 'build server' }],
      },
    ])
  })

  it('lists ARP-spoofing and loop alerts with the address filter', async () => {
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/analytics/alerts': () => json({ alerts: [] }),
      'GET /api/v1/analytics/l2-events': () =>
        json({
          events: [
            {
              ts: 1763290820000,
              kind: 'flip_flop',
              severity: 'critical',
              interface: 'lan',
              addr: '192.168.1.20',
              mac: '02:00:00:00:00:20',
              prev_mac: '02:00:00:00:66:66',
              rate: 0,
              text: '192.168.1.20 alternates',
            },
            {
              ts: 1763290810000,
              kind: 'broadcast_storm',
              severity: 'critical',
              interface: 'lan',
              addr: '',
              mac: '',
              prev_mac: '',
              rate: 52000,
              text: 'storm',
            },
          ],
        }),
    })
    const user = userEvent.setup()
    renderAt('/threats')
    const table = await screen.findByRole('table', { name: 'ARP spoofing and loops' })
    expect(await within(table).findByText('Two MACs answer for one address')).toBeInTheDocument()
    expect(within(table).getByText('02:00:00:00:66:66 → 02:00:00:00:00:20')).toBeInTheDocument()
    expect(within(table).getByText('52,000 per second')).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Alert level'), 'critical')
    await user.type(screen.getByLabelText('Address'), '192.168.1.20')
    await waitFor(() => {
      const last = calls.filter((c) => c.path === '/api/v1/analytics/l2-events').at(-1)
      expect(last?.query.get('level')).toBe('critical')
      expect(last?.query.get('ip')).toBe('192.168.1.20')
    })
  })

  it('shows inline inspection and warns when Suricata stops passing traffic', async () => {
    const counters = {
      sent: 1200,
      parked: 1000,
      released: 990,
      dropped: 10,
      released_unhealthy: 0,
      dropped_unhealthy: 0,
      bypass_unhealthy: 0,
      overflow: 0,
      duplicate: 0,
      gso: 0,
      copy_fail: 0,
      echo_unmatched: 200,
      heartbeats: 50,
    }
    let healthy = true
    mockApi({
      ...base,
      'GET /api/v1/analytics/alerts': () => json({ alerts: [] }),
      'GET /api/v1/firewall/inspection': () =>
        json({
          available: true,
          transport: true,
          healthy,
          fail_closed: false,
          timeout_ms: 200,
          interfaces: [{ name: 'lan', mode: 'inline' }],
          counters: healthy ? counters : { ...counters, bypass_unhealthy: 42 },
          at: '2026-11-26T10:00:00Z',
        }),
    })
    const first = renderAt('/threats')
    expect(await screen.findByText('Suricata is passing traffic')).toBeInTheDocument()
    expect(screen.getByText('Packets dropped by Suricata').nextElementSibling).toHaveTextContent(
      '10',
    )
    expect(screen.getByText('Prevent')).toBeInTheDocument()
    first.unmount()
    healthy = false
    renderAt('/threats')
    expect(await screen.findByText('Suricata is not passing traffic')).toBeInTheDocument()
    expect(screen.getByText(/forwarded without inspection \(fail-open\)/)).toBeInTheDocument()
    expect(screen.getByText('Packets forwarded uninspected').nextElementSibling).toHaveTextContent(
      '42',
    )
  })

  it('lists addresses alerts blocked and unblocks one', async () => {
    let addresses = [
      {
        addr: '203.0.113.66',
        since: '2026-12-04T10:00:00Z',
        until: '2026-12-04T11:00:00Z',
        profile: 'guard',
        signature: 'ET MALWARE beacon',
        sid: 2030001,
      },
    ]
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/analytics/alerts': () => json({ alerts: [] }),
      'GET /api/v1/security/blocks': () =>
        json({
          addresses,
          flows: [
            {
              at: '2026-12-04T10:00:00Z',
              proto: 'TCP',
              src: '10.20.0.5:51000',
              dst: '203.0.113.66:443',
              profile: 'guard',
              signature: 'ET MALWARE beacon',
              sid: 2030001,
              severity: 1,
            },
          ],
          stats: {
            considered: 3,
            flows_blocked: 1,
            not_found: 2,
            other_profile: 0,
            duplicates: 0,
            exceptions: 0,
            dropped: 0,
            errors: 0,
          },
          at: '2026-12-04T10:01:00Z',
        }),
      'POST /api/v1/security/blocks/unblock': () => {
        addresses = []
        return new Response(null, { status: 204 })
      },
    })
    const user = userEvent.setup()
    renderAt('/threats')
    expect(await screen.findByText('Blocked by alerts')).toBeInTheDocument()
    expect(screen.getByText('TCP 10.20.0.5:51000 → 203.0.113.66:443')).toBeInTheDocument()
    expect(screen.getByText(/1 connections blocked; 2 alerts for traffic/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Unblock 203.0.113.66' }))
    await waitFor(() =>
      expect(calls.find((c) => c.path === '/api/v1/security/blocks/unblock')?.body).toEqual({
        addr: '203.0.113.66',
      }),
    )
    expect(await screen.findByText('No address is blocked.')).toBeInTheDocument()
  })

  it("shows each client's rates now and follows one in the chart", async () => {
    let n = 0
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/analytics/live/clients': () => {
        n++
        return json({
          at: new Date(1763290800000 + n * 1000).toISOString(),
          clients: [
            {
              ip: '10.20.10.6',
              user: 'alice',
              up_bps: 1000,
              down_bps: 500_000,
              up_pps: 1,
              down_pps: 50,
              flows: 1,
            },
            {
              ip: '10.20.10.5',
              hostname: 'laptop-1',
              mac: '52:54:00:12:34:56',
              up_bps: 100_000,
              down_bps: 16_000_000,
              up_pps: 10,
              down_pps: 1400,
              flows: 3,
            },
          ],
        })
      },
    })
    const user = userEvent.setup()
    renderAt('/clients?view=live')
    const table = await screen.findByRole('table', { name: 'Clients now' })
    expect(await within(table).findByText('16 Mbps')).toBeInTheDocument()
    expect(within(table).getByText('alice')).toBeInTheDocument()
    expect(screen.getByText(/2 active clients: 16.5 Mbps download/)).toBeInTheDocument()
    // The busiest client is followed first; picking another follows it.
    expect(screen.getByRole('img', { name: 'laptop-1, live' })).toBeInTheDocument()
    await user.click(within(table).getByRole('button', { name: 'Show 10.20.10.6 in the chart' }))
    expect(screen.getByRole('img', { name: '10.20.10.6, live' })).toBeInTheDocument()
    await user.type(screen.getByLabelText('Search'), 'laptop')
    expect(within(table).queryByText('alice')).not.toBeInTheDocument()
    expect(calls.find((c) => c.path === '/api/v1/analytics/live/clients')?.query.get('limit')).toBe(
      '100',
    )
  })

  it('blocks a user and unblocks an address on the Blocked tab', async () => {
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/security/blocks': () =>
        json({
          addresses: [
            {
              addr: '10.20.10.9',
              since: '2026-12-09T09:00:00Z',
              profile: 'manual',
              signature: '',
              sid: 0,
              manual: true,
              reason: 'abuse',
              by: 'admin',
            },
            {
              addr: '203.0.113.9',
              since: '2026-12-09T09:00:00Z',
              until: '2026-12-09T10:00:00Z',
              profile: 'guard',
              signature: 'ET X',
              sid: 1,
            },
          ],
          users: [],
          flows: [],
          stats: {
            considered: 1,
            flows_blocked: 1,
            not_found: 0,
            other_profile: 0,
            duplicates: 0,
            exceptions: 0,
            dropped: 0,
            errors: 0,
          },
          at: '',
        }),
      'POST /api/v1/security/blocks/block': () => new Response(null, { status: 204 }),
      'POST /api/v1/security/blocks/unblock': () => new Response(null, { status: 204 }),
    })
    const user = userEvent.setup()
    renderAt('/clients?view=blocked')
    const addrs = await screen.findByRole('table', { name: 'Blocked addresses' })
    expect(await within(addrs).findByText('10.20.10.9')).toBeInTheDocument()
    expect(within(addrs).getByText('until unblocked')).toBeInTheDocument()
    // Alert blocks belong to Threats.
    expect(within(addrs).queryByText('203.0.113.9')).not.toBeInTheDocument()
    await user.click(within(addrs).getByRole('button', { name: 'Unblock 10.20.10.9' }))
    await waitFor(() =>
      expect(calls.find((c) => c.path === '/api/v1/security/blocks/unblock')?.body).toEqual({
        addr: '10.20.10.9',
      }),
    )
    await user.click(screen.getByRole('button', { name: 'Block a client or user' }))
    const dialog = await screen.findByRole('dialog', { name: 'Block a client or user' })
    await user.selectOptions(within(dialog).getByLabelText('Block'), 'user')
    await user.type(within(dialog).getByLabelText('User'), 'bob')
    await user.selectOptions(within(dialog).getByLabelText('For'), '1440')
    await user.click(within(dialog).getByRole('button', { name: 'Block' }))
    await waitFor(() =>
      expect(calls.find((c) => c.path === '/api/v1/security/blocks/block')?.body).toEqual({
        user: 'bob',
        minutes: 1440,
      }),
    )
  })

  it('drills from a client into its sessions', async () => {
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/analytics/clients': () =>
        json({
          clients: [
            {
              ip: '10.20.10.5',
              bytes: 92000,
              flows: 2,
              apps: 1,
              top_app: 'TLS.YouTube',
              last_seen: 1763290800000,
              mac: '52:54:00:12:34:56',
              hostname: 'laptop-1',
              user: '',
              zone: 'lan',
            },
          ],
        }),
      'GET /api/v1/analytics/sessions': () =>
        json({
          sessions: [
            session,
            {
              ...session,
              session_id: '2',
              src_port: 51001,
              closed: 1,
              close_reason: 'rst',
              capture_ref: '11111111-1111-4111-8111-111111111111',
            },
          ],
        }),
      'GET /api/v1/captures/2.pcap': () => new Response(new Blob(['pcap']), { status: 200 }),
    })
    const user = userEvent.setup()
    renderAt('/clients')
    await user.click(await screen.findByRole('button', { name: 'Sessions of 10.20.10.5' }))
    const table = await screen.findByRole('table', { name: 'Sessions' })
    expect(
      await within(table).findByText('tcp 10.20.10.5:51000 → 142.250.1.1:443'),
    ).toBeInTheDocument()
    expect(within(table).getAllByText('1 alert(s)')).toHaveLength(2)
    // An open session says so; a closed one how it ended (ADR-0101).
    expect(within(table).getByText('open')).toBeInTheDocument()
    expect(within(table).getByTitle('One side reset the connection')).toHaveTextContent('reset')
    // Only the captured session offers its packets (CAP-03).
    expect(within(table).getAllByRole('button', { name: /as pcap$/ })).toHaveLength(1)
    URL.createObjectURL = vi.fn(() => 'blob:x')
    URL.revokeObjectURL = vi.fn()
    await user.click(within(table).getByRole('button', { name: 'Download session 2 as pcap' }))
    await waitFor(() => expect(calls.some((c) => c.path === '/api/v1/captures/2.pcap')).toBe(true))
    const last = calls.filter((c) => c.path === '/api/v1/analytics/sessions').at(-1)
    expect(last?.query.get('ip')).toBe('10.20.10.5')
  })

  it('lists users by traffic and opens a user with their addresses and sessions', async () => {
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/analytics/users': () =>
        json({
          users: [
            {
              user: 'alice@corp',
              bytes: 92000,
              flows: 2,
              addresses: ['10.20.10.5'],
              top_app: 'TLS.YouTube',
              last_seen: 1763290800000,
            },
          ],
        }),
      'GET /api/v1/analytics/users/alice%40corp': () =>
        json({
          user: 'alice@corp',
          window: '24h',
          bytes: 92000,
          flows: 2,
          timeline: [{ ts: 1763290800000, bytes: 92000 }],
          apps: [{ app: 'TLS.YouTube', bytes: 92000, flows: 2 }],
          addresses: [
            { addr: '10.20.10.5', bytes: 90000, flows: 1, last_seen: 1763290800000 },
            { addr: '2001:db8::5', bytes: 2000, flows: 1, last_seen: 1763290700000 },
          ],
          monthly: [{ ts: 1761955200000, bytes: 92000 }],
        }),
      'GET /api/v1/analytics/sessions': () =>
        json({ sessions: [{ ...session, client_user: 'alice@corp' }] }),
    })
    const user = userEvent.setup()
    renderAt('/clients?view=users')
    const table = await screen.findByRole('table', { name: 'Users' })
    expect(await within(table).findByText('10.20.10.5')).toBeInTheDocument()
    expect(within(table).getByText('TLS.YouTube')).toBeInTheDocument()
    await user.click(within(table).getByRole('link', { name: 'alice@corp' }))
    const addrs = await screen.findByRole('table', { name: 'Addresses used' })
    expect(await within(addrs).findByRole('link', { name: '2001:db8::5' })).toHaveAttribute(
      'href',
      '/clients/2001%3Adb8%3A%3A5?window=24h',
    )
    expect(screen.getByRole('heading', { name: 'alice@corp' })).toBeInTheDocument()
    const last = calls.filter((c) => c.path === '/api/v1/analytics/users/alice%40corp').at(-1)
    expect(last?.query.get('window')).toBe('24h')
    // The user's sessions.
    await user.click(screen.getByRole('link', { name: 'Sessions' }))
    const sessions = await screen.findByRole('table', { name: 'Sessions' })
    expect(await within(sessions).findByText('alice@corp')).toBeInTheDocument()
    expect(screen.getByLabelText('User')).toHaveValue('alice@corp')
    const s = calls.filter((c) => c.path === '/api/v1/analytics/sessions').at(-1)
    expect(s?.query.get('user')).toBe('alice@corp')
  })
})

describe('Flow records', () => {
  afterEach(() => localStorage.clear())

  it("opens a session's records, shows flags and JA4, and saves a view", async () => {
    const flow = {
      ts: 1763290820000,
      flow_start: 1763290800000,
      flow_end: 1763290820000,
      session_id: '72057594037927945',
      direction: 'fwd',
      in_if: 'eth1',
      out_if: 'wan0',
      in_zone: 'lan',
      out_zone: 'wan',
      proto: 6,
      src: '10.20.10.5',
      src_port: 51000,
      dst: '142.250.1.1',
      dst_port: 443,
      nat_src: '',
      nat_src_port: 0,
      tcp_flags: 0x1b,
      packets: 10,
      bytes: 2000,
      rule_id: 'r-1',
      rule_name: 'lan to internet',
      verdict: 'allow',
      app: 'TLS.YouTube',
      app_category: 'Media',
      sni: 'www.youtube.com',
      ja4: 't13d1516h2_8daaf6152771_02713d6af862',
      dpi_risks: [],
      src_country: '',
      dst_country: 'US',
      client_user: '',
      exporter: 'vpp',
    }
    // Views are kept on the appliance; one saved in this browser by an earlier release moves there.
    localStorage.setItem(
      'gc.savedViews.sessions',
      JSON.stringify([{ name: 'guests', params: { zone: 'guest' } }]),
    )
    const views: Record<string, unknown> = { sessions: [], flows: [] }
    const viewRoute = ({ method, url, body }: { method: string; url: URL; body: unknown }) => {
      const v = url.pathname.split('/').at(-1) ?? ''
      if (method === 'PUT') views[v] = (body as { views: unknown }).views
      return json({ views: views[v] })
    }
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/analytics/sessions': () => json({ sessions: [session] }),
      'GET /api/v1/analytics/flows': () =>
        json({ flows: [flow, { ...flow, direction: 'rev', ts: 1 }] }),
      'GET /api/v1/auth/views/sessions': viewRoute,
      'PUT /api/v1/auth/views/sessions': viewRoute,
      'GET /api/v1/auth/views/flows': viewRoute,
      'PUT /api/v1/auth/views/flows': viewRoute,
    })
    const user = userEvent.setup()
    renderAt('/clients?view=sessions')
    await waitFor(() => expect(localStorage.getItem('gc.savedViews.sessions')).toBeNull())
    expect(views.sessions).toEqual([{ name: 'guests', params: { zone: 'guest' } }])
    const sessions = await screen.findByRole('table', { name: 'Sessions' })
    await user.click(
      await within(sessions).findByRole('link', { name: 'Flow records of 10.20.10.5:51000' }),
    )
    const table = await screen.findByRole('table', { name: 'Flow records' })
    expect(await within(table).findAllByText('SAFP')).toHaveLength(2)
    expect(within(table).getAllByText(flow.ja4)).toHaveLength(2)
    expect(within(table).getByText('to client')).toBeInTheDocument()
    let last = calls.filter((c) => c.path === '/api/v1/analytics/flows').at(-1)
    expect(last?.query.get('ip')).toBe('10.20.10.5')
    expect(last?.query.get('port')).toBe('51000')
    // Save these filters, clear them, and apply the saved view again.
    await user.type(screen.getByLabelText('Save these filters as'), 'laptop 51000')
    await user.click(screen.getByRole('button', { name: 'Save view' }))
    await waitFor(() =>
      expect((views.flows as Array<{ params: Record<string, string> }>)[0]?.params.ip).toBe(
        '10.20.10.5',
      ),
    )
    expect(localStorage.getItem('gc.savedViews.flows')).toBeNull()
    await user.clear(screen.getByLabelText('Address'))
    await user.clear(screen.getByLabelText('Port'))
    await waitFor(() =>
      expect(
        calls
          .filter((c) => c.path === '/api/v1/analytics/flows')
          .at(-1)
          ?.query.get('ip'),
      ).toBeNull(),
    )
    await user.selectOptions(screen.getByLabelText('Saved views'), 'laptop 51000')
    await waitFor(() => {
      last = calls.filter((c) => c.path === '/api/v1/analytics/flows').at(-1)
      expect(last?.query.get('ip')).toBe('10.20.10.5')
      expect(last?.query.get('port')).toBe('51000')
    })
  })
})

describe('NAT log', () => {
  it('finds the inside client of a public address and port at a time', async () => {
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/analytics/nat-log': () =>
        json({
          from: 1763290680000,
          to: 1763290920000,
          translations: [
            {
              start: 1763290790000,
              end: 0,
              proto: 6,
              inside: '10.20.10.5',
              inside_port: 51000,
              public: '203.0.113.2',
              public_port: 40000,
              dst: '142.250.1.1',
              dst_port: 443,
              last_packet: 1763290800000,
              sni: 'www.youtube.com',
              app: 'TLS.YouTube',
              client_host: 'laptop-1',
              client_mac: '52:54:00:12:34:56',
              client_user: '',
            },
          ],
        }),
    })
    const user = userEvent.setup()
    renderAt('/clients?view=nat')
    expect(await screen.findByText('laptop-1')).toBeInTheDocument()
    expect(screen.getByText('not removed yet')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Download CSV' })).toBeInTheDocument()
    await user.type(screen.getByLabelText('Public address'), '203.0.113.2')
    await user.type(screen.getByLabelText('Public port'), '40000')
    await waitFor(() => {
      const last = calls.filter((c) => c.path === '/api/v1/analytics/nat-log').at(-1)
      expect(last?.query.get('public')).toBe('203.0.113.2')
      expect(last?.query.get('public_port')).toBe('40000')
      expect(last?.query.get('at')).toBeNull()
    })
  })
})

describe('NAT log for CGNAT', () => {
  it('names the subscriber from the mapping in force then', async () => {
    mockApi({
      ...base,
      'GET /api/v1/analytics/nat-log': () =>
        json({
          from: 1763290680000,
          to: 1763290920000,
          translations: [],
          cgnat: {
            complete: false,
            answers: [
              {
                subscriber: '100.64.0.7',
                address: '198.51.100.1',
                first_port: 9216,
                last_port: 10239,
                mapping: '100.64.0.0/24>198.51.100.0/30',
                rule: 'subscribers',
                from: 1763290680000,
                to: 1763290920000,
              },
            ],
          },
        }),
    })
    renderAt('/clients?view=nat&public=198.51.100.1&public_port=9300')
    expect(await screen.findByText('CGNAT subscriber')).toBeInTheDocument()
    expect(
      screen.getByText(/Subscriber 100\.64\.0\.7 owned 198\.51\.100\.1 ports 9216–10239/),
    ).toBeInTheDocument()
    expect(
      screen.getByText(/subscribers: 100\.64\.0\.0\/24>198\.51\.100\.0\/30/),
    ).toBeInTheDocument()
    expect(screen.getByText('The mapping history may be incomplete')).toBeInTheDocument()
  })
})

describe('Web report', () => {
  it('lists the sites of all clients and who visited one', async () => {
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/analytics/web': ({ url }) =>
        json({
          window: url.searchParams.get('window'),
          totals: { sites: 2, clients: 3, bytes: 8100, blocked: 1 },
          sites: [
            {
              site: 'news.example',
              categories: ['news'],
              clients: 2,
              users: 1,
              bytes: 8000,
              flows: 3,
              blocked: 0,
              first: 1763290800000,
              last: 1763294400000,
            },
            {
              site: 'casino.example',
              categories: ['gambling'],
              clients: 1,
              users: 0,
              bytes: 100,
              flows: 1,
              blocked: 1,
              first: 1763290800000,
              last: 1763290800000,
            },
          ],
          categories: [{ category: 'news', sites: 1, clients: 2, bytes: 8000, blocked: 0 }],
          clients: url.searchParams.get('site')
            ? [
                {
                  ip: '10.0.7.20',
                  user: 'alice',
                  bytes: 6000,
                  flows: 2,
                  blocked: 0,
                  first: 1763290800000,
                  last: 1763294400000,
                },
              ]
            : undefined,
        }),
    })
    const user = userEvent.setup()
    renderAt('/clients?view=web&window=90d')
    expect(await screen.findByText('casino.example')).toBeInTheDocument()
    expect(screen.getByText('1 blocked')).toBeInTheDocument()
    expect(calls.find((c) => c.path === '/api/v1/analytics/web')?.query.get('window')).toBe('90d')
    await user.click(screen.getByRole('button', { name: 'Clients that visited news.example' }))
    const card =
      (await screen.findByRole('link', { name: '10.0.7.20' })).closest('section') ?? document.body
    expect(within(card as HTMLElement).getByText('alice')).toBeInTheDocument()
    expect(screen.getByRole('link', { name: '10.0.7.20' })).toHaveAttribute(
      'href',
      '/clients/10.0.7.20',
    )
    expect(
      calls
        .filter((c) => c.path === '/api/v1/analytics/web')
        .at(-1)
        ?.query.get('site'),
    ).toBe('news.example')
  })
})

describe('Client detail', () => {
  it('shows traffic, identity, destinations with country, risks and alerts for one client', async () => {
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/analytics/clients/10.0.0.5': () =>
        json({
          ip: '10.0.0.5',
          window: '6h',
          identity: {
            mac: '52:54:00:aa:bb:cc',
            hostname: 'laptop-5',
            user: 'alice',
            user_source: 'dhcp',
            vlan: 0,
            zone: 'lan',
            dhcp_fingerprint: '1,3,6,15',
            device_type: '',
            vendor: '',
            updated_at: 1,
          },
          bytes_up: 2000,
          bytes_down: 90000,
          flows: 2,
          timeline: [{ ts: 1763290000000, up: 2000, down: 90000 }],
          apps: [{ app: 'TLS.YouTube', bytes: 92000, flows: 2 }],
          destinations: [
            {
              addr: '142.250.1.1',
              sni: 'www.youtube.com',
              country: 'US',
              asn: 15169,
              bytes: 92000,
              flows: 2,
            },
          ],
          risks: [{ risk: 'TLS_MISSING_SNI', flows: 1 }],
          ja4: ['t13d1516h2_8daaf6152771'],
          user_agents: [],
          alerts: [],
          device: {
            type: 'computer',
            os: 'Windows',
            vendor: '',
            confidence: 'high',
            random_mac: true,
            evidence: ['user-agent: Windows NT'],
          },
          monthly: [
            { ts: Date.UTC(2026, 10, 1), up: 1_000_000, down: 5_000_000 },
            { ts: Date.UTC(2026, 11, 1), up: 2000, down: 90000 },
          ],
        }),
      'GET /api/v1/analytics/live/clients': () =>
        json({
          at: '2026-12-09T10:00:00Z',
          clients: [
            {
              ip: '10.0.0.5',
              up_bps: 1000,
              down_bps: 12_000_000,
              up_pps: 1,
              down_pps: 1000,
              flows: 4,
            },
          ],
        }),
      'GET /api/v1/firewall/connections': () =>
        json({
          at: '2026-12-09T10:00:00Z',
          connections: [
            {
              proto: 6,
              inside: '10.0.0.5:51000',
              outside: '203.0.113.2:40000',
              remote: '142.250.1.1:443',
              packets: 9,
              bytes: 9000,
              idle_seconds: 3,
              static: false,
              source: 'nat',
            },
            {
              proto: 6,
              inside: '10.0.0.6:51000',
              outside: '203.0.113.2:40001',
              remote: '142.250.1.1:443',
              packets: 1,
              bytes: 100,
              idle_seconds: 3,
              static: false,
              source: 'nat',
            },
          ],
        }),
      'POST /api/v1/firewall/connections/close-client': () => json({ closed: 1, failed: 0 }),
      'GET /api/v1/security/blocks': () =>
        json({
          addresses: [],
          users: [],
          flows: [],
          stats: {
            considered: 0,
            flows_blocked: 0,
            not_found: 0,
            other_profile: 0,
            duplicates: 0,
            exceptions: 0,
            dropped: 0,
            errors: 0,
          },
          at: '',
        }),
      'POST /api/v1/security/blocks/block': () => new Response(null, { status: 204 }),
      'GET /api/v1/analytics/sessions': () => json({ sessions: [session] }),
      'GET /api/v1/analytics/clients/10.0.0.5/web': ({ url }) =>
        json({
          ip: '10.0.0.5',
          window: '6h',
          sites: [
            {
              site: 'casino.example',
              hosts: ['www.casino.example'],
              categories: url.searchParams.get('category') === 'news' ? [] : ['gambling'],
              first: 1766480000000,
              last: 1766490000000,
              bytes: 2048,
              flows: 4,
              blocked: 4,
            },
          ],
          categories: [{ category: 'gambling', bytes: 2048, flows: 4, blocked: 4 }],
        }),
      'GET /api/v1/analytics/clients/10.0.0.5/email': () =>
        json({
          ip: '10.0.0.5',
          window: '6h',
          messages: [
            {
              ts: 1766490000000,
              server: '203.0.113.25',
              port: 25,
              mail_from: 'alice@corp.example',
              rcpt_to: ['bob@partner.example'],
              from: 'Alice <alice@corp.example>',
              to: ['bob@partner.example'],
              cc: [],
              subject: 'Quarterly figures',
              attachments: ['q4.pdf'],
            },
          ],
        }),
      'GET /api/v1/analytics/clients/10.0.0.5/files': () =>
        json({
          ip: '10.0.0.5',
          window: '6h',
          files: [
            {
              ts: 1766490000000,
              direction: 'received',
              peer: '203.0.113.80',
              peer_port: 80,
              app_proto: 'http',
              filename: '/report.pdf',
              type: 'PDF document, version 1.4',
              size: 31,
              state: 'CLOSED',
              complete: true,
              sha256: '360f7d69ec96e0d588db7c9d877dbdb6dd71b7f922ada0027a8eabf19476b285',
              host: 'files.example',
              url: '/report.pdf',
            },
            {
              ts: 1766490001000,
              direction: 'received',
              peer: '203.0.113.80',
              peer_port: 80,
              app_proto: 'http',
              filename: '/big.bin',
              type: 'data',
              size: 102400,
              state: 'TRUNCATED',
              complete: false,
              host: 'files.example',
            },
          ],
        }),
    })
    const user = userEvent.setup()
    renderAt('/clients/10.0.0.5?window=6h')
    // Files in clear text (IDS-05, ADR-0150): a hash only for a complete file.
    const files = await screen.findByRole('table', { name: 'Files' })
    expect(await within(files).findByText('/report.pdf')).toBeInTheDocument()
    expect(within(files).getByText('360f7d69ec96e0d5…')).toBeInTheDocument()
    expect(within(files).getByText('No hash (truncated)')).toBeInTheDocument()
    // E-mail from clear-text SMTP (TEL-14, ADR-0149).
    const mail = await screen.findByRole('table', { name: 'E-mail' })
    expect(await within(mail).findByText('Quarterly figures')).toBeInTheDocument()
    expect(within(mail).getByText('bob@partner.example')).toBeInTheDocument()
    expect(within(mail).getByText('q4.pdf')).toBeInTheDocument()
    expect(within(mail).getByText('203.0.113.25:25')).toBeInTheDocument()
    // Web activity: sites with their URL categories and blocked connections (TEL-14).
    const web = await screen.findByRole('table', { name: 'Web activity' })
    expect(await within(web).findByText('casino.example')).toBeInTheDocument()
    expect(within(web).getByText('gambling')).toBeInTheDocument()
    expect(within(web).getByText('4 blocked')).toBeInTheDocument()
    await user.selectOptions(screen.getByLabelText('Web categories'), 'gambling')
    await waitFor(() =>
      expect(
        calls
          .filter((c) => c.path === '/api/v1/analytics/clients/10.0.0.5/web')
          .at(-1)
          ?.query.get('category'),
      ).toBe('gambling'),
    )
    const dests = await screen.findByRole('table', { name: 'Top destinations' })
    expect(await within(dests).findByText('www.youtube.com')).toBeInTheDocument()
    expect(within(dests).getByText('US')).toBeInTheDocument()
    expect(within(dests).getByText('AS15169')).toBeInTheDocument()
    expect(screen.getAllByText('laptop-5').length).toBeGreaterThan(0)
    expect(screen.getByText('t13d1516h2_8daaf6152771')).toBeInTheDocument()
    // What the device is (ADR-0100), with how sure and the signals as a tooltip.
    const kind = screen.getByTitle('user-agent: Windows NT')
    expect(kind).toHaveTextContent('Computer · Windows')
    expect(within(kind).getByText('certain')).toBeInTheDocument()
    expect(within(kind).getByText('private MAC')).toBeInTheDocument()
    // Now: the live rate; open connections of this client only, with Close all.
    expect(await screen.findByText('12 Mbps')).toBeInTheDocument()
    const conns = await screen.findByRole('table', { name: 'Open connections (1)' })
    expect(within(conns).getByText('142.250.1.1:443')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Close all' }))
    expect(await screen.findByText(/1 connections closed/)).toBeInTheDocument()
    expect(calls.find((c) => c.path === '/api/v1/firewall/connections/close-client')?.body).toEqual(
      { ip: '10.0.0.5' },
    )
    // History: by month, newest first; latest sessions with a link to all of them.
    const months = screen.getByRole('table', { name: 'Usage by month' })
    expect(within(months).getAllByRole('row')[1]).toHaveTextContent('December 2026')
    expect(
      await screen.findByRole('link', { name: 'All sessions of this client' }),
    ).toHaveAttribute('href', '/clients?view=sessions&ip=10.0.0.5&window=6h')
    // Block, until unblocked.
    await user.click(await screen.findByRole('button', { name: 'Block' }))
    const dialog = await screen.findByRole('dialog', { name: 'Block 10.0.0.5' })
    await user.type(within(dialog).getByLabelText('Reason'), 'abuse')
    await user.click(within(dialog).getByRole('button', { name: 'Block' }))
    await waitFor(() =>
      expect(calls.find((c) => c.path === '/api/v1/security/blocks/block')?.body).toEqual({
        addr: '10.0.0.5',
        reason: 'abuse',
      }),
    )
    expect(screen.getByText('TLS_MISSING_SNI')).toBeInTheDocument()
    expect(screen.getByText('No IDS alerts involving this client.')).toBeInTheDocument()
    expect(screen.getByText(/IP geolocation by DB-IP/)).toBeInTheDocument()
    expect(
      calls.find((c) => c.path === '/api/v1/analytics/clients/10.0.0.5')?.query.get('window'),
    ).toBe('6h')
  })
})
