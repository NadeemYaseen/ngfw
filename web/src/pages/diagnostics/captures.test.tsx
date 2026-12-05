import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { matchAlert } from '../../api/captures'
import type { CapturedSession } from '../../api/captures'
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

const cfg = {
  schema_version: 1,
  system: { hostname: 'fw1' },
  network: { interfaces: [{ name: 'lan', addresses: ['10.1.0.1/24'] }] },
}

const session: CapturedSession = {
  session_id: '72057594037927941',
  profile: 'forensics',
  profile_index: 0,
  trigger: 'alert',
  first: '2026-12-05T10:00:00Z',
  last: '2026-12-05T10:00:05Z',
  packets: 8,
  bytes: 4096,
  stored: 1024,
  proto: 6,
  src: '10.1.0.20:40000',
  dst: '198.51.100.7:80',
  segments: 1,
}

function renderAt(path: string, permissions = adminSession.permissions) {
  const { calls } = mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json({ ...adminSession, permissions }),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config: cfg }),
    'GET /api/v1/captures': () => json({ sessions: [session] }),
    'GET /api/v1/captures/status': () =>
      json({
        dataplane: {
          available: true,
          enabled: true,
          ring_mb: 16,
          window_mb: 16,
          records: 100,
          dropped: 3,
          alerts: 1,
          window_packets: 5,
        },
        writer: {
          updated: new Date().toISOString(),
          attached: true,
          packets: 97,
          over_budget: 0,
          ring_dropped: 3,
          segments: 2,
          disk_bytes: 1 << 20,
          disk_limit: 1 << 30,
        },
        writer_stale: false,
      }),
    'GET /api/v1/captures/72057594037927941.pcap': () =>
      new Response(new Uint8Array([0x4d, 0x3c, 0xb2, 0xa1]), {
        headers: {
          'Content-Type': 'application/vnd.tcpdump.pcap',
          'Content-Disposition': 'attachment; filename="session-72057594037927941.pcap"',
        },
      }),
    'GET /api/v1/analytics/alerts': () =>
      json({
        alerts: [
          {
            ts: Date.parse('2026-12-05T10:00:03Z'),
            severity: 1,
            signature: 'ET EXPLOIT test',
            category: 'Attempted Administrator Privilege Gain',
            src: '198.51.100.7',
            src_port: 80,
            dst: '10.1.0.20',
            dst_port: 40000,
            action: 'allowed',
            sid: 2000001,
            flow_id: '1',
            proto: 'TCP',
            app_proto: 'http',
            ruleset: 'et-open',
            payload_printable: '',
          },
        ],
      }),
  })
  URL.createObjectURL = vi.fn(() => 'blob:x')
  URL.revokeObjectURL = vi.fn()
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
  return calls
}

describe('Captured sessions', () => {
  it('lists captured sessions with the writer state and downloads one', async () => {
    const calls = renderAt('/forensics')
    const user = userEvent.setup()
    const table = await screen.findByRole('table', { name: 'Captured sessions' })
    expect(
      await within(table).findByText('TCP 10.1.0.20:40000 → 198.51.100.7:80'),
    ).toBeInTheDocument()
    expect(within(table).getByText('IDS alert')).toBeInTheDocument()
    expect(await screen.findByText(/3 packets were not saved/)).toBeInTheDocument()
    await user.click(
      within(table).getByRole('button', { name: 'Download session 72057594037927941 as pcap' }),
    )
    await waitFor(() =>
      expect(calls.some((c) => c.path === '/api/v1/captures/72057594037927941.pcap')).toBe(true),
    )
    expect(URL.createObjectURL).toHaveBeenCalled()
  })

  it('asks auditors for a role that may read captures', async () => {
    renderAt(
      '/forensics',
      adminSession.permissions.filter((p) => p !== 'capture:read'),
    )
    expect(await screen.findByText(/need the operator or admin role/)).toBeInTheDocument()
    expect(screen.queryByRole('table', { name: 'Captured sessions' })).not.toBeInTheDocument()
  })

  it("offers an alert's packets, matched in either direction", async () => {
    renderAt('/threats')
    const user = userEvent.setup()
    await user.click(await screen.findByRole('button', { name: 'ET EXPLOIT test' }))
    const dialog = screen.getByRole('dialog')
    expect(
      await within(dialog).findByRole('button', { name: 'Download the packets (8)' }),
    ).toBeInTheDocument()
  })

  it('matches by protocol and ports', () => {
    const a = { proto: 'UDP', src: '10.1.0.20', src_port: 40000, dst: '198.51.100.7', dst_port: 80 }
    expect(matchAlert([session], a)).toBeUndefined()
    expect(matchAlert([session], { ...a, proto: 'TCP' })).toBe(session)
  })
})
