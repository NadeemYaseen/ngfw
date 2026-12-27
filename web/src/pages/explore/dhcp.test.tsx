import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi } from '../../test/mockApi'
import { deviceLabel } from './device'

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

const client = {
  bytes: 100,
  flows: 1,
  apps: 0,
  top_app: '',
  last_seen: 1763290800000,
  user: '',
  zone: 'lan',
}

describe('Device classification from DHCP (ADR-0129)', () => {
  it('labels a type and OS, or the OS alone', () => {
    expect(deviceLabel('computer', 'Windows')).toBe('Computer · Windows')
    expect(deviceLabel('', 'iOS')).toBe('iOS')
    expect(deviceLabel('voip', '')).toBe('IP phone')
    expect(deviceLabel('', '')).toBe('')
    expect(deviceLabel()).toBe('')
    expect(deviceLabel('phone', 'iOS', 'Apple')).toBe('Phone · iOS · Apple')
  })

  it('shows the device and the DHCP host name in the clients list', async () => {
    mockApi({
      ...base,
      'GET /api/v1/analytics/clients': () =>
        json({
          clients: [
            {
              ...client,
              ip: '10.0.0.7',
              mac: '00:1b:21:12:34:56',
              hostname: 'laptop-7',
              dhcp_hostname: 'DESKTOP-4F7QK2M',
              device_type: 'computer',
              os: 'Windows',
            },
            {
              ...client,
              ip: '10.0.0.8',
              mac: '8a:1f:00:11:22:33',
              hostname: '',
              dhcp_hostname: 'phone',
              device_type: '',
              os: 'iOS',
            },
            { ...client, ip: '10.0.0.9', mac: '', hostname: '' },
          ],
        }),
    })
    renderAt('/clients?view=clients')
    const table = await screen.findByRole('table', { name: 'Clients' })
    const row = (ip: string) => within(table).getByText(ip).closest('tr') as HTMLElement
    expect(await within(table).findByText('Computer · Windows')).toBeInTheDocument()
    // The lease's name wins; the DHCP request's is the tooltip.
    expect(
      within(row('10.0.0.7')).getByRole('link', { name: 'Details of 10.0.0.7' }),
    ).toHaveAttribute('title', 'DHCP host name: DESKTOP-4F7QK2M')
    expect(within(row('10.0.0.7')).getByText('laptop-7')).toBeInTheDocument()
    // No lease name: the DHCP request's.
    expect(within(row('10.0.0.8')).getByText('phone')).toBeInTheDocument()
    expect(within(row('10.0.0.8')).getByText('iOS')).toBeInTheDocument()
    // Nothing known: no user, no device.
    expect(within(row('10.0.0.9')).getAllByText('—', { selector: 'td' })).toHaveLength(2)
  })

  it('shows the DHCP identity on the client page, also without an identity record', async () => {
    mockApi({
      ...base,
      'GET /api/v1/analytics/clients/10.0.0.8': () =>
        json({
          ip: '10.0.0.8',
          window: '24h',
          identity: null,
          bytes_up: 100,
          bytes_down: 0,
          flows: 1,
          timeline: [],
          apps: [],
          destinations: [],
          risks: [],
          ja4: [],
          user_agents: [],
          alerts: [],
          monthly: [],
          device: {
            type: '',
            os: 'iOS',
            vendor: 'Apple',
            confidence: 'medium',
            random_mac: true,
            evidence: ['DHCP fingerprint: iOS/iPadOS', 'private (randomized) MAC address'],
          },
          dhcp: {
            mac: '8a:1f:00:11:22:33',
            first_seen: Date.UTC(2026, 11, 20, 8, 0),
            last_seen: Date.UTC(2026, 11, 24, 9, 30),
            hostname: 'phone',
            vendor_class: '',
            fingerprint: '1,121,3,6,15,108,114,119,252',
            os_family: 'iOS',
            device_type: '',
            addr: '10.0.0.8',
            messages: 4,
          },
        }),
    })
    renderAt('/clients/10.0.0.8')
    expect(await screen.findByText('1,121,3,6,15,108,114,119,252')).toBeInTheDocument()
    expect(screen.queryByText('No identity known for this address.')).not.toBeInTheDocument()
    expect(screen.getByText('8a:1f:00:11:22:33')).toBeInTheDocument()
    expect(screen.getByText('phone')).toBeInTheDocument()
    const kind = screen.getByTitle(/DHCP fingerprint: iOS\/iPadOS/)
    expect(kind).toHaveTextContent('iOS · Apple')
    expect(within(kind).getByText('likely')).toBeInTheDocument()
    expect(within(kind).getByText('private MAC')).toBeInTheDocument()
  })
})
