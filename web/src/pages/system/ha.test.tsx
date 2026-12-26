import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, version2 } from '../../test/mockApi'
import { fromDraft, haErrors, runPriority, toDraft } from './hautil'
import type { HAStatus } from './hautil'

vi.mock('../../design/charts/EChart', () => ({
  EChart: ({ ariaLabel }: { ariaLabel: string }) => <div role="img" aria-label={ariaLabel} />,
}))

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  sessionStorage.clear()
})

const network = {
  interfaces: [
    { name: 'mgmt0', management: true, addresses: ['192.168.0.2/24'] },
    { name: 'eth1', addresses: ['10.0.1.2/24'] },
    { name: 'eth2', addresses: ['198.51.100.2/24'] },
  ],
}

function renderWith(config: object, status: HAStatus) {
  const api = mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config }),
    'GET /api/v1/ha': () => json(status),
    'PUT /api/v1/secrets/ha-pair': () => json({}),
    'PATCH /api/v1/config/candidate': () => json({ config, problems: [], base: 2 }),
  })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={['/system/ha']}>
            <App />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
  return api
}

const standalone: HAStatus = {
  mode: 'standalone',
  state: 'standalone',
  since: '2026-12-24T10:00:00Z',
  groups: [],
}

describe('High availability (ADR-0122)', () => {
  it('joins a pair: pair key in the secret store, groups with tracking', async () => {
    const { calls } = renderWith(
      { schema_version: 1, system: { hostname: 'fw1' }, network },
      standalone,
    )
    const user = userEvent.setup()
    await user.click(
      await screen.findByLabelText('This appliance is one node of an active/passive pair'),
    )
    expect(screen.getByText('Standalone', { selector: '.gc-badge--neutral' })).toBeInTheDocument()
    await user.type(screen.getByLabelText('Peer address'), '10.0.1.3')
    await user.type(screen.getByLabelText('Pair key'), 'short')
    const save = screen.getByRole('button', { name: 'Save to candidate' })
    expect(screen.getByText('At least 16 characters')).toBeInTheDocument()
    expect(save).toBeDisabled()
    await user.type(screen.getByLabelText('Pair key'), '-but-now-long-enough')
    await user.click(screen.getByRole('button', { name: 'Add group' }))
    const group = screen.getByRole('group', { name: 'Group 1' })
    await user.selectOptions(within(group).getByLabelText('Interface'), 'eth1')
    await user.type(
      within(group).getByLabelText('Virtual addresses'),
      '10.0.1.1/24, 2001:db8::1/64',
    )
    expect(within(group).getByText(/One address family per group/)).toBeInTheDocument()
    await user.clear(within(group).getByLabelText('Virtual addresses'))
    await user.type(within(group).getByLabelText('Virtual addresses'), '10.0.1.1/24')
    await user.type(within(group).getByLabelText('Tracked interfaces'), 'eth2')
    expect(within(group).getByText(/This node runs 200/)).toBeInTheDocument()
    await user.click(save)
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    expect(calls.find((c) => c.method === 'PUT')).toMatchObject({
      path: '/api/v1/secrets/ha-pair',
      body: { value: 'short-but-now-long-enough' },
    })
    expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual([
      {
        op: 'add',
        path: '/ha',
        value: {
          mode: 'active-passive',
          role: 'primary',
          peer_addr: '10.0.1.3',
          pair_key: 'secret://ha-pair',
          vrrp: [
            { interface: 'eth1', vrid: 1, vips: ['10.0.1.1/24'], track: [{ interface: 'eth2' }] },
          ],
        },
      },
    ])
  })

  it('shows the pair state, the groups and the sync on the secondary', async () => {
    const ha = {
      mode: 'active-passive',
      role: 'secondary',
      peer_addr: '10.0.1.2',
      pair_key: 'secret://ha-pair',
      vrrp: [{ interface: 'eth1', vrid: 7, vips: ['10.0.1.1/24'] }],
    }
    renderWith(
      { schema_version: 1, system: { hostname: 'fw2' }, network, ha },
      {
        mode: 'active-passive',
        role: 'secondary',
        peer: '10.0.1.2',
        state: 'active',
        since: '2026-12-24T10:00:00Z',
        groups: [
          {
            interface: 'eth1',
            vrid: 7,
            ipv6: false,
            state: 'master',
            priority: 100,
            adjusted_priority: 100,
            addresses: ['10.0.1.1'],
          },
        ],
        sync: { in_sync: true, last_received: '2026-12-24T10:01:00Z', last_applied_version: 12 },
        sessions: {
          known: 31,
          sent: 2,
          last_full: '2026-12-24T10:01:00Z',
          received: 40,
          imported: 31,
          refreshed: 9,
          refused: 0,
          last_received: '2026-12-24T10:01:00Z',
          preempt_hold: true,
          nat: {
            known: 12,
            sent: 1,
            received: 0,
            imported: 0,
            refreshed: 0,
            refused: 0,
            error: 'peer: this data plane cannot sync NAT sessions (needs VPP patch 0013)',
          },
        },
      },
    )
    expect(await screen.findByText('Active')).toBeInTheDocument()
    expect(screen.getByText('Master')).toBeInTheDocument()
    expect(screen.getByText('In sync')).toBeInTheDocument()
    expect(screen.getByText('Connection sync')).toBeInTheDocument()
    expect(screen.getByText(/31 connections sent to the standby/)).toBeInTheDocument()
    expect(screen.getByText(/12 NAT sessions sent to the standby/)).toBeInTheDocument()
    expect(screen.getByText('Not synced')).toBeInTheDocument()
    expect(screen.getByText(/needs VPP patch 0013/)).toBeInTheDocument()
    expect(screen.getByText("Waiting for the peer's connections")).toBeInTheDocument()
    expect(screen.getByText(/version 12/)).toBeInTheDocument()
    expect(screen.getByText(/This is the secondary/)).toBeInTheDocument()
    // The stored key is kept unless a new one is typed.
    expect(screen.getByLabelText('Pair key')).toHaveAttribute('placeholder')
  })
})

describe('hautil', () => {
  it('round-trips a configuration and checks groups', () => {
    const ha = {
      mode: 'active-passive' as const,
      role: 'secondary' as const,
      peer_addr: '10.0.1.2',
      pair_key: 'secret://ha-pair',
      vrrp: [
        {
          interface: 'eth1',
          vrid: 7,
          priority: 150,
          vips: ['10.0.1.1/24'],
          preempt: false,
          advertisement_ms: 300,
          track: [{ interface: 'eth2', decrement: 120 }],
          peers: ['10.0.1.2'],
        },
      ],
    }
    const d = toDraft(ha)
    expect(fromDraft(d, 'secret://ha-pair')).toEqual(ha)
    expect(haErrors(d, ['eth1', 'eth2'])).toEqual({})
    expect(runPriority(d.groups[0], 'secondary')).toBe(50)
    d.groups.push({ ...d.groups[0], track: 'eth1, eth9:0', advertisementMs: '105' })
    expect(haErrors(d, ['eth1', 'eth2'])).toEqual({
      'g1.vrid': 'vridDuplicate',
      'g1.track': 'track',
      'g1.advert': 'advert',
    })
    expect(fromDraft({ ...d, enabled: false }, '')).toEqual({ mode: 'standalone' })
  })
})
