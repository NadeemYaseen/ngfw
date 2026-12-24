import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi } from '../test/mockApi'
import { CentralApp } from './App'
import { CentralAuthProvider } from './auth'
import type { FlowCollectorStatus, FlowSource, Me } from './api'
import { draftOf, parseInterfaces, sourceErrors, sourceInput, emptySource } from './flowsource'

afterEach(() => vi.unstubAllGlobals())

function renderAt(path: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <CentralAuthProvider>
          <MemoryRouter initialEntries={[path]}>
            <CentralApp />
          </MemoryRouter>
        </CentralAuthProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
}

const admin: Me = {
  kind: 'user',
  id: 'u1',
  name: 'admin',
  role: 'admin',
  bindings: [{ role: 'admin', group_id: null }],
  mfa_enabled: true,
  restricted: false,
}

const id = '6f1c2a3e-1b2c-4d5e-8f90-0000000000f1'
const source = (over: Partial<FlowSource> = {}): FlowSource => ({
  id,
  name: 'edge-router',
  description: '',
  addresses: ['192.0.2.1'],
  sampling_rate: 0,
  enabled: true,
  interfaces: { '3': 'lan0' },
  snmp_interfaces: {},
  last_seen: '2026-12-24T10:00:00Z',
  last_flow_types: ['ipfix'],
  last_sampling: 100,
  created_at: '2026-12-24T09:00:00Z',
  updated_at: '2026-12-24T09:00:00Z',
  ...over,
})
const status: FlowCollectorStatus = {
  enabled: true,
  listen: { netflow: ':2055', sflow: ':6343' },
  snmp: true,
  unknown: [
    {
      address: '198.51.100.9',
      first_seen: '2026-12-24T10:00:00Z',
      last_seen: '2026-12-24T10:05:00Z',
      packets: 12,
      kind: 'netflow',
    },
  ],
  stats: { packets: 100, records: 90, dropped: { unknown_exporter: 12 } },
}

describe('flow source form (ADR-0125)', () => {
  it('parses interface lines and addresses', () => {
    expect(parseInterfaces('1 = wan0\n 2: lan 0 \n\n')).toEqual({
      map: { '1': 'wan0', '2': 'lan 0' },
    })
    expect(parseInterfaces('wan0').bad).toBe('wan0')
    const d = { ...emptySource, name: 'r1', addresses: '192.0.2.1, 2001:db8::1', sampling: '512' }
    expect(sourceErrors(d)).toEqual({})
    expect(sourceInput(d)).toMatchObject({
      addresses: ['192.0.2.1', '2001:db8::1'],
      sampling_rate: 512,
      group_id: null,
    })
    expect(sourceErrors({ ...d, addresses: '300.1.1.1' }).addresses).toBeDefined()
    expect(sourceErrors({ ...d, name: '-x' }).name).toBeDefined()
    expect(draftOf(source()).interfaces).toBe('3 = lan0')
  })
})

describe('Central flow sources page', () => {
  it('lists sources and registers an unknown exporter', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/groups': () => json([]),
      'GET /api/v1/flow-collector': () => json(status),
      'GET /api/v1/flow-sources': () => json([source()]),
      'POST /api/v1/flow-sources': ({ body }) =>
        json(source({ id: 'x', ...(body as object) }), 201),
    })
    const user = userEvent.setup()
    renderAt('/flows')
    const row = (await screen.findByRole('link', { name: 'edge-router' })).closest('tr')!
    expect(row).toHaveTextContent('IPFIX')
    expect(row).toHaveTextContent('1:100')
    expect(
      screen.getByText(/90 flow records stored, 12 packets or records dropped/),
    ).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add as source' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByLabelText(/^Export addresses/)).toHaveValue('198.51.100.9')
    expect(within(dialog).getByRole('button', { name: 'Add source' })).toBeDisabled()
    fireEvent.change(within(dialog).getByLabelText(/^Name/), { target: { value: 'branch-sw' } })
    fireEvent.change(within(dialog).getByLabelText(/^Interface names/), {
      target: { value: '1 = uplink' },
    })
    await user.click(within(dialog).getByRole('button', { name: 'Add source' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'POST')).toBe(true))
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({
      name: 'branch-sw',
      description: '',
      addresses: ['198.51.100.9'],
      group_id: null,
      sampling_rate: 0,
      enabled: true,
      interfaces: { '1': 'uplink' },
    })
  })

  it('says how to turn the collector on', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/flow-collector': () => json({ ...status, enabled: false, unknown: [] }),
      'GET /api/v1/flow-sources': () => json([]),
    })
    renderAt('/flows')
    expect(await screen.findByText(/GENCORE_CENTRAL_FLOW_LISTEN/)).toBeInTheDocument()
  })

  it('shows traffic and keeps stored SNMP secrets', async () => {
    const withSNMP = source({
      snmp: { version: '2c', port: 161, set: ['community'] },
      snmp_interfaces: { '7': { name: 'Gi0/7' } },
      snmp_polled_at: '2026-12-24T10:00:00Z',
    })
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      [`GET /api/v1/flow-sources/${id}`]: () => json(withSNMP),
      [`GET /api/v1/flow-sources/${id}/traffic`]: () =>
        json({
          hours: 24,
          interfaces: [
            { if_index: 3, if_name: 'lan0', bytes_in: 2048, bytes_out: 0, flows: 2 },
            { if_index: 7, if_name: '', bytes_in: 0, bytes_out: 2048, flows: 2 },
          ],
          conversations: [
            {
              src_addr: '10.0.0.5',
              dst_addr: '198.51.100.7',
              proto: 6,
              dst_port: 443,
              bytes: 2048,
              packets: 2,
              flows: 1,
            },
          ],
        }),
      [`PUT /api/v1/flow-sources/${id}/snmp`]: () => json(withSNMP),
    })
    const user = userEvent.setup()
    renderAt(`/flows/${id}`)
    expect(await screen.findByText('Gi0/7')).toBeInTheDocument()
    expect(screen.getByText('TCP 443')).toBeInTheDocument()
    expect(screen.getByText(/v2c: 1 interfaces/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Change' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText('Stored; leave empty to keep it.')).toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true))
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ version: '2c', port: 161 })
  })
})
