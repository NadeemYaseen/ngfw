import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi, problem } from '../test/mockApi'
import { CentralApp } from './App'
import { CentralAuthProvider } from './auth'
import type { CentralReport, Device, Me } from './api'
import { describeScope } from './reportutil'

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

const me = (role: 'operator' | 'auditor'): Me => ({
  kind: 'user',
  id: 'u1',
  name: 'ops',
  role,
  bindings: [{ role, group_id: null }],
  mfa_enabled: true,
  restricted: false,
})
const groups = [{ id: 'g1', name: 'east', description: '', devices: 2 }]
const dev = (id: string, name: string, group: string | null): Device => ({
  id,
  name,
  serial: '',
  group_id: group,
  labels: {},
  status: 'active',
  agent_version: '1',
  running_version: 1,
  last_seen: null,
  hostname: '',
  awaiting_approval: false,
  cert_not_after: null,
  health: { healthy: true },
  config: { desired_version: 0, applied_version: 0, status: 'none', drift: false },
})
const mail = {
  id: 'c1',
  name: 'noc',
  kind: 'email',
  config: { to: ['noc@example.com'] },
  has_secret: false,
  enabled: true,
}
const weekly: CentralReport = {
  id: 'r1',
  name: 'weekly',
  title: 'Weekly fleet',
  sections: ['appliances', 'clients'],
  clients: [],
  users: [],
  zones: [],
  top: 10,
  formats: ['pdf'],
  group_id: 'g1',
  device_ids: [],
  schedule: 'weekly',
  timezone: 'Asia/Karachi',
  channel_ids: ['c1'],
  paused: false,
  created_by: 'ops',
  created_at: '2026-12-01T00:00:00Z',
  updated_at: '2026-12-01T00:00:00Z',
  last_period: '2026-W51',
  last_attempt_at: '2026-12-22T01:00:00Z',
  last_sent_at: '2026-12-22T01:00:00Z',
  last_error: '',
}

describe('Central fleet reports (ADR-0116)', () => {
  it('lists templates, creates a scheduled group report and sends one now', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(me('operator')),
      'GET /api/v1/report-templates': () => json([weekly]),
      'GET /api/v1/groups': () => json(groups),
      'GET /api/v1/alert-channels': () => json([mail, { ...mail, id: 'c2', kind: 'webhook' }]),
      'GET /api/v1/devices': () =>
        json([dev('d1', 'edge-a', 'g1'), dev('d2', 'edge-b', null), dev('d3', 'edge-c', 'g1')]),
      'POST /api/v1/report-templates': ({ body }) =>
        json({ ...weekly, ...(body as object), id: 'r2' }, 201),
      'POST /api/v1/report-templates/r1/send': () => json({ period: '2026-W51', channels: 1 }),
    })
    const user = userEvent.setup()
    renderAt('/reports')
    expect(await screen.findByText('Weekly fleet')).toBeInTheDocument()
    expect(screen.getByText('Group east')).toBeInTheDocument()
    expect(screen.getByText(/2026-W51, sent/)).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Send now' }))
    expect(
      await screen.findByText('Report for 2026-W51 sent through 1 channel(s).'),
    ).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'New report' }))
    const dialog = await screen.findByRole('dialog')
    fireEvent.change(within(dialog).getByLabelText(/^Name/), { target: { value: 'east-daily' } })
    await user.selectOptions(within(dialog).getByLabelText('Scope'), 'g1')
    // Only the group's appliances are offered; webhook channels are not.
    expect(await within(dialog).findByLabelText('edge-a')).toBeInTheDocument()
    expect(within(dialog).queryByLabelText('edge-b')).toBeNull()
    expect(within(dialog).queryByText(/webhook/)).toBeNull()
    await user.click(within(dialog).getByLabelText('edge-c'))
    await user.selectOptions(within(dialog).getByLabelText('Schedule'), 'daily')
    // A schedule needs a channel before it can be saved.
    expect(within(dialog).getByText(/choose at least one email channel/)).toBeInTheDocument()
    const save = within(dialog).getByRole('button', { name: 'Save report' })
    expect(save).toBeDisabled()
    await user.click(within(dialog).getByLabelText('noc (noc@example.com)'))
    fireEvent.change(within(dialog).getByLabelText(/^Time zone/), {
      target: { value: 'Europe/Berlin' },
    })
    await user.click(save)
    await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    const post = calls.find((c) => c.method === 'POST' && c.path === '/api/v1/report-templates')
    expect(post?.body).toMatchObject({
      name: 'east-daily',
      group_id: 'g1',
      device_ids: ['d3'],
      schedule: 'daily',
      timezone: 'Europe/Berlin',
      channel_ids: ['c1'],
      formats: ['pdf'],
      top: 10,
      sections: [],
    })
  })

  it('downloads for a chosen period and shows delivery errors; auditors cannot edit', async () => {
    const pdf = new Response('%PDF-1.4', {
      status: 200,
      headers: {
        'Content-Type': 'application/pdf',
        'Content-Disposition': 'attachment; filename="weekly-2026-12.pdf"',
      },
    })
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(me('auditor')),
      'GET /api/v1/report-templates': () =>
        json([{ ...weekly, last_error: 'channel noc: smtp down' }]),
      'GET /api/v1/groups': () => json(groups),
      'GET /api/v1/alert-channels': () => json([mail]),
      'POST /api/v1/report-templates/r1/run': () => pdf,
    })
    const created = vi.fn(() => 'blob:x')
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: created, revokeObjectURL: vi.fn() }))
    const user = userEvent.setup()
    renderAt('/reports')
    expect(await screen.findByText(/Weekly fleet: channel noc: smtp down/)).toBeInTheDocument()
    expect(screen.getByText('Not delivered')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'New report' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Send now' })).toBeNull()
    await user.click(screen.getByRole('button', { name: 'Download…' }))
    const dialog = await screen.findByRole('dialog')
    await user.selectOptions(within(dialog).getByLabelText('Period'), 'monthly')
    fireEvent.change(within(dialog).getByLabelText(/^Containing the date/), {
      target: { value: '2026-12-05' },
    })
    await user.click(within(dialog).getByRole('button', { name: 'Download PDF' }))
    await vi.waitFor(() => expect(created).toHaveBeenCalled())
    expect(calls.find((c) => c.path === '/api/v1/report-templates/r1/run')?.body).toEqual({
      period: 'monthly',
      date: '2026-12-05',
      format: 'pdf',
    })
  })

  it('reports a run that fails', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(me('auditor')),
      'GET /api/v1/report-templates': () => json([weekly]),
      'GET /api/v1/groups': () => json(groups),
      'GET /api/v1/alert-channels': () => json([]),
      'POST /api/v1/report-templates/r1/run': () =>
        problem(409, 'report.no_devices', "no appliance is in the report's scope"),
    })
    const user = userEvent.setup()
    renderAt('/reports')
    await user.click(await screen.findByRole('button', { name: 'Download…' }))
    const dialog = await screen.findByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Download CSV (zip)' }))
    expect(
      await within(dialog).findByText(/no appliance is in the report's scope/),
    ).toBeInTheDocument()
  })

  it('describes scopes', () => {
    expect(describeScope({ ...weekly, group_id: null }, groups)).toBe('The whole fleet')
    expect(describeScope({ ...weekly, device_ids: ['d1'] }, groups)).toBe(
      '1 appliance(s) of Group east',
    )
  })
})
