import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi, problem } from '../test/mockApi'
import { CentralApp } from './App'
import { CentralAuthProvider } from './auth'
import type { Me, ReleaseStatus, ReleaseTarget, Rollout, RolloutDetail } from './api'
import { formatMinutes, stagesProblem } from './pages/releaseState'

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

const me = (role: Me['role']): Me => ({
  kind: 'user',
  id: 'u1',
  name: 'root',
  role,
  bindings: role ? [{ role, group_id: null }] : [],
  mfa_enabled: true,
  restricted: false,
})
const status: ReleaseStatus = {
  configured: true,
  online_key_id: 'abc123',
  roles: [
    {
      role: 'timestamp',
      version: 9,
      expires_at: new Date(Date.now() + 3600_000).toISOString(),
      created_at: '2026-11-23T08:00:00Z',
      created_by: 'central',
    },
    {
      role: 'root',
      version: 1,
      expires_at: '2027-11-23T00:00:00Z',
      created_at: '2026-11-20T08:00:00Z',
      created_by: 'root',
    },
  ],
}
const os: ReleaseTarget = {
  path: 'os/gencoreos-1.2.0.raucb',
  length: 400 << 20,
  sha256: 'ab'.repeat(32),
  custom: { class: 'os', version: '1.2.0', channel: 'stable', reboot: true },
  available: true,
}
const feed: ReleaseTarget = {
  path: 'feeds/blocklist-7.json',
  length: 2048,
  sha256: 'cd'.repeat(32),
  custom: { class: 'feeds', version: '7', channel: 'stable' },
  available: false,
}
const rollout: Rollout = {
  id: 'r1',
  name: 'os 1.2.0 emea',
  target: os.path,
  class: 'os',
  version: '1.2.0',
  group_id: 'g1',
  stages: [
    { percent: 10, soak_minutes: 60 },
    { percent: 100, soak_minutes: 0 },
  ],
  max_failures: 0,
  max_failure_percent: 0,
  maintenance_window: {
    days: [1, 2],
    start: '02:00',
    duration_minutes: 120,
    time_zone: 'Europe/Berlin',
  },
  allow_downgrade: false,
  reboot: true,
  status: 'running',
  stage: 0,
  stage_started_at: '2026-11-23T08:00:00Z',
  status_reason: '',
  created_by: 'root',
  created_at: '2026-11-23T08:00:00Z',
  updated_at: '2026-11-23T08:00:00Z',
}
const detail: RolloutDetail = {
  ...rollout,
  summary: {
    eligible: 20,
    in_stage: 2,
    installed: 1,
    failed: 0,
    rejected: 0,
    in_progress: 1,
    pending: 0,
  },
  devices: [
    {
      device_id: 'd1',
      device_name: 'lhr-fw-1',
      state: 'installed',
      detail: '',
      version: '1.2.0',
      reboot_pending: true,
      updated_at: '2026-11-23T09:00:00Z',
    },
    {
      device_id: 'd2',
      device_name: 'fra-fw-2',
      state: 'downloading',
      detail: '',
      version: '1.2.0',
      reboot_pending: false,
      updated_at: '2026-11-23T09:01:00Z',
    },
  ],
}
const groups = [{ id: 'g1', name: 'emea', description: '', devices: 20 }]

const base = (role: Me['role']) => ({
  'GET /api/v1/auth/me': () => json(me(role)),
  'GET /api/v1/groups': () => json(groups),
  'GET /api/v1/releases/status': () => json(status),
  'GET /api/v1/releases/targets': () => json([feed, os]),
  'GET /api/v1/rollouts': () => json([rollout]),
})

/** Number fields typed character by character append to the default; set the value at once. */
const setValue = (el: HTMLElement, value: string) => fireEvent.change(el, { target: { value } })

describe('rollout helpers', () => {
  it('mirrors the server stage rules', () => {
    expect(stagesProblem([{ percent: 100, soak_minutes: 0 }])).toBeNull()
    expect(stagesProblem([])).toMatch(/1 to 10/)
    expect(
      stagesProblem([
        { percent: 50, soak_minutes: 0 },
        { percent: 50, soak_minutes: 0 },
      ]),
    ).toMatch(/Stage 2/)
    expect(stagesProblem([{ percent: 50, soak_minutes: 0 }])).toMatch(/100%/)
    expect(stagesProblem([{ percent: 100, soak_minutes: 10081 }])).toMatch(/soak/)
    expect(stagesProblem([{ percent: NaN, soak_minutes: 0 }])).toMatch(/Stage 1/)
  })
  it('formats soak times', () => {
    expect(formatMinutes(0)).toBe('0')
    expect(formatMinutes(90)).toBe('1 h 30 min')
    expect(formatMinutes(1440 + 60)).toBe('1 d 1 h')
  })
})

describe('Central releases', () => {
  it('lists rollouts, targets and repository roles', async () => {
    mockApi(base('auditor'))
    const user = userEvent.setup()
    renderAt('/releases')
    const link = await screen.findByRole('link', { name: 'os 1.2.0 emea' })
    expect(link).toHaveAttribute('href', '/releases/rollouts/r1')
    const row = link.closest('tr')!
    expect(within(row).getByText('Running')).toBeInTheDocument()
    expect(within(row).getByText('emea')).toBeInTheDocument()
    expect(within(row).getByText('1 of 2 (10%)')).toBeInTheDocument()
    // Auditors cannot start rollouts.
    expect(screen.queryByRole('button', { name: 'New rollout' })).not.toBeInTheDocument()

    await user.click(screen.getByRole('tab', { name: 'Published targets' }))
    expect(await screen.findByText('Not uploaded')).toBeInTheDocument()
    expect(screen.getByText('400 MB')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Roll out' })).not.toBeInTheDocument()

    await user.click(screen.getByRole('tab', { name: 'Repository' }))
    expect(await screen.findByText('abc123')).toBeInTheDocument()
    expect(screen.getByText('Expires soon')).toBeInTheDocument()
    expect(screen.getByText('Valid')).toBeInTheDocument()
  })

  it('explains a Central without a release directory', async () => {
    mockApi({
      ...base('admin'),
      'GET /api/v1/releases/status': () => problem(503, 'release.unavailable', 'no release dir'),
      'GET /api/v1/releases/targets': () => problem(503, 'release.unavailable', 'no release dir'),
      'GET /api/v1/rollouts': () => problem(503, 'release.unavailable', 'no release dir'),
    })
    renderAt('/releases')
    expect(await screen.findByText(/GENCORE_CENTRAL_RELEASE_DIR/)).toBeInTheDocument()
    expect(screen.queryByRole('tab')).not.toBeInTheDocument()
  })

  it('guides setup before the root is installed', async () => {
    mockApi({
      ...base('admin'),
      'GET /api/v1/releases/status': () => json({ configured: false, roles: [] }),
      'GET /api/v1/releases/targets': () => problem(409, 'release.not_initialised', 'no root'),
      'GET /api/v1/rollouts': () => json([]),
    })
    renderAt('/releases')
    expect(await screen.findByText(/gencore-central init-release/)).toBeInTheDocument()
    expect(screen.queryByText('no root')).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'New rollout' })).not.toBeInTheDocument()
  })

  it('starts a staged rollout with a maintenance window', async () => {
    const { calls } = mockApi({
      ...base('admin'),
      'POST /api/v1/rollouts': ({ body }) =>
        json({ ...rollout, ...(body as object), id: 'r2' }, 201),
      'GET /api/v1/rollouts/r2': () => json({ ...detail, id: 'r2', name: 'canary' }),
    })
    const user = userEvent.setup()
    renderAt('/releases')
    await user.click(await screen.findByRole('tab', { name: 'Published targets' }))
    // Only the uploaded target offers a rollout.
    await user.click(await screen.findByRole('button', { name: 'Roll out' }))
    const dialog = await screen.findByRole('dialog')
    const d = within(dialog)
    expect(d.getByLabelText('Target')).toHaveValue(os.path)
    expect(d.getByText('os 1.2.0, channel stable')).toBeInTheDocument()
    const feedOption = d.queryByRole('option', { name: feed.path })
    expect(feedOption).toBeNull()

    await user.type(d.getByLabelText('Name'), 'canary')
    await user.selectOptions(d.getByLabelText('Devices'), 'g1')
    // A last stage short of 100% is refused before the request.
    setValue(d.getByLabelText('Stage 3: devices (%)'), '90')
    expect(d.getByRole('status')).toHaveTextContent('100%')
    expect(d.getByRole('button', { name: 'Start rollout' })).toBeDisabled()
    await user.click(d.getByRole('button', { name: 'Remove stage 3' }))
    setValue(d.getByLabelText('Stage 2: devices (%)'), '100')
    setValue(d.getByLabelText('Stage 2: soak (minutes)'), '0')
    setValue(d.getByLabelText('Failures allowed'), '2')

    await user.click(d.getByLabelText(/Maintenance window/))
    await user.click(d.getByLabelText('Saturday'))
    setValue(d.getByLabelText('Time zone'), 'Europe/Berlin')
    await user.click(d.getByLabelText(/Reboot after installing/))
    await user.click(d.getByRole('button', { name: 'Start rollout' }))

    expect(await screen.findByRole('heading', { name: 'canary' })).toBeInTheDocument()
    const post = calls.find((c) => c.method === 'POST')!
    expect(post.body).toEqual({
      name: 'canary',
      target: os.path,
      group_id: 'g1',
      stages: [
        { percent: 10, soak_minutes: 60 },
        { percent: 100, soak_minutes: 0 },
      ],
      max_failures: 2,
      max_failure_percent: 0,
      reboot: false,
      maintenance_window: {
        days: [1, 2, 3, 4, 5, 6],
        start: '02:00',
        duration_minutes: 120,
        time_zone: 'Europe/Berlin',
      },
    })
  })

  it('shows the conflict when a rollout of the class is already active', async () => {
    mockApi({
      ...base('admin'),
      'POST /api/v1/rollouts': () =>
        problem(422, 'resource.invalid', 'a os rollout is already running or paused'),
    })
    const user = userEvent.setup()
    renderAt('/releases')
    await user.click(await screen.findByRole('button', { name: 'New rollout' }))
    const d = within(await screen.findByRole('dialog'))
    await user.type(d.getByLabelText('Name'), 'again')
    await user.selectOptions(d.getByLabelText('Target'), os.path)
    await user.click(d.getByRole('button', { name: 'Start rollout' }))
    expect(await d.findByText(/already running or paused/)).toBeInTheDocument()
  })
})

describe('Central rollout detail', () => {
  it('shows progress and pauses a running rollout', async () => {
    let current: RolloutDetail = detail
    const { calls } = mockApi({
      ...base('operator'),
      'GET /api/v1/rollouts/r1': () => json(current),
      'POST /api/v1/rollouts/r1/pause': () => {
        current = { ...detail, status: 'paused', status_reason: 'paused by root' }
        return json(current)
      },
    })
    const user = userEvent.setup()
    renderAt('/releases/rollouts/r1')
    expect(await screen.findByRole('heading', { name: 'os 1.2.0 emea' })).toBeInTheDocument()
    expect(screen.getByRole('link', { name: 'lhr-fw-1' })).toHaveAttribute('href', '/devices/d1')
    expect(screen.getByText('Reboot pending')).toBeInTheDocument()
    expect(screen.getByText('Downloading')).toBeInTheDocument()
    expect(screen.getByText('Current')).toBeInTheDocument()
    expect(
      screen.getByText('Monday, Tuesday, from 02:00 for 2 h (Europe/Berlin)'),
    ).toBeInTheDocument()
    // Operators pause and resume; only admins cancel.
    expect(screen.queryByRole('button', { name: 'Cancel rollout' })).not.toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Pause' }))
    expect(await screen.findByRole('button', { name: 'Resume' })).toBeInTheDocument()
    expect(screen.getByText('paused by root')).toBeInTheDocument()
    expect(calls.some((c) => c.method === 'POST' && c.path === '/api/v1/rollouts/r1/pause')).toBe(
      true,
    )
  })

  it('cancels only after confirmation', async () => {
    const { calls } = mockApi({
      ...base('admin'),
      'GET /api/v1/rollouts/r1': () => json(detail),
      'POST /api/v1/rollouts/r1/cancel': () => json({ ...detail, status: 'cancelled' }),
    })
    const user = userEvent.setup()
    renderAt('/releases/rollouts/r1')
    await user.click(await screen.findByRole('button', { name: 'Cancel rollout' }))
    const d = within(await screen.findByRole('dialog'))
    await user.click(d.getByRole('button', { name: 'Keep running' }))
    expect(calls.some((c) => c.method === 'POST')).toBe(false)

    await user.click(screen.getByRole('button', { name: 'Cancel rollout' }))
    await user.click(
      within(await screen.findByRole('dialog')).getByRole('button', { name: 'Cancel rollout' }),
    )
    await waitFor(() =>
      expect(calls.some((c) => c.path === '/api/v1/rollouts/r1/cancel')).toBe(true),
    )
  })

  it('offers no actions on a finished rollout', async () => {
    mockApi({
      ...base('admin'),
      'GET /api/v1/rollouts/r1': () => json({ ...detail, status: 'completed', stage: 2 }),
    })
    renderAt('/releases/rollouts/r1')
    expect(await screen.findByText('Completed')).toBeInTheDocument()
    expect(screen.getAllByText('Done')).toHaveLength(2)
    expect(screen.queryByRole('button', { name: 'Pause' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Cancel rollout' })).not.toBeInTheDocument()
  })
})
