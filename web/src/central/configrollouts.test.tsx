import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi } from '../test/mockApi'
import type { ConfigRollout, ConfigRolloutDetail } from './api'
import { ConfigRolloutsCard } from './pages/ConfigRollouts'

afterEach(() => vi.unstubAllGlobals())

function wrap(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>{node}</ThemeProvider>
    </QueryClientProvider>,
  )
}

const G = 'g1'
const rollout: ConfigRollout = {
  id: 'r1',
  group_id: G,
  name: 'canary',
  message: 'new DNS',
  stages: [
    { percent: 10, soak_minutes: 30 },
    { percent: 100, soak_minutes: 0 },
  ],
  max_failures: 0,
  max_failure_percent: 0,
  maintenance_window: null,
  status: 'running',
  stage: 0,
  stage_started_at: '2026-12-27T10:00:00Z',
  status_reason: '',
  created_by: 'op',
  created_at: '2026-12-27T10:00:00Z',
  updated_at: '2026-12-27T10:00:00Z',
}
const detail: ConfigRolloutDetail = {
  ...rollout,
  summary: {
    devices: 10,
    in_stage: 1,
    waiting: 0,
    deployed: 0,
    applied: 0,
    failed: 1,
    invalid: 0,
    superseded: 0,
  },
  devices: [
    {
      device_id: 'd1',
      name: 'fw-1',
      stage: 0,
      version: 4,
      state: 'failed',
      detail: 'commit-confirmed rollback',
      deployed_at: '2026-12-27T10:00:00Z',
    },
  ],
}

describe('staged configuration rollouts (ADR-0160)', () => {
  it('starts a rollout with the default canary stages', async () => {
    let created = false
    const api = mockApi({
      [`GET /api/v1/groups/${G}/config/rollouts`]: () => json(created ? [rollout] : []),
      [`GET /api/v1/groups/${G}/config/rollouts/r1`]: () => json(detail),
      [`POST /api/v1/groups/${G}/config/rollouts`]: () => {
        created = true
        return json(rollout, 201)
      },
    })
    const user = userEvent.setup()
    wrap(<ConfigRolloutsCard groupId={G} writable members={10} />)
    expect(await screen.findByText('No rollouts yet.')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Start staged rollout' }))
    const dialog = await screen.findByRole('dialog')
    const start = within(dialog).getByRole('button', { name: 'Start staged rollout' })
    expect(start).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Name'), 'canary')
    await user.type(within(dialog).getByLabelText('Change message'), 'new DNS')
    await user.click(start)
    const post = api.calls.find((c) => c.method === 'POST')
    expect(post?.body).toEqual({
      name: 'canary',
      message: 'new DNS',
      stages: [
        { percent: 10, soak_minutes: 30 },
        { percent: 100, soak_minutes: 0 },
      ],
      max_failures: 0,
    })
    expect(await screen.findByText('Stage 1 of 2: 10% of the devices')).toBeInTheDocument()
    expect(await screen.findByText('commit-confirmed rollback')).toBeInTheDocument()
    expect(
      screen.getByText('0 applied, 0 in progress, 1 failed, of 10 devices'),
    ).toBeInTheDocument()
  })

  it('pauses the active rollout; read-only users see no actions', async () => {
    const api = mockApi({
      [`GET /api/v1/groups/${G}/config/rollouts`]: () => json([rollout]),
      [`GET /api/v1/groups/${G}/config/rollouts/r1`]: () => json(detail),
      [`POST /api/v1/groups/${G}/config/rollouts/r1/pause`]: () =>
        json({ ...rollout, status: 'paused' }),
    })
    const user = userEvent.setup()
    const { unmount } = wrap(<ConfigRolloutsCard groupId={G} writable members={10} />)
    await user.click(await screen.findByRole('button', { name: 'Pause' }))
    await vi.waitFor(() => expect(api.calls.some((c) => c.path.endsWith('/r1/pause'))).toBe(true))
    unmount()
    wrap(<ConfigRolloutsCard groupId={G} writable={false} members={10} />)
    expect(await screen.findByText('canary')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Pause' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Start staged rollout' })).toBeNull()
  })
})
