import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import type { UpdatesInfo } from '../../api/types'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, problem } from '../../test/mockApi'
import { updateServerError } from './updatesutil'

vi.mock('../../design/charts/EChart', () => ({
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

const session = (permissions = adminSession.permissions) => ({
  'GET /api/v1/auth/setup': () => json({ required: false }),
  'GET /api/v1/auth/session': () => json({ ...adminSession, permissions }),
})

const status = (over: Partial<NonNullable<UpdatesInfo['status']>> = {}): UpdatesInfo => ({
  enabled: true,
  status: {
    compatible: 'gencore-edge',
    agent_version: 'v1.2.0',
    classes: ['geoip', 'os'],
    installed: [
      {
        class: 'os',
        version: '2026.12.0',
        targets: ['os/edge/gencoreos-2026.12.0.raucb'],
        installed_at: '2026-11-23T09:00:00Z',
      },
    ],
    current: null,
    reboot_pending: false,
    can_reboot: true,
    history: [
      {
        rollout_id: 'r1',
        target: 'os/edge/gencoreos-2026.12.0.raucb',
        state: 'installed',
        version: '2026.12.0',
        detail: 'reboot required; not permitted by this rollout',
        reboot_pending: true,
        attempts: 1,
        at: '2026-11-23T09:00:00Z',
      },
      {
        rollout_id: 'r0',
        target: 'os/dc/gencoreos-2026.12.0.raucb',
        state: 'rejected',
        detail: 'bundle is for [gencore-datacenter]',
        attempts: 1,
        at: '2026-11-22T09:00:00Z',
      },
    ],
    booted_at: '2026-11-20T08:00:00Z',
    ...over,
  },
})

describe('System › Updates', () => {
  it('explains why updates are off', async () => {
    mockApi({
      ...session(),
      'GET /api/v1/system/updates': () =>
        json({ enabled: false, reason: 'this appliance is not enrolled in Gencore Central' }),
    })
    renderAt('/system/updates')
    expect(await screen.findByText(/not enrolled in Gencore Central/)).toBeInTheDocument()
    expect(screen.queryByRole('table')).not.toBeInTheDocument()
  })

  it('shows installed versions, the update in progress and the history', async () => {
    mockApi({
      ...session(),
      'GET /api/v1/system/updates': () =>
        json(
          status({
            current: {
              rollout_id: 'r2',
              target: 'geoip/country-2026.11.mmdb',
              class: 'geoip',
              version: '2026.11',
              state: 'downloading',
              length: 8 << 20,
              started_at: '2026-11-23T10:00:00Z',
            },
          }),
        ),
    })
    renderAt('/system/updates')
    expect(await screen.findByText('gencore-edge')).toBeInTheDocument()
    expect(screen.getByText('geoip, os')).toBeInTheDocument()
    expect(screen.getByText('geoip/country-2026.11.mmdb')).toBeInTheDocument()
    expect(screen.getByText('Downloading')).toBeInTheDocument()
    expect(screen.getByText('8 MB')).toBeInTheDocument()
    const installed = screen.getByRole('table', { name: 'Installed' })
    expect(installed).toHaveTextContent('2026.12.0')
    const history = screen.getByRole('table', { name: 'Recent updates' })
    expect(within(history).getByText('Rejected')).toBeInTheDocument()
    expect(within(history).getByText('Needs reboot')).toBeInTheDocument()
    // Nothing waits for a reboot: no reboot button.
    expect(screen.queryByRole('button', { name: 'Reboot now' })).not.toBeInTheDocument()
  })

  it('reboots to finish an update after confirmation', async () => {
    const { calls } = mockApi({
      ...session(),
      'GET /api/v1/system/updates': () => json(status({ reboot_pending: true })),
      'POST /api/v1/system/updates/reboot': () => new Response(null, { status: 202 }),
    })
    const user = userEvent.setup()
    renderAt('/system/updates')
    expect(await screen.findByText(/takes effect after the next reboot/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Reboot now' }))
    const dialog = within(await screen.findByRole('dialog'))
    await user.click(dialog.getByRole('button', { name: 'Cancel' }))
    expect(calls.some((c) => c.method === 'POST')).toBe(false)

    await user.click(screen.getByRole('button', { name: 'Reboot now' }))
    await user.click(
      within(await screen.findByRole('dialog')).getByRole('button', { name: 'Reboot now' }),
    )
    expect(await screen.findByText(/The appliance is rebooting/)).toBeInTheDocument()
    const post = calls.find((c) => c.method === 'POST')
    expect(post?.path).toBe('/api/v1/system/updates/reboot')
    expect(post?.headers.get('X-CSRF-Token')).toBe('csrf-1')
  })

  it('shows a refused reboot and hides the button without the permission', async () => {
    mockApi({
      ...session(),
      'GET /api/v1/system/updates': () => json(status({ reboot_pending: true })),
      'POST /api/v1/system/updates/reboot': () =>
        problem(409, 'updates.busy', 'an update is being applied; reboot when it has finished'),
    })
    const user = userEvent.setup()
    const view = renderAt('/system/updates')
    await user.click(await screen.findByRole('button', { name: 'Reboot now' }))
    await user.click(
      within(await screen.findByRole('dialog')).getByRole('button', { name: 'Reboot now' }),
    )
    expect(await screen.findByText(/an update is being applied/)).toBeInTheDocument()
    view.unmount()

    mockApi({
      ...session(adminSession.permissions.filter((p) => p !== 'system:reset')),
      'GET /api/v1/system/updates': () => json(status({ reboot_pending: true })),
    })
    renderAt('/system/updates')
    expect(await screen.findByText(/takes effect after the next reboot/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Reboot now' })).not.toBeInTheDocument()
  })

  it('checks the update server and installs a release the operator picks (ADR-0085)', async () => {
    const mirror = {
      server: 'https://updates.example.com/gencore',
      channel: 'stable',
      checked_at: '2026-12-23T09:00:00Z',
      available: [
        {
          target: 'geoip/country-2026.12.1.mmdb',
          class: 'geoip',
          version: '2026.12.1',
          length: 8 << 20,
          reboot: false,
          auto: true,
        },
        {
          target: 'os/edge/gencoreos-2027.1.0.raucb',
          class: 'os',
          version: '2027.1.0',
          length: 400 << 20,
          reboot: true,
          auto: false,
        },
      ],
    }
    const { calls } = mockApi({
      ...session(),
      'GET /api/v1/system/updates': () => json({ ...status(), mirror }),
      'POST /api/v1/system/updates/check': () => json(mirror),
      'POST /api/v1/system/updates/install': () => new Response(null, { status: 202 }),
    })
    const user = userEvent.setup()
    renderAt('/system/updates')
    const table = await screen.findByRole('table', { name: 'Available updates' })
    expect(within(table).getByText('Installs automatically')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Check now' }))
    await user.click(within(table).getByRole('button', { name: 'Install os 2027.1.0' }))
    const dialog = within(await screen.findByRole('dialog'))
    expect(dialog.getByText(/starts with the next reboot/)).toBeInTheDocument()
    await user.click(dialog.getByRole('button', { name: 'Install' }))
    await screen.findByRole('table', { name: 'Available updates' })
    const posts = calls.filter((c) => c.method === 'POST').map((c) => c.path)
    expect(posts).toEqual(['/api/v1/system/updates/check', '/api/v1/system/updates/install'])
    const install = calls.find((c) => c.path === '/api/v1/system/updates/install')
    expect(install?.body).toEqual({
      target: 'os/edge/gencoreos-2027.1.0.raucb',
    })
  })
})

describe('updateServerError', () => {
  it('takes https, or http to a private address', () => {
    expect(updateServerError('https://updates.example.com/gencore')).toBeUndefined()
    expect(updateServerError('http://10.0.0.5/mirror')).toBeUndefined()
    expect(updateServerError('http://[fd00::5]/')).toBeUndefined()
    expect(updateServerError('http://updates.example.com/')).toMatch(/https/)
    expect(updateServerError('https://u:p@example.com/')).toMatch(/no user/)
    expect(updateServerError('updates.example.com')).toMatch(/Not a URL/)
  })
})
