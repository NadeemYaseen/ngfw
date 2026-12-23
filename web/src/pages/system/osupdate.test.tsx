import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import type { OSStatus } from '../../api/types'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, problem } from '../../test/mockApi'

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

const os = (over: Partial<OSStatus> = {}): OSStatus => ({
  available: true,
  booted: 'A',
  primary: 'A',
  compatible: 'gencore-ngfw-x86_64',
  slots: [
    { name: 'rootfs.0', bootname: 'A', state: 'booted', boot_status: 'good' },
    { name: 'rootfs.1', bootname: 'B', state: 'inactive', boot_status: 'bad' },
  ],
  installing: false,
  reboot_pending: false,
  ...over,
})

const base = {
  'GET /api/v1/auth/setup': () => json({ required: false }),
  'GET /api/v1/auth/session': () => json(adminSession),
  'GET /api/v1/system/updates': () => json({ enabled: false, reason: 'not enrolled' }),
}

describe('System › Updates › GencoreOS (ADR-0081)', () => {
  it('is not shown on the software edition', async () => {
    mockApi({
      ...base,
      'GET /api/v1/system/os': () =>
        json({ available: false, installing: false, reboot_pending: false }),
    })
    renderAt('/system/updates')
    expect(await screen.findByText(/not enrolled/)).toBeInTheDocument()
    expect(screen.queryByText('GencoreOS')).not.toBeInTheDocument()
  })

  it('uploads a bundle, then offers the reboot', async () => {
    let st = os()
    const { calls } = mockApi({
      ...base,
      'GET /api/v1/system/os': () => json(st),
      'POST /api/v1/system/os/install': () => {
        st = os({ reboot_pending: true, version: '0.1.0', primary: 'B' })
        return json({ version: '0.1.0' }, 202)
      },
      'POST /api/v1/system/os/reboot': () => new Response(null, { status: 202 }),
    })
    renderAt('/system/updates')
    expect(await screen.findByText('running')).toBeInTheDocument()
    expect(screen.getByText('not bootable')).toBeInTheDocument()
    const user = userEvent.setup()
    const install = screen.getByRole('button', { name: 'Install' })
    expect(install).toBeDisabled()
    const bundle = new File(['bundle bytes'], 'gencoreos-0.1.0.raucb')
    await user.upload(screen.getByLabelText('Update file'), bundle)
    await user.click(install)
    const post = await waitFor(() => {
      const c = calls.find((c) => c.method === 'POST' && c.path === '/api/v1/system/os/install')
      expect(c).toBeDefined()
      return c!
    })
    expect(post.headers.get('Content-Type')).toBe('application/octet-stream')
    expect(post.body).toBe(bundle)
    expect(await screen.findByText(/GencoreOS 0.1.0 is installed/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Reboot now' }))
    await user.click(screen.getAllByRole('button', { name: 'Reboot now' }).at(-1)!)
    expect(await screen.findByText(/Rebooting/)).toBeInTheDocument()
    expect(calls.some((c) => c.method === 'POST' && c.path === '/api/v1/system/os/reboot')).toBe(
      true,
    )
  })

  it('reports a refused bundle and a rollback', async () => {
    mockApi({
      ...base,
      'GET /api/v1/system/os': () =>
        json(
          os({
            last_update: {
              version: '0.1.0',
              from_slot: 'A',
              booted: 'A',
              rolled_back: true,
              installed_at: '2026-12-23T10:00:00Z',
            },
          }),
        ),
      'POST /api/v1/system/os/install': () =>
        problem(
          422,
          'os.bundle',
          'not a GencoreOS update for this appliance: signature verification failed',
        ),
    })
    renderAt('/system/updates')
    expect(await screen.findByText(/0.1.0 did not become healthy/)).toBeInTheDocument()
    const user = userEvent.setup()
    await user.upload(await screen.findByLabelText('Update file'), new File(['x'], 'evil.raucb'))
    await user.click(screen.getByRole('button', { name: 'Install' }))
    expect(await screen.findByText(/signature verification failed/)).toBeInTheDocument()
  })
})
