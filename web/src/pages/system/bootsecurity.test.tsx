import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import type { BootSecurityStatus } from '../../api/types'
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

const session = {
  'GET /api/v1/auth/setup': () => json({ required: false }),
  'GET /api/v1/auth/session': () => json(adminSession),
}

const encrypted = (pending: boolean): BootSecurityStatus => ({
  uefi: true,
  secure_boot: 'on',
  lockdown: 'integrity',
  mok_enrolled: true,
  shim_on_esp: true,
  tpm: { present: true, version: 2 },
  data: {
    managed: true,
    state: 'encrypted',
    unlock: 'tpm2',
    policy: 'auto',
    recovery_key_pending: pending,
  },
  cpu_isolation: { mode: 'runtime', isolated: '2-5', housekeeping: '0-1' },
  notes: pending ? ['Record the recovery key.'] : [],
})

describe('System › Boot security', () => {
  it('shows the recovery key and deletes the appliance copy after confirmation', async () => {
    let state = encrypted(true)
    const { calls } = mockApi({
      ...session,
      'GET /api/v1/system/boot-security': () => json(state),
      'GET /api/v1/system/boot-security/recovery-key': () =>
        json({ key: 'abcdefgh-ijklmnop-qrstuvwx-yzabcdef-ghijklmn-opqrstuv-wxyzabcd-efghijkl' }),
      'DELETE /api/v1/system/boot-security/recovery-key': () => {
        state = encrypted(false)
        return new Response(null, { status: 204 })
      },
    })
    const user = userEvent.setup()
    renderAt('/system/boot-security')
    expect(await screen.findByText('Encrypted (LUKS2, sealed to the TPM)')).toBeInTheDocument()
    expect(screen.getByText('TPM 2')).toBeInTheDocument()
    expect(screen.getByText(/At run time, CPUs 2-5/)).toBeInTheDocument()
    expect(screen.getByText('Record the recovery key.')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Show recovery key' }))
    expect(await screen.findByText(/^abcdefgh-ijklmnop/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'I have recorded it' }))
    const d = within(await screen.findByRole('dialog'))
    await user.click(d.getByRole('button', { name: 'I have recorded it' }))
    expect(
      await screen.findByText("The appliance's copy of the recovery key was deleted."),
    ).toBeInTheDocument()
    expect(await screen.findByText('No recovery key waits to be recorded.')).toBeInTheDocument()
    expect(calls.some((c) => c.method === 'DELETE')).toBe(true)
  })

  it('offers to replace old boot loaders, and explains the software edition', async () => {
    const { calls } = mockApi({
      ...session,
      'GET /api/v1/system/boot-security': () =>
        json({
          uefi: true,
          secure_boot: 'off',
          shim_on_esp: false,
          tpm: { present: false },
          data: { managed: false, recovery_key_pending: false },
        }),
      'POST /api/v1/system/boot-security/esp': () => json({ output: 'done' }),
    })
    const user = userEvent.setup()
    renderAt('/system/boot-security')
    expect(await screen.findByText(/This is the software edition/)).toBeInTheDocument()
    expect(screen.getByText('None found')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Replace boot loaders' }))
    const d = within(await screen.findByRole('dialog'))
    await user.click(d.getByRole('button', { name: 'Replace boot loaders' }))
    expect(await screen.findByText('The boot loaders were replaced.')).toBeInTheDocument()
    expect(calls.some((c) => c.method === 'POST')).toBe(true)
  })
})
