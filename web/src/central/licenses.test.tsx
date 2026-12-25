import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi } from '../test/mockApi'
import { CentralApp } from './App'
import { CentralAuthProvider } from './auth'
import type { CentralLicense, LicenseAssignment, LicensingStatus, Me } from './api'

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

const me = (role: 'admin' | 'auditor'): Me => ({
  kind: 'user',
  id: 'u1',
  name: role,
  role,
  bindings: [{ role, group_id: null }],
  mfa_enabled: true,
  restricted: false,
})

const fleet: CentralLicense = {
  id: 'GC-FLEET',
  kind: 'fleet',
  customer: 'Example Ltd',
  tier: 'virtual',
  appliances: 5,
  device_ids: [],
  features: ['ips_updates', 'central'],
  issued_at: '2026-01-01T00:00:00Z',
  not_before: '2026-01-01T00:00:00Z',
  expires_at: '2027-06-01T00:00:00Z',
  grace_days: 30,
  dev: false,
  dev_key: false,
  key_id: '0123456789abcdef',
  sha256: 'ab'.repeat(32),
  uploaded_at: '2026-01-02T00:00:00Z',
  uploaded_by: 'admin',
  assigned: 1,
  status: { state: 'valid', warnings: [] },
}

const position: LicensingStatus = {
  state: 'valid',
  enforced: true,
  capacity: 5,
  managed: 2,
  fleet: ['GC-FLEET'],
  warnings: [],
  device_licenses: { valid: 1 },
  unlicensed: 1,
}

const assigned: LicenseAssignment = {
  device_id: '6f1c2a3e-1b2c-4d5e-8f90-0000000000a1',
  device_name: 'edge-1',
  license_id: 'GC-FLEET',
  assigned_at: '2026-12-24T10:00:00Z',
  assigned_by: 'admin',
}

describe('Central › Licences', () => {
  it('shows capacity, uploads a licence and assigns it', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(me('admin')),
      'GET /api/v1/licensing': () => json(position),
      'GET /api/v1/licenses': () => json([fleet]),
      'GET /api/v1/license-assignments': () => json([assigned]),
      'GET /api/v1/devices': () =>
        json([
          { id: assigned.device_id, name: 'edge-1' },
          { id: '6f1c2a3e-1b2c-4d5e-8f90-0000000000b2', name: 'edge-2' },
        ]),
      'POST /api/v1/licenses': () => json(fleet, 201),
      'PUT /api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-0000000000b2/license': () => json(assigned),
    })
    const user = userEvent.setup()
    renderAt('/licenses')
    expect(await screen.findByText('Appliance capacity')).toBeInTheDocument()
    expect(screen.getByText('1/5')).toBeInTheDocument()
    expect(await screen.findByText('edge-1')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Upload licence' }))
    const up = within(await screen.findByRole('dialog'))
    await user.type(up.getByLabelText('Licence text'), 'file')
    await user.click(up.getByRole('button', { name: 'Upload licence' }))
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ license: 'file' })

    await user.click(screen.getByRole('button', { name: 'Assign licence' }))
    const as = within(await screen.findByRole('dialog'))
    await user.selectOptions(as.getByLabelText('Appliance'), 'edge-2')
    await user.click(as.getByRole('button', { name: 'Assign licence' }))
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ license_id: 'GC-FLEET' })
  })

  it('is read-only for auditors and explains an unlicensed Central', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(me('auditor')),
      'GET /api/v1/licensing': () =>
        json({
          ...position,
          state: 'unlicensed',
          enforced: false,
          capacity: undefined,
          warnings: ['No fleet licence with Central management is installed.'],
        }),
      'GET /api/v1/licenses': () => json([]),
      'GET /api/v1/license-assignments': () => json([]),
      'GET /api/v1/devices': () => json([]),
    })
    renderAt('/licenses')
    expect(await screen.findByText(/No fleet licence/)).toBeInTheDocument()
    expect(screen.getByText('Not limited')).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Upload licence' })).not.toBeInTheDocument()
  })
})
