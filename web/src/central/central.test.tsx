import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi, problem } from '../test/mockApi'
import { CentralApp } from './App'
import { CentralAuthProvider } from './auth'
import type { Device, Me } from './api'

afterEach(() => {
  vi.unstubAllGlobals()
  document.cookie = 'gc_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/'
})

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
  name: 'root',
  role: 'admin',
  bindings: [{ role: 'admin', group_id: null }],
  mfa_enabled: true,
  restricted: false,
}

const device = (over: Partial<Device> = {}): Device => ({
  id: '6f1c2a3e-1b2c-4d5e-8f90-00000000000a',
  name: 'lhr-fw-1',
  serial: 'SN1',
  group_id: 'g1',
  labels: {},
  status: 'active',
  agent_version: '1.0.0',
  running_version: 4,
  last_seen: new Date().toISOString(),
  hostname: 'lhr-fw-1',
  awaiting_approval: false,
  cert_not_after: '2027-02-14T00:00:00Z',
  health: { healthy: true },
  config: { desired_version: 2, applied_version: 2, status: 'applied', drift: false },
  ...over,
})

const groups = [{ id: 'g1', name: 'emea', description: '', devices: 2 }]

describe('Central login', () => {
  it('asks for a TOTP code, then signs in and lists SSO providers', async () => {
    let signedIn = false
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => (signedIn ? json(admin) : problem(401, 'auth.missing')),
      'GET /api/v1/auth/sso-providers': () =>
        json([
          {
            id: 'p1',
            name: 'Corporate SSO',
            protocol: 'oidc',
            start_path: '/api/v1/auth/oidc/p1/start',
          },
          { id: 's1', name: 'ADFS', protocol: 'saml', start_path: '/api/v1/auth/saml/s1/start' },
        ]),
      'POST /api/v1/auth/login': ({ body }) => {
        const b = body as { otp?: string }
        if (!b.otp) return problem(401, 'auth.mfa_required')
        signedIn = true
        return json({ restricted: false })
      },
      'GET /api/v1/devices': () => json([device()]),
      'GET /api/v1/groups': () => json(groups),
    })
    const user = userEvent.setup()
    renderAt('/devices')
    const sso = await screen.findByRole('link', { name: 'Sign in with Corporate SSO' })
    expect(sso.getAttribute('href')).toBe('/api/v1/auth/oidc/p1/start?return_to=%2Fdevices')
    const saml = screen.getByRole('link', { name: 'Sign in with ADFS' })
    expect(saml.getAttribute('href')).toBe('/api/v1/auth/saml/s1/start?return_to=%2Fdevices')
    await user.type(screen.getByLabelText('User name'), 'Root')
    await user.type(screen.getByLabelText('Password'), 'correct horse battery')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    await user.type(await screen.findByLabelText('Authenticator code'), '123456')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    expect(await screen.findByRole('link', { name: 'lhr-fw-1' })).toBeInTheDocument()
    const logins = calls.filter((c) => c.path === '/api/v1/auth/login')
    expect(logins).toHaveLength(2)
    expect((logins[1].body as { username: string; otp: string }).username).toBe('root')
  })
})

describe('Central fleet', () => {
  it('summarises devices and flags drift, failures and approvals', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/groups': () => json(groups),
      'GET /api/v1/devices': () =>
        json([
          device(),
          device({
            id: 'd2',
            name: 'fra-fw-1',
            config: { desired_version: 3, applied_version: 2, status: 'applied', drift: true },
          }),
          device({
            id: 'd3',
            name: 'new-fw',
            awaiting_approval: true,
            status: 'pending',
            last_seen: null,
          }),
          device({
            id: 'd4',
            name: 'old-fw',
            last_seen: '2026-01-01T00:00:00Z',
            config: { desired_version: 5, applied_version: 4, status: 'failed', drift: false },
          }),
        ]),
    })
    renderAt('/devices')
    const table = await screen.findByRole('table', { name: 'Devices' })
    const row = (name: string) =>
      within(table).getByRole('link', { name }).closest('tr') as HTMLElement
    await waitFor(() => expect(within(row('fra-fw-1')).getByText('Drift')).toBeInTheDocument())
    expect(within(row('new-fw')).getByText('Awaiting approval')).toBeInTheDocument()
    expect(within(row('old-fw')).getByText('v5 failed')).toBeInTheDocument()
    expect(within(row('old-fw')).getByText('Offline')).toBeInTheDocument()
    expect(within(row('lhr-fw-1')).getByText('v2 applied')).toBeInTheDocument()
    expect(screen.getByText('Need attention').parentElement).toHaveTextContent('3')
  })

  it('previews, blocks invalid deploys, and deploys with the CSRF header', async () => {
    document.cookie = 'gc_csrf=tok-1; path=/'
    let invalid = true
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000a': () => json(device()),
      'GET /api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000a/config/versions': () =>
        json([
          {
            version: 2,
            content_hash: 'h',
            author: 'root',
            message: 'tz',
            redeploy_of: null,
            not_before: '',
            created_at: '2026-11-16T10:00:00Z',
          },
        ]),
      'POST /api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000a/config/preview': () =>
        json({
          document: {},
          content_hash: 'h2',
          problems: invalid
            ? [
                {
                  path: '/system/admin_users',
                  code: 'sys.no_admin',
                  message: 'at least one admin',
                  severity: 'error',
                },
              ]
            : [],
          diff: { from: 2, to: 0, unified: '-  "timezone": "UTC"\n+  "timezone": "Asia/Karachi"' },
        }),
      'POST /api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000a/config/deploy': () =>
        json(
          {
            version: 3,
            content_hash: 'h2',
            author: 'root',
            message: 'tz',
            redeploy_of: null,
            not_before: '',
            created_at: '',
          },
          201,
        ),
    })
    const user = userEvent.setup()
    renderAt('/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000a')
    await user.click(await screen.findByRole('button', { name: 'Preview and deploy' }))
    let dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText(/1 validation error/)).toBeInTheDocument()
    expect(within(dialog).getByText('/system/admin_users')).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'Deploy' })).toBeDisabled()
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))

    invalid = false
    await user.click(screen.getByRole('button', { name: 'Preview and deploy' }))
    dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByLabelText('Changes against the desired version')).toHaveTextContent(
      'Asia/Karachi',
    )
    await user.type(within(dialog).getByLabelText('Change message'), 'tz change')
    await user.click(within(dialog).getByRole('button', { name: 'Deploy' }))
    expect(await screen.findByText(/Version 3 deployed/)).toBeInTheDocument()
    const deploy = calls.find((c) => c.path.endsWith('/config/deploy'))!
    expect(deploy.headers.get('X-Gencore-CSRF')).toBe('tok-1')
    expect(deploy.body).toEqual({ message: 'tz change' })
  })
})

describe('Central enrolment and access', () => {
  it('creates a token and shows the appliance command once', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/groups': () => json(groups),
      'GET /api/v1/enrollment-tokens': () => json([]),
      'POST /api/v1/enrollment-tokens': () =>
        json(
          {
            id: 't1',
            name: 'branch',
            group_id: 'g1',
            max_uses: 1,
            uses: 0,
            auto_approve: false,
            expires_at: '2026-11-17T00:00:00Z',
            created_by: 'root',
            secret: 'gce_abc',
            ca_fingerprint: 'sha256:ff',
            command:
              'gencore-agent enroll --central https://CENTRAL:8443 --token gce_abc --ca-fingerprint sha256:ff',
          },
          201,
        ),
    })
    const user = userEvent.setup()
    renderAt('/enrollment')
    await user.click(await screen.findByRole('button', { name: 'New enrolment token' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'branch')
    await user.selectOptions(within(dialog).getByLabelText('Group'), 'g1')
    await user.click(within(dialog).getByRole('button', { name: 'Create token' }))
    expect(await screen.findByLabelText('Enrolment command')).toHaveTextContent('--token gce_abc')
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({
      name: 'branch',
      group_id: 'g1',
      ttl_hours: 24,
      max_uses: 1,
    })
  })

  it('hides operator actions from auditors and confines restricted admins', async () => {
    const auditor: Me = {
      ...admin,
      name: 'aud',
      role: 'auditor',
      bindings: [{ role: 'auditor', group_id: null }],
    }
    mockApi({
      'GET /api/v1/auth/me': () => json(auditor),
      'GET /api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000a': () =>
        json(device({ awaiting_approval: true })),
      'GET /api/v1/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000a/config/versions': () => json([]),
    })
    renderAt('/devices/6f1c2a3e-1b2c-4d5e-8f90-00000000000a')
    expect(await screen.findByRole('heading', { name: 'lhr-fw-1' })).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Preview and deploy' })).not.toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Approve enrolment' })).not.toBeInTheDocument()
    vi.unstubAllGlobals()

    mockApi({ 'GET /api/v1/auth/me': () => json({ ...admin, restricted: true }) })
    renderAt('/devices')
    expect(await screen.findByText(/must enrol a second factor/)).toBeInTheDocument()
  })
})

describe('Central view of a local override (ADR-0023)', () => {
  const override = { since: '2026-11-23T20:00:00Z', by: 'admin', reason: 'change freeze' }
  const id = '6f1c2a3e-1b2c-4d5e-8f90-00000000000a'

  it('marks the device in the fleet table', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/groups': () => json(groups),
      'GET /api/v1/devices': () =>
        json([device({ local_override: override }), device({ id: 'd2', name: 'fra-fw-2' })]),
    })
    renderAt('/devices')
    const row = (await screen.findByRole('link', { name: 'lhr-fw-1' })).closest('tr')!
    expect(row).toHaveTextContent('Local override')
    const other = screen.getByRole('link', { name: 'fra-fw-2' }).closest('tr')!
    expect(other).not.toHaveTextContent('Local override')
  })

  it('explains the override on the device page and warns before a deploy', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      [`GET /api/v1/devices/${id}`]: () => json(device({ local_override: override })),
      [`GET /api/v1/devices/${id}/config/versions`]: () => json([]),
      [`POST /api/v1/devices/${id}/config/preview`]: () =>
        json({ document: {}, content_hash: 'h', problems: [], diff: null }),
    })
    const user = userEvent.setup()
    renderAt(`/devices/${id}`)
    expect(await screen.findByText('Local override on the appliance')).toBeInTheDocument()
    expect(screen.getByText(/set by admin on the appliance/)).toHaveTextContent(
      'Reason: change freeze.',
    )
    await user.click(screen.getByRole('button', { name: 'Preview and deploy' }))
    expect(
      await within(await screen.findByRole('dialog')).findByText(
        /applies it only after its operator/,
      ),
    ).toBeInTheDocument()
  })
})

describe('Central view of HA pairs (ADR-0122)', () => {
  const id = '6f1c2a3e-1b2c-4d5e-8f90-00000000000a'
  const ha = {
    role: 'secondary' as const,
    state: 'active' as const,
    peer: '10.0.1.2',
    since: '2026-12-24T10:00:00Z',
    in_sync: false,
    sync_error: 'peer 10.0.1.2: connection refused',
  }

  it('shows the node state in the fleet table', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/groups': () => json(groups),
      'GET /api/v1/devices': () => json([device({ ha }), device({ id: 'd2', name: 'fra-fw-2' })]),
      [`GET /api/v1/devices/${id}`]: () => json(device({ ha })),
      [`GET /api/v1/devices/${id}/config/versions`]: () => json([]),
    })
    renderAt('/devices')
    const row = (await screen.findByRole('link', { name: 'lhr-fw-1' })).closest('tr')!
    expect(row).toHaveTextContent('Secondary, active')
    const other = screen.getByRole('link', { name: 'fra-fw-2' }).closest('tr')!
    expect(other).not.toHaveTextContent('Secondary')
  })

  it('shows the peer and a failing sync on the device page', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      [`GET /api/v1/devices/${id}`]: () => json(device({ ha })),
      [`GET /api/v1/devices/${id}/config/versions`]: () => json([]),
    })
    renderAt(`/devices/${id}`)
    expect(await screen.findByText('Secondary, active')).toBeInTheDocument()
    expect(screen.getByText('10.0.1.2')).toBeInTheDocument()
    expect(screen.getByText(/Sync failing: peer 10.0.1.2/)).toBeInTheDocument()
  })
})
