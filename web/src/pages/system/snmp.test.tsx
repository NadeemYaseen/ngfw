import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, version2 } from '../../test/mockApi'
import { snmpSecretProblem } from './snmpcheck'

vi.mock('../../design/charts/EChart', () => ({
  EChart: ({ ariaLabel }: { ariaLabel: string }) => <div role="img" aria-label={ariaLabel} />,
}))

afterEach(() => {
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
  sessionStorage.clear()
})

function renderWith(config: object) {
  const api = mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config }),
    'PUT /api/v1/secrets/snmp-community-00000000': () => json({}),
    'PUT /api/v1/secrets/snmp-librenms-auth': () => json({}),
    'PUT /api/v1/secrets/snmp-librenms-priv': () => json({}),
    'PATCH /api/v1/config/candidate': () => json({ config, problems: [], base: 2 }),
  })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={['/system/snmp']}>
            <App />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
  return api
}

describe('SNMP (ADR-0080)', () => {
  it('saves a community limited to sources and a v3 user, secrets in the store', async () => {
    vi.spyOn(globalThis.crypto, 'getRandomValues').mockImplementation((a) => a)
    const { calls } = renderWith({ schema_version: 1, system: { hostname: 'fw1' }, network: {} })
    const user = userEvent.setup()
    await user.click(await screen.findByLabelText('SNMP on'))
    await user.type(screen.getByLabelText('Location (sysLocation)'), 'Rack 4')
    await user.click(screen.getByRole('button', { name: 'Add community' }))
    await user.type(screen.getByLabelText('Community'), 'not public')
    const save = screen.getByRole('button', { name: 'Save to candidate' })
    expect(
      screen.getByText('No spaces, quotes, backslashes or #, and no leading dash'),
    ).toBeInTheDocument()
    expect(save).toBeDisabled()
    await user.clear(screen.getByLabelText('Community'))
    await user.type(screen.getByLabelText('Community'), 'n0t-public')
    expect(save).toBeDisabled() // no sources yet
    await user.type(screen.getByLabelText('Allowed sources'), '10.10.0.5, 10.10.1.0/24')
    await user.click(screen.getByRole('button', { name: 'Add user' }))
    await user.type(screen.getByLabelText('User name'), 'librenms')
    await user.type(screen.getByLabelText('Authentication password'), 'auth-pass-1')
    await user.type(screen.getByLabelText('Privacy password'), 'short')
    expect(save).toBeDisabled()
    await user.type(screen.getByLabelText('Privacy password'), '-pass-1')
    await user.click(save)
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    expect(calls.filter((c) => c.method === 'PUT').map((c) => [c.path, c.body])).toEqual([
      ['/api/v1/secrets/snmp-community-00000000', { value: 'n0t-public' }],
      ['/api/v1/secrets/snmp-librenms-auth', { value: 'auth-pass-1' }],
      ['/api/v1/secrets/snmp-librenms-priv', { value: 'short-pass-1' }],
    ])
    expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual([
      {
        op: 'add',
        path: '/system/snmp',
        value: {
          enabled: true,
          location: 'Rack 4',
          communities: [
            {
              community: 'secret://snmp-community-00000000',
              sources: ['10.10.0.5', '10.10.1.0/24'],
            },
          ],
          users: [
            {
              name: 'librenms',
              auth_password: 'secret://snmp-librenms-auth',
              privacy_password: 'secret://snmp-librenms-priv',
            },
          ],
        },
      },
    ])
  })

  it('keeps stored secrets when their fields stay empty', async () => {
    const snmp = {
      enabled: true,
      communities: [{ community: 'secret://snmp-community-1', sources: ['10.0.0.1'] }],
      users: [
        {
          name: 'zabbix',
          auth: 'sha512',
          auth_password: 'secret://a',
          privacy_password: 'secret://p',
        },
      ],
    }
    const { calls } = renderWith({
      schema_version: 1,
      system: { hostname: 'fw1', snmp },
      network: {},
    })
    const user = userEvent.setup()
    await user.type(await screen.findByLabelText('Contact (sysContact)'), 'noc@example.com')
    await user.click(screen.getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PATCH')).toBe(true))
    expect(calls.some((c) => c.method === 'PUT')).toBe(false)
    expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual([
      { op: 'add', path: '/system/snmp', value: { ...snmp, contact: 'noc@example.com' } },
    ])
  })

  it('checks values as snmpd.conf would need them', () => {
    expect(snmpSecretProblem('ok-value', 8)).toBeNull()
    expect(snmpSecretProblem('-V', 1)).not.toBeNull()
    expect(snmpSecretProblem('a#b', 1)).not.toBeNull()
    expect(snmpSecretProblem('seven77', 8)).not.toBeNull()
  })
})
