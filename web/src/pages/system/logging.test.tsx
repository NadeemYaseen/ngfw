import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, version2 } from '../../test/mockApi'
import { syslogAddressError } from './loggingutil'

vi.mock('../../design/charts/EChart', () => ({
  EChart: ({ ariaLabel }: { ariaLabel: string }) => <div role="img" aria-label={ariaLabel} />,
}))

afterEach(() => {
  vi.unstubAllGlobals()
  sessionStorage.clear()
})

function renderWith(config: object) {
  const api = mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config }),
    'PATCH /api/v1/config/candidate': () => json({ config, problems: [], base: 2 }),
  })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={['/system/logging']}>
            <App />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
  return api
}

const patches = (calls: { method: string; body: unknown }[]) =>
  calls.filter((c) => c.method === 'PATCH').map((c) => c.body)

describe('Remote logging', () => {
  it('adds the first destination, creating system.logging', async () => {
    const { calls } = renderWith({ schema_version: 1, system: { hostname: 'fw1' }, network: {} })
    const user = userEvent.setup()
    expect(
      await screen.findByText('No remote destinations: events stay on the appliance.'),
    ).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add destination' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Destination'), 'siem.example.net')
    expect(within(dialog).getByRole('button', { name: 'Save to candidate' })).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Destination'), ':6514')
    await user.selectOptions(within(dialog).getByLabelText('Transport'), 'tls')
    await user.selectOptions(within(dialog).getByLabelText('Format'), 'cef')
    await user.click(within(dialog).getByRole('checkbox'))
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches(calls)).toHaveLength(1))
    expect(patches(calls)[0]).toEqual([
      {
        op: 'add',
        path: '/system/logging',
        value: {
          remote: [
            { address: 'siem.example.net:6514', protocol: 'tls', format: 'cef', nat_events: true },
          ],
        },
      },
    ])
  })

  it('appends to and deletes from an existing list', async () => {
    const { calls } = renderWith({
      schema_version: 1,
      system: { hostname: 'fw1', logging: { remote: [{ address: '10.0.0.9:514' }] } },
      network: {},
    })
    const user = userEvent.setup()
    expect(await screen.findByText('10.0.0.9:514')).toBeInTheDocument()
    expect(screen.getByText('Syslog (RFC 5424)')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add destination' }))
    await user.type(screen.getByLabelText('Destination'), '[[2001:db8::5]:514')
    await user.click(screen.getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches(calls)).toHaveLength(1))
    expect(patches(calls)[0]).toEqual([
      { op: 'add', path: '/system/logging/remote/-', value: { address: '[2001:db8::5]:514' } },
    ])
    await user.click(screen.getByRole('button', { name: /Delete 10\.0\.0\.9:514/ }))
    await waitFor(() => expect(patches(calls)).toHaveLength(2))
    expect(patches(calls)[1]).toEqual([
      { op: 'test', path: '/system/logging/remote/0/address', value: '10.0.0.9:514' },
      { op: 'remove', path: '/system/logging/remote/0' },
    ])
  })
})

describe('syslogAddressError', () => {
  it('accepts host:port and bracketed IPv6, as the agent does', () => {
    expect(syslogAddressError('siem:514')).toBeUndefined()
    expect(syslogAddressError('10.0.0.1:6514')).toBeUndefined()
    expect(syslogAddressError('[2001:db8::1]:514')).toBeUndefined()
    expect(syslogAddressError('siem')).toBeDefined()
    expect(syslogAddressError('2001:db8::1:514')).toBeDefined()
    expect(syslogAddressError('siem:70000')).toBeDefined()
  })
})
