import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, version2 } from '../../test/mockApi'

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

const network = {
  interfaces: [
    { name: 'mgmt0', addresses: ['10.10.0.1/24'], management: true },
    { name: 'wan0', addresses: ['203.0.113.2/30'] },
    { name: 'eth1', addresses: ['10.20.0.1/24'] },
    { name: 'dmz0', addresses: ['198.51.100.1/24'] },
  ],
}

const RULE_A = '11111111-1111-4111-8111-111111111111'
const RULE_B = '22222222-2222-4222-8222-222222222222'

const policy = {
  schema_version: 1,
  zones: [
    { name: 'wan', interfaces: ['wan0'] },
    { name: 'lan', interfaces: ['eth1', 'dmz0'] },
  ],
  address_objects: [
    { name: 'lan-net', type: 'prefix', values: ['10.20.0.0/24'] },
    { name: 'unused', type: 'prefix', values: ['192.0.2.0/24'] },
  ],
  service_objects: [{ name: 'https', protocol: 'tcp', ports: '443' }],
  rules: [
    {
      id: RULE_A,
      name: 'lan to internet',
      enabled: true,
      from: ['lan'],
      to: ['wan'],
      src: ['lan-net'],
      services: ['https'],
      action: 'allow',
    },
    {
      id: RULE_B,
      name: 'block rest',
      enabled: true,
      from: ['any'],
      to: ['any'],
      action: 'deny',
      tags: ['cleanup'],
    },
  ],
  defaults: { inter_zone_action: 'deny' },
}

function setup(withPolicy = true) {
  const patches: unknown[] = []
  const doc = {
    schema_version: 1,
    system: { hostname: 'fw' },
    network,
    ...(withPolicy ? { policy } : {}),
  }
  mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config: doc }),
    'PATCH /api/v1/config/candidate': ({ body }) => {
      patches.push(typeof body === 'string' ? JSON.parse(body) : body)
      return json({ config: doc, problems: [], base: 2 })
    },
  })
  return patches
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/

describe('Policy pages', () => {
  it('creates a starter policy from the data interfaces', async () => {
    const patches = setup(false)
    const user = userEvent.setup()
    renderAt('/policy')
    await user.click(await screen.findByRole('button', { name: 'Create policy' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/policy',
        value: {
          schema_version: 1,
          zones: [{ name: 'lan', interfaces: ['wan0', 'eth1', 'dmz0'] }],
          rules: [],
          defaults: { inter_zone_action: 'deny' },
        },
      },
    ])
  })

  it('toggles, reorders and searches rules with id guards', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy')
    expect(await screen.findByText('lan to internet')).toBeInTheDocument()
    await user.click(screen.getByLabelText('Disable lan to internet'))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'test', path: '/policy/rules/0/id', value: RULE_A },
      { op: 'replace', path: '/policy/rules/0/enabled', value: false },
    ])
    expect(screen.getByRole('button', { name: 'Move lan to internet up' })).toBeDisabled()
    await user.click(screen.getByRole('button', { name: 'Move lan to internet down' }))
    await waitFor(() => expect(patches).toHaveLength(2))
    expect(patches[1]).toEqual([
      { op: 'test', path: '/policy/rules/0/id', value: RULE_A },
      { op: 'move', from: '/policy/rules/0', path: '/policy/rules/1' },
    ])
    await user.type(screen.getByLabelText('Search rules'), 'cleanup')
    expect(screen.queryByText('lan to internet')).not.toBeInTheDocument()
    expect(screen.getByText('block rest')).toBeInTheDocument()
    expect(screen.getByRole('button', { name: 'Move block rest up' })).toBeDisabled()
  })

  it('adds a rule at the end with a fresh UUID', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy')
    await user.click(await screen.findByRole('button', { name: 'Add rule' }))
    const dialog = screen.getByRole('dialog')
    const saveBtn = within(dialog).getByRole('button', { name: 'Save to candidate' })
    await user.type(within(dialog).getByLabelText('Name'), 'dmz web')
    expect(saveBtn).toBeDisabled() // zones required
    const from = within(dialog).getByRole('group', { name: /From zone/ })
    const to = within(dialog).getByRole('group', { name: /To zone/ })
    await user.click(within(from).getByLabelText('wan'))
    await user.click(within(to).getByLabelText('lan'))
    const services = within(dialog).getByRole('group', { name: /Services/ })
    await user.click(within(services).getByLabelText('https'))
    await user.selectOptions(within(dialog).getByLabelText('Logging'), 'both')
    await user.click(saveBtn)
    await waitFor(() => expect(patches).toHaveLength(1))
    const [op] = patches[0] as Array<{ op: string; path: string; value: { id: string } }>
    expect(op.op).toBe('add')
    expect(op.path).toBe('/policy/rules/2')
    expect(op.value.id).toMatch(UUID)
    expect(op.value).toEqual({
      id: op.value.id,
      name: 'dmz web',
      enabled: true,
      from: ['wan'],
      to: ['lan'],
      services: ['https'],
      action: 'allow',
      log: 'both',
    })
  })

  it('moves an interface between zones in one patch', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/zones')
    await user.click(await screen.findByRole('button', { name: 'Add zone' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'dmz')
    await user.click(within(dialog).getByLabelText('dmz0 (lan)'))
    expect(
      within(dialog).getByText(/These interfaces move from their current zone: dmz0/),
    ).toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'test', path: '/policy/zones/1/name', value: 'lan' },
      { op: 'replace', path: '/policy/zones/1/interfaces', value: ['eth1'] },
      { op: 'add', path: '/policy/zones/-', value: { name: 'dmz', interfaces: ['dmz0'] } },
    ])
  })

  it('refuses to delete referenced objects', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/objects')
    expect(await screen.findByRole('button', { name: 'Delete lan-net' })).toBeDisabled()
    await user.click(screen.getByRole('button', { name: 'Delete unused' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'test', path: '/policy/address_objects/1/name', value: 'unused' },
      { op: 'remove', path: '/policy/address_objects/1' },
    ])
  })

  it('adds a masquerade source NAT rule', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/nat')
    await user.click(await screen.findByRole('button', { name: 'Add NAT rule' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'outbound')
    await user.selectOptions(within(dialog).getByLabelText('To zone'), 'wan')
    await user.selectOptions(within(dialog).getByLabelText('Interface'), 'wan0')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    const [op] = patches[0] as Array<{ op: string; path: string; value: { id: string } }>
    expect(op.path).toBe('/policy/nat_rules')
    expect(op.value).toEqual([
      {
        id: expect.stringMatching(UUID),
        name: 'outbound',
        enabled: true,
        type: 'snat',
        match: { to_zone: 'wan' },
        translate: { interface: 'wan0' },
      },
    ])
  })
})
