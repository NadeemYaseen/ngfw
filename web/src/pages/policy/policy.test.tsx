import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, problem, version2 } from '../../test/mockApi'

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
  bandwidth_profiles: [{ name: 'guests', download_kbps: 5000, upload_kbps: 1000, per: 'user' }],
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
      bandwidth_profile: 'guests',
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

const connections = [
  {
    proto: 6,
    inside: '10.20.0.5:51000',
    outside: '203.0.113.2:1025',
    remote: '198.51.100.10:443',
    packets: 12,
    bytes: 4096,
    idle_seconds: 3,
    static: false,
    source: 'nat',
  },
  {
    proto: 6,
    inside: '10.20.0.9:80',
    outside: '203.0.113.2:80',
    remote: '198.51.100.20:40000',
    packets: 4,
    bytes: 300,
    idle_seconds: 1,
    static: true,
    source: 'nat',
  },
  {
    proto: 6,
    inside: '[2001:db8::5]:40000',
    outside: '',
    remote: '[2001:db8:1::9]:22',
    packets: 0,
    bytes: 0,
    idle_seconds: 0,
    static: false,
    source: 'firewall',
    session: '12:ff',
    src_zone: 'lan',
    dst_zone: 'dmz',
    rule: 'r-ssh',
    rule_name: 'admin ssh',
    state: 'established',
  },
]

function setup(withPolicy = true, dataplane = true, extra: Record<string, unknown> = {}) {
  const patches: unknown[] = []
  const closed: unknown[] = []
  const lookups: unknown[] = []
  const doc = {
    schema_version: 1,
    system: { hostname: 'fw' },
    network,
    ...(withPolicy ? { policy } : {}),
    ...extra,
  }
  mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config: doc }),
    'GET /api/v1/secrets': () =>
      json({
        secrets: [],
        protection: {
          protection: 'file',
          tpm_present: false,
          detail: 'no TPM 2.0 (/dev/tpmrm0 is absent)',
          encrypted: 3,
          plaintext: 0,
        },
      }),
    'GET /api/v1/firewall/rule-hits': () =>
      dataplane
        ? json({
            at: '2026-11-26T10:00:00Z',
            rules: [
              {
                id: RULE_A,
                name: 'lan to internet',
                packets: 42,
                bytes: 0,
                in_packets: 42,
                out_packets: 40,
                app_blocked: 3,
              },
              {
                id: 'default',
                name: 'default',
                packets: 7,
                bytes: 0,
                in_packets: 7,
                out_packets: 0,
              },
            ],
          })
        : problem(503, 'dataplane.unavailable', 'renderer off'),
    'GET /api/v1/analytics/rule-hits': () =>
      dataplane
        ? json({
            window: '30d',
            generated_at: '2026-11-26T10:00:00Z',
            rules: [
              {
                rule_id: RULE_A,
                connections: 1200,
                denied: 0,
                bytes: 9000,
                last_hit: '2026-11-26T09:00:00Z',
              },
            ],
          })
        : problem(503, 'analytics.unavailable', 'no store'),
    'GET /api/v1/firewall/deny-log': () =>
      json({
        available: true,
        enabled: true,
        export_ready: true,
        records_per_second: 1000,
        dedupe_ms: 10000,
        acl_drops: 1500,
        logged: 120,
        deduplicated: 30,
        rate_limited: 1200,
        not_logged: 150,
        inspect_skipped: 0,
        unexported: 0,
      }),
    'GET /api/v1/firewall/v2': () =>
      json({
        available: true,
        mode: 'shadow',
        max_sessions: 262144,
        judged: 4200,
        allow_rule: 4000,
        allow_default: 50,
        deny_rule: 30,
        deny_default: 120,
        to_appliance: 10,
        no_zone: 0,
        rejudged: 0,
        unjudged: { icmp_errors: 2, fragments: 0, other: 5, table_full: 0 },
        deny_state: 0,
        stateless: { judged: 0, denied: 0 },
        flood: [
          {
            zone: 'wan',
            syn: {
              alarm: 500,
              activate: 1000,
              maximum: 2000,
              rate: 2400,
              alarming: true,
              dropped: 9000,
            },
            udp: { rate: 0, alarming: false, dropped: 0 },
            icmp: { rate: 0, alarming: false, dropped: 0 },
            source_drops: 0,
          },
        ],
        denied: [
          {
            src: '10.0.1.20:50000',
            dst: '192.0.2.10:23',
            proto: 6,
            src_zone: 'lan',
            dst_zone: 'wan',
            verdict: 'deny',
            origin: 'r9',
            rule_name: 'no telnet',
            at: '2026-12-25T10:00:00Z',
          },
          {
            src: '198.51.100.7',
            dst: '10.0.1.20',
            proto: 1,
            src_zone: 'wan',
            dst_zone: 'lan',
            verdict: 'deny',
            origin: 'default',
            at: '2026-12-25T10:00:01Z',
          },
        ],
      }),
    'GET /api/v1/nat/cgnat': ({ url }) => {
      const mapping = {
        rule: 'cgn',
        rule_id: 'c',
        subscribers: '100.64.0.0/22',
        pool: '198.51.100.0/26',
        subscriber_count: 1024,
        per_address: 16,
        ports_per_subscriber: 4032,
        first_port: 1024,
        session_limit: 1000,
        installed: true,
        sessions: 12,
        sessions_per_subscriber_max: 1000,
      }
      const port = url.searchParams.get('port')
      if (port === '80') return problem(404, 'cgnat.not_found', 'no subscriber')
      return json({
        available: true,
        mappings: [mapping],
        ...(port
          ? {
              lookup: {
                rule: 'cgn',
                subscriber: '100.64.0.1',
                address: '198.51.100.0',
                first_port: 5056,
                last_port: 9087,
              },
            }
          : {}),
      })
    },
    'GET /api/v1/firewall/bandwidth': () =>
      json({
        available: true,
        classes: [
          {
            name: 'guests',
            per: 'user',
            upload_kbps: 1000,
            download_kbps: 5000,
            rules: [{ id: RULE_A, name: 'lan to internet' }],
            budgets: 3,
            passed_packets: [100, 200],
            passed_bytes: [1000, 2000],
            dropped_packets: [4, 1234],
            dropped_bytes: [10, 20],
          },
        ],
      }),
    'GET /api/v1/analytics/live/clients': () =>
      json({
        at: '2026-12-09T10:00:00Z',
        available: true,
        clients: [
          {
            ip: '10.20.0.7',
            hostname: 'laptop',
            zone: 'lan',
            queue: 'everyone',
            up_bps: 1_000_000,
            down_bps: 9_000_000,
            up_pps: 90,
            down_pps: 800,
            flows: 12,
          },
          {
            ip: '10.20.0.8',
            zone: 'lan',
            up_bps: 5,
            down_bps: 5,
            up_pps: 1,
            down_pps: 1,
            flows: 1,
          },
        ],
      }),
    'GET /api/v1/security/url-categories': () =>
      json({
        catalog: [
          { name: 'adult', description: 'Adult and pornographic sites' },
          { name: 'gambling', description: 'Gambling and betting' },
        ],
        attribution: 'URL categories: UT1, CC BY-SA 4.0',
        in_use: [
          {
            name: 'gambling',
            domains: 95180,
            checked: '2026-12-23T10:00:00Z',
            updated: '2026-12-23T10:00:00Z',
            dns: 'enforced',
          },
        ],
        database: {
          domains: 95180,
          categories: ['gambling'],
          built: '2026-12-23T10:00:00Z',
          bytes: 1524952,
        },
      }),
    'PUT /api/v1/secrets/radius-10-1-0-5': () => json({ id: 'radius-10-1-0-5', referenced_by: [] }),
    'PUT /api/v1/secrets/nu-bob': () => json({ id: 'nu-bob', referenced_by: [] }),
    'PUT /api/v1/secrets/ldap-bind': () => json({ id: 'ldap-bind', referenced_by: [] }),
    'POST /api/v1/identity/ldap/test': ({ body }) => {
      lookups.push(typeof body === 'string' ? JSON.parse(body) : body)
      return json({ found: true, dn: 'CN=Alice,OU=Staff,DC=corp,DC=example', groups: ['Finance'] })
    },
    'GET /api/v1/identity/logins': () =>
      json({
        logins: [
          {
            ip: '10.1.0.20',
            user: 'alice',
            groups: ['staff'],
            source: '10.1.0.5',
            since: '2026-12-02T09:00:00Z',
            expires: '2026-12-02T21:00:00Z',
          },
        ],
      }),
    'GET /api/v1/firewall/connections': () =>
      json({ at: '2026-11-26T10:00:00Z', connections, note: 'Only connections through NAT.' }),
    'POST /api/v1/firewall/connections/close': ({ body }) => {
      closed.push(body)
      return new Response(null, { status: 204 })
    },
    'PATCH /api/v1/config/candidate': ({ body }) => {
      patches.push(typeof body === 'string' ? JSON.parse(body) : body)
      return json({ config: doc, problems: [], base: 2 })
    },
  })
  return Object.assign(patches, { closed, lookups })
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

  it('edits selected rules in bulk with id guards first', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy')
    expect(await screen.findByText('lan to internet')).toBeInTheDocument()
    await user.click(screen.getByLabelText('Select all shown rules'))
    expect(screen.getByText('2 selected')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Disable' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'test', path: '/policy/rules/0/id', value: RULE_A },
      { op: 'test', path: '/policy/rules/1/id', value: RULE_B },
      { op: 'replace', path: '/policy/rules/0/enabled', value: false },
      { op: 'replace', path: '/policy/rules/1/enabled', value: false },
    ])
    await user.click(screen.getByRole('button', { name: 'Add tag' }))
    await user.type(within(screen.getByRole('dialog')).getByLabelText('Tag'), 'cleanup')
    await user.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Add tag' }))
    await waitFor(() => expect(patches).toHaveLength(2))
    // Rule B has the tag already; rule A has no tag list yet.
    expect(patches[1]).toEqual([
      { op: 'test', path: '/policy/rules/0/id', value: RULE_A },
      { op: 'test', path: '/policy/rules/1/id', value: RULE_B },
      { op: 'add', path: '/policy/rules/0/tags', value: ['cleanup'] },
    ])
    await user.click(screen.getByRole('button', { name: 'Delete 2' }))
    await waitFor(() => expect(patches).toHaveLength(3))
    // Removed from the end, so the first index still points at rule A.
    expect(patches[2]).toEqual([
      { op: 'test', path: '/policy/rules/1/id', value: RULE_B },
      { op: 'test', path: '/policy/rules/0/id', value: RULE_A },
      { op: 'remove', path: '/policy/rules/1' },
      { op: 'remove', path: '/policy/rules/0' },
    ])
  })

  it('moves a rule by dragging it onto another', async () => {
    const patches = setup()
    renderAt('/policy')
    const a = (await screen.findByText('lan to internet')).closest('tr')!
    const b = screen.getByText('block rest').closest('tr')!
    expect(a).toHaveAttribute('draggable', 'true')
    const dt = { setData: () => {}, effectAllowed: '', dropEffect: '' }
    fireEvent.dragStart(a, { dataTransfer: dt })
    fireEvent.dragOver(b, { dataTransfer: dt })
    expect(b).toHaveClass('is-drop-target')
    fireEvent.drop(b, { dataTransfer: dt })
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'test', path: '/policy/rules/0/id', value: RULE_A },
      { op: 'move', from: '/policy/rules/0', path: '/policy/rules/1' },
    ])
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

  it('adds a protected Internet zone', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/zones')
    await user.click(await screen.findByRole('button', { name: 'Add zone' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'internet')
    await user.selectOptions(
      within(dialog).getByLabelText('Anti-spoofing (reverse-path check)'),
      'strict',
    )
    await user.click(within(dialog).getByLabelText(/Drop reserved sources/))
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/policy/zones/-',
        value: {
          name: 'internet',
          protection: { anti_spoofing: 'strict', block_bogons: true },
        },
      },
    ])
  })

  it('sets the flood limits of a zone, checking activate against maximum', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/zones')
    await user.click(await screen.findByRole('button', { name: 'Add zone' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'internet')
    await user.type(within(dialog).getByLabelText('TCP SYN: activate'), '3000')
    expect(within(dialog).getByText('Required, 1 to 100,000,000')).toBeInTheDocument()
    await user.type(within(dialog).getByLabelText('TCP SYN: maximum'), '2000')
    expect(within(dialog).getByText('Must not exceed maximum')).toBeInTheDocument()
    expect(within(dialog).getByRole('button', { name: 'Save to candidate' })).toBeDisabled()
    await user.clear(within(dialog).getByLabelText('TCP SYN: activate'))
    await user.type(within(dialog).getByLabelText('TCP SYN: activate'), '1000')
    await user.type(within(dialog).getByLabelText('Sessions per source address'), '500')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/policy/zones/-',
        value: {
          name: 'internet',
          protection: {
            flood: { syn: { activate: 1000, maximum: 2000 }, max_sessions_per_source: 500 },
          },
        },
      },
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

  it('blocks a web category through an application group', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('tab', { name: 'Applications' }))
    await user.click(await screen.findByRole('button', { name: 'Add application group' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'betting')
    await user.click(await within(dialog).findByRole('checkbox', { name: /gambling/ }))
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/policy/app_objects',
        value: [{ name: 'betting', web_categories: ['gambling'] }],
      },
    ])
  })

  it('shows the web categories in use with their lists', async () => {
    setup(true, true, {
      policy: { ...policy, app_objects: [{ name: 'betting', web_categories: ['gambling'] }] },
    })
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('tab', { name: 'Web categories' }))
    const table = await screen.findByRole('table', { name: 'Web categories' })
    expect(await within(table).findByText('Gambling and betting')).toBeInTheDocument()
    expect(within(table).getByText('95,180')).toBeInTheDocument()
    expect(within(table).getByText('betting')).toBeInTheDocument()
    expect(within(table).getByText('blocked by DNS')).toBeInTheDocument()
    expect(screen.getByText(/UT1, CC BY-SA 4.0/)).toBeInTheDocument()
  })

  it('adds web categories for reports only', async () => {
    const patches = setup(true, true, {
      policy: { ...policy, app_objects: [{ name: 'betting', web_categories: ['gambling'] }] },
      security: { url_categories: { report: ['games'] } },
    })
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('tab', { name: 'Web categories' }))
    const table = await screen.findByRole('table', { name: 'Web categories' })
    expect(await within(table).findByText('games')).toBeInTheDocument()
    expect(within(table).getByText('reports only')).toBeInTheDocument()
    await user.selectOptions(await screen.findByLabelText('Add a category for reports'), 'adult')
    await user.click(screen.getByRole('button', { name: 'Add' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'add', path: '/security/url_categories/report', value: ['adult', 'games'] },
    ])
    await user.click(screen.getByRole('button', { name: 'Stop reporting by games' }))
    await waitFor(() => expect(patches).toHaveLength(2))
    expect(patches[1]).toEqual([{ op: 'remove', path: '/security/url_categories/report' }])
  })

  it('adds an application group on the Applications tab', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('tab', { name: 'Applications' }))
    await user.click(await screen.findByRole('button', { name: 'Add application group' }))
    const dialog = screen.getByRole('dialog')
    const saveBtn = within(dialog).getByRole('button', { name: 'Save to candidate' })
    await user.type(within(dialog).getByLabelText('Name'), 'streaming')
    expect(saveBtn).toBeDisabled() // at least one application or category
    await user.type(within(dialog).getByLabelText('Applications (nDPI names)'), 'NetFlix, YouTube')
    await user.type(within(dialog).getByLabelText('Categories'), 'Streaming')
    await user.click(saveBtn)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/policy/app_objects',
        value: [{ name: 'streaming', apps: ['NetFlix', 'YouTube'], categories: ['Streaming'] }],
      },
    ])
  })

  it('adds a custom application on the Custom applications tab', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('tab', { name: 'Custom applications' }))
    expect(await screen.findByText('No custom applications.')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add custom application' }))
    const dialog = screen.getByRole('dialog')
    const saveBtn = within(dialog).getByRole('button', { name: 'Save to candidate' })
    await user.type(within(dialog).getByLabelText('Name'), 'TLS.Payroll')
    expect(within(dialog).getByText(/Use a letter, then letters/)).toBeInTheDocument()
    await user.clear(within(dialog).getByLabelText('Name'))
    await user.type(within(dialog).getByLabelText('Name'), 'Payroll')
    expect(saveBtn).toBeDisabled() // a host, network or port is needed
    await user.type(within(dialog).getByLabelText('Host names'), '*.example.com')
    expect(within(dialog).getByText(/is not a host name/)).toBeInTheDocument()
    await user.clear(within(dialog).getByLabelText('Host names'))
    await user.type(within(dialog).getByLabelText('Host names'), 'payroll.example.com')
    await user.type(within(dialog).getByLabelText('Server ports'), 'tcp:8443{enter}udp:70000')
    expect(within(dialog).getByText(/udp:70000: use tcp/)).toBeInTheDocument()
    expect(saveBtn).toBeDisabled()
    await user.clear(within(dialog).getByLabelText('Server ports'))
    await user.type(within(dialog).getByLabelText('Server ports'), 'tcp:8443')
    await user.type(within(dialog).getByLabelText('Server networks'), '203.0.113.0/24')
    await user.click(saveBtn)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/security',
        value: {
          dpi: {
            custom_apps: [
              {
                name: 'Payroll',
                hosts: ['payroll.example.com'],
                prefixes: ['203.0.113.0/24'],
                ports: ['tcp:8443'],
              },
            ],
          },
        },
      },
    ])
  })

  it('lists custom applications with the objects that use them', async () => {
    const patches = setup(true, true, {
      policy: { ...policy, app_objects: [{ name: 'hr', apps: ['TLS.payroll'] }] },
      security: {
        dpi: {
          custom_apps: [
            { name: 'Payroll', hosts: ['payroll.example.com'] },
            { name: 'Branch', prefixes: ['198.51.100.0/24'] },
          ],
        },
      },
    })
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('tab', { name: 'Custom applications' }))
    const table = await screen.findByRole('table', { name: 'Custom applications' })
    expect(within(table).getByText('hr')).toBeInTheDocument()
    expect(within(table).getByRole('button', { name: 'Delete Payroll' })).toBeDisabled()
    await user.click(within(table).getByRole('button', { name: 'Delete Branch' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'test', path: '/security/dpi/custom_apps/1/name', value: 'Branch' },
      { op: 'remove', path: '/security/dpi/custom_apps/1' },
    ])
    await user.click(within(table).getByRole('button', { name: 'Edit Payroll' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Description'), 'HR system')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(2))
    expect(patches[1]).toEqual([
      { op: 'test', path: '/security/dpi/custom_apps/0/name', value: 'Payroll' },
      {
        op: 'replace',
        path: '/security/dpi/custom_apps/0',
        value: { name: 'Payroll', description: 'HR system', hosts: ['payroll.example.com'] },
      },
    ])
  })

  it('shows what deny logging recorded and what the rate limit held back', async () => {
    setup()
    renderAt('/policy/defaults')
    const card =
      (await screen.findByText('Denied-connection logging')).closest('section') ?? document.body
    expect(await within(card as HTMLElement).findByText('120')).toBeInTheDocument()
    expect(within(card as HTMLElement).getByText('1,200')).toBeInTheDocument()
    expect(
      within(card as HTMLElement).getByText(/above 1,000 records per second/),
    ).toBeInTheDocument()
    expect(screen.getByText(/Logs connections denied by the default action/)).toBeInTheDocument()
  })

  it('switches the session firewall to v2 shadow and shows what v2 would deny', async () => {
    const patches = setup(true, true, { security: { firewall_engine: 'v2-shadow' } })
    const user = userEvent.setup()
    renderAt('/policy/defaults')
    const card = ((await screen.findByText('Session firewall v2')).closest('section') ??
      document.body) as HTMLElement
    expect(await within(card).findByText('no telnet')).toBeInTheDocument()
    expect(within(card).getByText('zone default')).toBeInTheDocument()
    expect(within(card).getByText('30 / 120')).toBeInTheDocument()
    expect(within(card).getByText('Alarm: wan TCP SYN above 500 per second')).toBeInTheDocument()
    expect(within(card).getByText(/10.0.1.20:50000 → 192.0.2.10:23 \(TCP\)/)).toBeInTheDocument()
    await user.selectOptions(within(card).getByLabelText('Engine'), 'v1')
    await user.click(within(card).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches.length).toBe(1))
    expect(patches[0]).toEqual([{ op: 'remove', path: '/security/firewall_engine' }])
  })

  it('turns the FTP gateway off, keeping the session timeouts', async () => {
    const patches = setup(true, true, {
      policy: {
        ...policy,
        defaults: { inter_zone_action: 'deny', session_timeouts: { udp: 300 } },
      },
    })
    const user = userEvent.setup()
    renderAt('/policy/defaults')
    const card = ((await screen.findByText('Application gateways (ALGs)')).closest('section') ??
      document.body) as HTMLElement
    await user.click(within(card).getByLabelText('FTP (PORT, EPRT, PASV, EPSV)'))
    await user.click(within(card).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches.length).toBe(1))
    expect(patches[0]).toEqual([
      {
        op: 'replace',
        path: '/policy/defaults',
        value: {
          inter_zone_action: 'deny',
          session_timeouts: { udp: 300 },
          disabled_algs: ['ftp'],
        },
      },
    ])
  })

  it('sets connection timeouts, keeping the defaults for empty fields', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/defaults')
    const card = ((await screen.findByText('Connection timeouts')).closest('section') ??
      document.body) as HTMLElement
    const icmp = within(card).getByLabelText('ICMP (ping)')
    expect(icmp).toHaveAttribute('placeholder', '60')
    await user.type(icmp, '2')
    expect(within(card).getByText('Between 5 and 600 seconds')).toBeInTheDocument()
    await user.clear(icmp)
    await user.type(icmp, '10')
    await user.click(within(card).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches.length).toBe(1))
    expect(patches[0]).toEqual([
      { op: 'add', path: '/policy/defaults/session_timeouts', value: { icmp: 10 } },
    ])
  })

  it('sets the NAT session limit within its range', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/defaults')
    const card = ((await screen.findByText('NAT session limit')).closest('section') ??
      document.body) as HTMLElement
    const input = within(card).getByLabelText('Sessions per thread')
    expect(input).toHaveAttribute('placeholder', '262144')
    await user.type(input, '500')
    expect(within(card).getByText(/^Between 1,000 and 262,144/)).toBeInTheDocument()
    await user.clear(input)
    await user.type(input, '50000')
    await user.click(within(card).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches.length).toBe(1))
    expect(patches[0]).toEqual([
      { op: 'add', path: '/policy/defaults/nat_session_limit', value: 50000 },
    ])
  })

  it('adds a RADIUS identity source with its secret in the secret store', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/users')
    expect(await screen.findByText('alice')).toBeInTheDocument() // logged in now
    await user.click(await screen.findByRole('button', { name: 'Add RADIUS client' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText(/^Client address/), '10.1.0.5')
    await user.type(within(dialog).getByLabelText(/^Shared secret/), 'wlc-shared-secret')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/identity',
        value: {
          radius_accounting: {
            clients: [{ address: '10.1.0.5', secret: 'secret://radius-10-1-0-5' }],
          },
        },
      },
    ])
  })

  it('configures an LDAP directory, tests a lookup and saves it', async () => {
    const patches = setup(true, true, { identity: { groups: [{ name: 'staff' }] } })
    const user = userEvent.setup()
    renderAt('/policy/users')
    const card = (
      await screen.findByRole('heading', { name: 'Directory (LDAP or Active Directory)' })
    ).closest('section')!
    const box = within(card as HTMLElement)
    await user.click(box.getByRole('checkbox', { name: 'Use a directory' }))
    await user.type(box.getByLabelText(/^Servers/), 'ldaps://dc1.corp.example')
    await user.type(box.getByLabelText(/^Service account \(bind DN\)/), 'CN=svc,DC=corp,DC=example')
    await user.type(box.getByLabelText(/^Service account password/), 'bind-pass')
    await user.type(box.getByLabelText(/^Base DN/), 'DC=corp,DC=example')
    await user.type(box.getByLabelText(/^Test with user/), 'alice')
    await user.click(box.getByRole('button', { name: 'Look up' }))
    expect(await box.findByText('Finance')).toBeInTheDocument()
    expect(patches.lookups[0]).toMatchObject({
      user: 'alice',
      ldap: { base_dn: 'DC=corp,DC=example' },
    })
    await user.click(box.getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/identity/ldap',
        value: {
          servers: ['ldaps://dc1.corp.example'],
          bind_dn: 'CN=svc,DC=corp,DC=example',
          bind_password: 'secret://ldap-bind',
          base_dn: 'DC=corp,DC=example',
        },
      },
    ])
  })

  it('adds a network user with a group, the password in the secret store', async () => {
    const patches = setup(true, true, {
      identity: {
        groups: [{ name: 'staff' }],
        users: [{ name: 'alice', password: 'secret://nu-alice', groups: ['staff'] }],
      },
    })
    const user = userEvent.setup()
    renderAt('/policy/users')
    const users = await screen.findByRole('table', { name: 'Network users' })
    expect(within(users).getByText('alice')).toBeInTheDocument()
    // The group is used: it cannot be deleted.
    const groups = screen.getByRole('table', { name: 'User groups' })
    expect(within(groups).getByRole('button', { name: 'Delete staff' })).toBeDisabled()
    await user.click(screen.getByRole('button', { name: 'Add network user' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('User name'), 'bob')
    await user.type(within(dialog).getByLabelText(/^Password/), 'short')
    const saveBtn = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(saveBtn).toBeDisabled()
    await user.type(within(dialog).getByLabelText(/^Password/), '-but-long-now')
    await user.click(within(dialog).getByRole('checkbox', { name: 'staff' }))
    await user.click(within(dialog).getByRole('checkbox', { name: 'PPPoE' }))
    await user.click(saveBtn)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/identity/users/-',
        value: { name: 'bob', password: 'secret://nu-bob', groups: ['staff'], services: ['pppoe'] },
      },
    ])
  })

  it('adds a device object by MAC address', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('button', { name: 'Add address' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'kids-tablet')
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'mac')
    expect(within(dialog).getByText(/does not authenticate it/)).toBeInTheDocument()
    await user.type(within(dialog).getByLabelText(/^Values/), '3c:22:fb:12:34:56')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/policy/address_objects/-',
        value: { name: 'kids-tablet', type: 'mac', values: ['3c:22:fb:12:34:56'] },
      },
    ])
  })

  it('adds the abuse.ch botnet C2 feed on the Threat feeds tab', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('tab', { name: 'Threat feeds' }))
    await user.click(await screen.findByRole('button', { name: 'Add threat feed' }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByLabelText('Name')).toHaveValue('feodo')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/security',
        value: {
          feeds: [
            {
              name: 'feodo',
              type: 'ip',
              url: 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt',
            },
          ],
        },
      },
    ])
  })

  it('adds a domain feed and blocks it through an application group (ADR-0148)', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('tab', { name: 'Threat feeds' }))
    await user.click(await screen.findByRole('button', { name: 'Add threat feed' }))
    const dialog = screen.getByRole('dialog')
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'domain')
    const saveBtn = within(dialog).getByRole('button', { name: 'Save to candidate' })
    await user.type(within(dialog).getByLabelText('Name'), 'Malware')
    expect(saveBtn).toBeDisabled() // lower case only
    await user.clear(within(dialog).getByLabelText('Name'))
    await user.type(within(dialog).getByLabelText('Name'), 'malware')
    expect(saveBtn).toBeEnabled() // without a URL: from Gencore's signed updates
    await user.type(within(dialog).getByLabelText('URL'), 'https://lists.example/malware.txt')
    await user.click(saveBtn)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/security',
        value: {
          feeds: [{ name: 'malware', type: 'domain', url: 'https://lists.example/malware.txt' }],
        },
      },
    ])
  })

  it('offers a domain feed as a web category in an application group', async () => {
    const patches = setup(true, true, {
      security: { feeds: [{ name: 'malware', type: 'domain', url: 'https://lists.example/m' }] },
    })
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('tab', { name: 'Applications' }))
    await user.click(await screen.findByRole('button', { name: 'Add application group' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'threats')
    await user.click(
      await within(dialog).findByRole('checkbox', { name: /domain threat feed malware/ }),
    )
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/policy/app_objects',
        value: [{ name: 'threats', web_categories: ['feed-malware'] }],
      },
    ])
  })

  it('asks for a threat feed before a feed object', async () => {
    setup()
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('button', { name: 'Add address' }))
    const dialog = screen.getByRole('dialog')
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'feed')
    expect(within(dialog).getByText(/No IP feed is configured yet/)).toBeInTheDocument()
  })

  it('adds a weekly schedule on the Schedules tab', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('tab', { name: 'Schedules' }))
    await user.click(await screen.findByRole('button', { name: 'Add schedule' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'night')
    // Weekdays are preselected; keep only Friday, and wrap midnight.
    for (const d of ['Mon', 'Tue', 'Wed', 'Thu']) await user.click(within(dialog).getByLabelText(d))
    await user.clear(within(dialog).getByLabelText('From'))
    await user.type(within(dialog).getByLabelText('From'), '22:00')
    await user.clear(within(dialog).getByLabelText(/^Until/))
    await user.type(within(dialog).getByLabelText(/^Until/), '06')
    expect(within(dialog).getByRole('button', { name: 'Save to candidate' })).toBeDisabled()
    await user.type(within(dialog).getByLabelText(/^Until/), ':00')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/policy/schedules',
        value: [{ name: 'night', recurring: { days: ['fri'], start: '22:00', end: '06:00' } }],
      },
    ])
  })

  it('adds a bandwidth profile and shows what the limits dropped', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/objects')
    await user.click(await screen.findByRole('tab', { name: 'Bandwidth' }))
    expect(await screen.findByText('↓ 1,234 ↑ 4 packets; 3 budgets')).toBeInTheDocument()
    // Referenced by a rule: not deletable.
    expect(screen.getByRole('button', { name: 'Delete guests' })).toBeDisabled()
    await user.click(screen.getByRole('button', { name: 'Add bandwidth profile' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'video')
    expect(within(dialog).getByRole('button', { name: 'Save to candidate' })).toBeDisabled()
    await user.type(within(dialog).getByLabelText('Download limit (Mbit/s)'), '2.5')
    await user.selectOptions(within(dialog).getByLabelText('Applies to'), 'client')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/policy/bandwidth_profiles/-',
        value: { name: 'video', download_kbps: 2500, per: 'client' },
      },
    ])
  })

  it('adds an inline IPS profile, creating the security section', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/profiles')
    expect(await screen.findByText(/No IPS profiles/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add IPS profile' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'protect')
    await user.selectOptions(within(dialog).getByLabelText('Mode'), 'ips')
    expect(within(dialog).getByText(/needs the gsteer data-plane plugin/)).toBeInTheDocument()
    const sids = within(dialog).getByLabelText('Suppressed SIDs')
    await user.type(sids, '2210044, nope')
    const saveBtn = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(saveBtn).toBeDisabled()
    await user.clear(sids)
    await user.type(sids, '2210044, 2013028, 2210044')
    await user.type(within(dialog).getByLabelText('Drop rules (SIDs)'), '2010935')
    // Flow bypass (ADR-0090): a bad size blocks saving.
    const mb = within(dialog).getByLabelText('Stop inspecting a connection after (MiB)')
    await user.type(mb, '200000')
    expect(saveBtn).toBeDisabled()
    await user.clear(mb)
    await user.type(mb, '50')
    await user.type(
      within(dialog).getByLabelText('Do not inspect these applications'),
      'YouTube, cat:Streaming',
    )
    await user.click(saveBtn)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/security',
        value: {
          ips_profiles: [
            {
              name: 'protect',
              mode: 'ips',
              suppress: [2210044, 2013028],
              drop_sids: [2010935],
              bypass_after_mb: 50,
              bypass_apps: ['YouTube', 'cat:Streaming'],
            },
          ],
        },
      },
    ])
  })

  it('adds the ET Open rule feed', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/profiles')
    await user.click(await screen.findByRole('button', { name: 'Add rule feed' }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).getByLabelText('Name')).toHaveValue('et-open')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/security',
        value: {
          feeds: [
            {
              name: 'et-open',
              type: 'suricata-rules',
              url: 'https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz',
            },
          ],
        },
      },
    ])
  })

  it('adds a rule feed from Gencore updates, without a URL', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/profiles')
    await user.click(await screen.findByRole('button', { name: 'Add rule feed' }))
    const dialog = screen.getByRole('dialog')
    await user.clear(within(dialog).getByLabelText('URL'))
    expect(within(dialog).queryByLabelText('Refresh interval')).not.toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/security',
        value: { feeds: [{ name: 'et-open', type: 'suricata-rules' }] },
      },
    ])
  })

  it('adds custom rules from a file', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/profiles')
    const box = await screen.findByLabelText(/^Rules/)
    await user.type(box, '# ours')
    const rule = 'alert tcp any any -> any 4444 (msg:"LOCAL x"; sid:1000001; rev:1;)\n'
    await user.upload(
      screen.getByLabelText('Add from file…'),
      new File([rule], 'local.rules', { type: 'text/plain' }),
    )
    await waitFor(() => expect(box).toHaveValue('# ours\n' + rule))
    await user.click(
      within(box.closest('.gc-card')!).getByRole('button', { name: 'Save to candidate' }),
    )
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'add', path: '/security', value: { custom_rules: '# ours\n' + rule } },
    ])
  })

  it('adds an on-alert capture profile and sets the disk share', async () => {
    const patches = setup(true, true, { security: { ips_profiles: [{ name: 'p', mode: 'ips' }] } })
    const user = userEvent.setup()
    renderAt('/policy/profiles')
    expect(await screen.findByText(/No capture profiles/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add capture profile' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'bad.name')
    const saveBtn = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(saveBtn).toBeDisabled()
    await user.clear(within(dialog).getByLabelText('Name'))
    await user.type(within(dialog).getByLabelText('Name'), 'forensics')
    await user.click(within(dialog).getByLabelText(/Only when an IDS alert/))
    await user.type(within(dialog).getByLabelText('Bytes per packet'), '32')
    expect(saveBtn).toBeDisabled()
    await user.clear(within(dialog).getByLabelText('Bytes per packet'))
    await user.type(within(dialog).getByLabelText('Bytes per packet'), '256')
    await user.type(within(dialog).getByLabelText('Most MB a day'), '500')
    await user.click(saveBtn)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/security/capture_profiles',
        value: [{ name: 'forensics', on_alert_only: true, snaplen: 256, max_mb_per_day: 500 }],
      },
    ])
    await user.type(screen.getByLabelText('Disk share for captures (%)'), '90')
    expect(screen.getByText('Between 1 and 80')).toBeInTheDocument()
    await user.clear(screen.getByLabelText('Disk share for captures (%)'))
    await user.type(screen.getByLabelText('Disk share for captures (%)'), '30')
    const form = screen.getByLabelText('Disk share for captures (%)').closest('.gc-form')
    await user.click(within(form as HTMLElement).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(2))
    expect(patches[1]).toEqual([{ op: 'add', path: '/security/capture_disk_percent', value: 30 }])
  })

  it('turns on capture encryption and shows how the key is kept', async () => {
    const patches = setup(true, true, { security: { capture_disk_percent: 20 } })
    const user = userEvent.setup()
    renderAt('/policy/profiles')
    const box = await screen.findByLabelText(/Encrypt captures at rest/)
    expect(box).not.toBeChecked()
    expect(await screen.findByText('Key in a file')).toBeInTheDocument()
    expect(screen.getByTestId('key-protection')).toHaveTextContent('/dev/tpmrm0 is absent')
    const form = box.closest('.gc-form') as HTMLElement
    const save = within(form).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled()
    await user.click(box)
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([{ op: 'add', path: '/security/capture_encrypt', value: true }])
  })

  it('sets fail-closed for inline inspection', async () => {
    const patches = setup(true, true, { security: { ips_profiles: [{ name: 'p', mode: 'ips' }] } })
    const user = userEvent.setup()
    renderAt('/policy/profiles')
    await user.click(await screen.findByLabelText(/Block inline-inspected traffic/))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([{ op: 'add', path: '/security/ips_fail_closed', value: true }])
  })

  it('sets alert-driven blocking on a profile and block exceptions', async () => {
    const patches = setup(true, true, {
      security: { ips_profiles: [{ name: 'watch', mode: 'ids' }] },
    })
    const user = userEvent.setup()
    renderAt('/policy/profiles')
    await user.click(await screen.findByRole('button', { name: 'Edit watch' }))
    const dialog = screen.getByRole('dialog')
    expect(within(dialog).queryByLabelText('Also block an address')).not.toBeInTheDocument()
    await user.selectOptions(within(dialog).getByLabelText('Block on alerts'), '2')
    await user.selectOptions(within(dialog).getByLabelText('Also block an address'), 'source')
    const minutes = within(dialog).getByLabelText('Address blocked for (minutes)')
    await user.clear(minutes)
    await user.type(minutes, '0')
    const saveBtn = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(saveBtn).toBeDisabled()
    await user.clear(minutes)
    await user.type(minutes, '120')
    await user.click(saveBtn)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0][1]).toEqual({
      op: 'replace',
      path: '/security/ips_profiles/0',
      value: {
        name: 'watch',
        mode: 'ids',
        block: { on_severity: 2, address: 'source', address_minutes: 120 },
      },
    })
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())
    const never = screen.getByLabelText('Never block')
    await user.type(never, '10.0.0.0/8, bad')
    const saveExc = within(never.closest('.gc-form') as HTMLElement).getByRole('button', {
      name: 'Save to candidate',
    })
    expect(saveExc).toBeDisabled()
    await user.clear(never)
    await user.type(never, '10.0.0.0/8, 192.0.2.10')
    await user.click(saveExc)
    await waitFor(() => expect(patches).toHaveLength(2))
    expect(patches[1]).toEqual([
      { op: 'add', path: '/security/block_exceptions', value: ['10.0.0.0/8', '192.0.2.10'] },
    ])
  })

  it('lists suppressed signatures and removes one', async () => {
    const patches = setup(true, true, {
      security: {
        suppressions: [
          { sid: 2100498 },
          { sid: 2013028, track: 'by_src', ips: ['10.20.10.9'], note: 'build server' },
        ],
      },
    })
    const user = userEvent.setup()
    renderAt('/policy/profiles')
    const table = await screen.findByRole('table', { name: 'Suppressed signatures' })
    expect(within(table).getByText('Everywhere')).toBeInTheDocument()
    expect(within(table).getByText('10.20.10.9')).toBeInTheDocument()
    expect(within(table).getByText('build server')).toBeInTheDocument()
    await user.click(within(table).getByRole('button', { name: 'Remove suppression of 2013028' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([{ op: 'remove', path: '/security/suppressions/1' }])
  })

  it('sets the ARP-spoofing and loop alerts', async () => {
    const patches = setup(true, true, { security: { l2_guard: { storm_pps: 5000 } } })
    const user = userEvent.setup()
    renderAt('/policy/profiles')
    const storm = await screen.findByLabelText('Broadcast storm (packets per second on one port)')
    expect(storm).toHaveValue('5000')
    const form = storm.closest('.gc-form') as HTMLElement
    const save = within(form).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled()
    await user.clear(storm)
    await user.type(storm, '50')
    expect(within(form).getByText('100 to 10,000,000')).toBeInTheDocument()
    await user.clear(storm)
    await user.type(within(form).getByLabelText('Protected addresses'), '192.168.1.10, nope')
    expect(save).toBeDisabled()
    await user.clear(within(form).getByLabelText('Protected addresses'))
    await user.type(within(form).getByLabelText('Protected addresses'), '192.168.1.10')
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'replace', path: '/security/l2_guard', value: { protected: ['192.168.1.10'] } },
    ])
    await user.click(within(form).getByLabelText('Raise ARP-spoofing and loop alerts'))
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(2))
    expect(patches[1]).toEqual([
      {
        op: 'replace',
        path: '/security/l2_guard',
        value: { disabled: true, protected: ['192.168.1.10'] },
      },
    ])
  })

  it('lists IPS profiles and keeps a referenced one from deletion', async () => {
    const used = {
      ...policy,
      rules: [{ ...policy.rules[0], ips_profile: 'detect' }, policy.rules[1]],
    }
    setup(true, true, {
      policy: used,
      security: {
        ips_profiles: [
          { name: 'detect', mode: 'ids' },
          { name: 'spare', mode: 'ips' },
        ],
      },
    })
    renderAt('/policy/profiles')
    const row = await screen.findByRole('row', { name: /detect/ })
    expect(within(row).getByText('Detect')).toBeInTheDocument()
    expect(within(row).getByRole('button', { name: 'Delete detect' })).toBeDisabled()
    const spare = screen.getByRole('row', { name: /spare/ })
    expect(within(spare).getByText('Prevent')).toBeInTheDocument()
    expect(within(spare).getByRole('button', { name: 'Delete spare' })).toBeEnabled()
  })

  it('adds a queue for every client of a zone', async () => {
    const patches = setup()
    const user = userEvent.setup()
    renderAt('/policy/queues')
    expect(await screen.findByText(/No queues/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add queue' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'everyone')
    const saveBtn = within(dialog).getByRole('button', { name: 'Save to candidate' })
    await user.type(within(dialog).getByLabelText('Download limit (Mbit/s)'), '10')
    expect(saveBtn).toBeDisabled() // no zone yet
    await user.click(within(dialog).getByLabelText('lan'))
    await user.type(within(dialog).getByLabelText('Upload limit (Mbit/s)'), '2.5')
    await user.click(saveBtn)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/policy/queues',
        value: [
          {
            name: 'everyone',
            enabled: true,
            addresses: ['any'],
            zones: ['lan'],
            download_kbps: 10000,
            upload_kbps: 2500,
          },
        ],
      },
    ])
  })

  it('lists queues with their clients now and edits one for users', async () => {
    const patches = setup(true, true, {
      policy: {
        ...policy,
        queues: [
          {
            name: 'everyone',
            enabled: true,
            addresses: ['any'],
            zones: ['lan'],
            download_kbps: 10000,
          },
          { name: 'spare', enabled: false, addresses: ['unused'], upload_kbps: 500, per: 'shared' },
        ],
      },
    })
    const user = userEvent.setup()
    renderAt('/policy/queues')
    const row = await screen.findByRole('row', { name: /everyone/ })
    expect(within(row).getByText('Every client in lan')).toBeInTheDocument()
    expect(within(row).getByText('10 Mbit/s')).toBeInTheDocument()
    expect(await within(row).findByText(/^1: ↓ 9/)).toBeInTheDocument()
    const spare = screen.getByRole('row', { name: /spare/ })
    expect(within(spare).getByText('Off')).toBeInTheDocument()
    expect(within(spare).getByText('Shared by everything it covers')).toBeInTheDocument()
    await user.click(within(row).getByRole('button', { name: 'Clients' }))
    const clients = await screen.findByRole('table', { name: 'Clients in queue everyone' })
    expect(within(clients).getByRole('link', { name: '10.20.0.7' })).toHaveAttribute(
      'href',
      '/clients/10.20.0.7',
    )
    expect(within(clients).queryByText('10.20.0.8')).not.toBeInTheDocument()

    await user.click(within(spare).getByRole('button', { name: 'Edit spare' }))
    const dialog = screen.getByRole('dialog')
    await user.click(within(dialog).getByLabelText('unused'))
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled() // no address and no user
    await user.type(within(dialog).getByLabelText('Users or groups'), 'alice, staff')
    await user.click(within(dialog).getByLabelText('Enabled'))
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      { op: 'test', path: '/policy/queues/1/name', value: 'spare' },
      {
        op: 'replace',
        path: '/policy/queues/1',
        value: {
          name: 'spare',
          enabled: true,
          users: ['alice', 'staff'],
          upload_kbps: 500,
          per: 'shared',
        },
      },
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

  it('adds a CGNAT rule with its block size and looks up a public port', async () => {
    const cgPolicy = {
      ...policy,
      address_objects: [
        ...policy.address_objects,
        { name: 'subs', type: 'prefix', values: ['100.64.0.0/22'] },
        { name: 'cgn-pool', type: 'prefix', values: ['198.51.100.0/26'] },
        { name: 'big-pool', type: 'prefix', values: ['198.51.96.0/21'] },
      ],
      nat_rules: [
        {
          id: RULE_A,
          name: 'existing cgn',
          enabled: true,
          type: 'cgnat',
          match: { from_zone: 'lan', to_zone: 'wan', src: 'subs' },
          translate: { pool: 'cgn-pool' },
        },
      ],
    }
    const patches = setup(true, true, { policy: cgPolicy })
    const user = userEvent.setup()
    renderAt('/policy/nat')
    // The lookup card: a public endpoint names its subscriber; an unowned port none.
    const query = await screen.findByLabelText('Public address:port or subscriber address')
    expect(await screen.findByText(/100.64.0.0\/22 → 198.51.100.0\/26/)).toBeInTheDocument()
    await user.type(query, '198.51.100.0:5100')
    await user.click(screen.getByRole('button', { name: 'Look up' }))
    expect(
      await screen.findByText('Subscriber 100.64.0.1 → 198.51.100.0 ports 5056–9087 (rule cgn)'),
    ).toBeInTheDocument()
    await user.clear(query)
    await user.type(query, '198.51.100.0:80')
    await user.click(screen.getByRole('button', { name: 'Look up' }))
    expect(await screen.findByText('No CGNAT subscriber matches.')).toBeInTheDocument()
    await user.clear(query)
    await user.type(query, 'nope')
    await user.click(screen.getByRole('button', { name: 'Look up' }))
    expect(screen.getByText('Enter an IPv4 address, or address:port.')).toBeInTheDocument()

    await user.click(screen.getByRole('button', { name: 'Add NAT rule' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'cgn2')
    await user.selectOptions(within(dialog).getByLabelText('Type'), 'cgnat')
    await user.selectOptions(within(dialog).getByLabelText('From zone'), 'lan')
    await user.selectOptions(within(dialog).getByLabelText('To zone'), 'wan')
    await user.selectOptions(within(dialog).getByLabelText('Subscribers'), 'subs')
    // Only single-prefix objects are offered; a /21 pool for a /22 is more than det44 can use.
    await user.selectOptions(within(dialog).getByLabelText('Outside pool'), 'big-pool')
    expect(
      within(dialog).getByText(/more addresses than there are subscribers/),
    ).toBeInTheDocument()
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled()
    await user.selectOptions(within(dialog).getByLabelText('Outside pool'), 'cgn-pool')
    expect(
      within(dialog).getByText(/16 subscribers per address, 4032 ports each/),
    ).toBeInTheDocument()
    await user.type(within(dialog).getByLabelText(/Ports per subscriber/), '2016')
    expect(
      within(dialog).getByText('These prefixes give 4032 ports per subscriber.'),
    ).toBeInTheDocument()
    expect(save).toBeDisabled()
    await user.clear(within(dialog).getByLabelText(/Ports per subscriber/))
    await user.type(within(dialog).getByLabelText(/Ports per subscriber/), '4032')
    await user.type(within(dialog).getByLabelText(/Sessions per subscriber/), '300')
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(1))
    const [op] = patches[0] as Array<{ op: string; path: string; value: unknown }>
    expect(op.path).toBe('/policy/nat_rules/-')
    expect(op.value).toEqual({
      id: expect.stringMatching(UUID),
      name: 'cgn2',
      enabled: true,
      type: 'cgnat',
      match: { from_zone: 'lan', to_zone: 'wan', src: 'subs' },
      translate: { pool: 'cgn-pool' },
      cgnat: { ports_per_subscriber: 4032, session_limit: 300 },
    })

    // NAT64 translates its whole client zone: no source or service, and the destination is the
    // NAT64 prefix, the well-known one by default.
    await user.click(screen.getByRole('button', { name: 'Add NAT rule' }))
    const d64 = screen.getByRole('dialog')
    await user.type(within(d64).getByLabelText('Name'), 'v6 clients')
    await user.selectOptions(within(d64).getByLabelText('Type'), 'nat64')
    expect(within(d64).getByText(/IPv4-embedded addresses in the NAT64 prefix/)).toBeInTheDocument()
    expect(within(d64).queryByRole('combobox', { name: 'Source' })).not.toBeInTheDocument()
    expect(within(d64).queryByRole('combobox', { name: 'Services' })).not.toBeInTheDocument()
    expect(within(d64).getByRole('combobox', { name: 'NAT64 prefix' })).toHaveDisplayValue(
      '64:ff9b::/96 (well-known prefix)',
    )
    await user.selectOptions(within(d64).getByLabelText('From zone'), 'lan')
    await user.selectOptions(within(d64).getByLabelText('To zone'), 'wan')
    await user.selectOptions(within(d64).getByLabelText('Pool'), 'cgn-pool')
    await user.click(within(d64).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(2))
    const [op64] = patches[1] as Array<{ op: string; path: string; value: unknown }>
    expect(op64.value).toEqual({
      id: expect.stringMatching(UUID),
      name: 'v6 clients',
      enabled: true,
      type: 'nat64',
      match: { from_zone: 'lan', to_zone: 'wan' },
      translate: { pool: 'cgn-pool' },
    })
  })

  it('shows data-plane hits per rule and the default action', async () => {
    setup()
    renderAt('/policy')
    expect(await screen.findByRole('columnheader', { name: 'Hits' })).toBeInTheDocument()
    const row = screen.getByRole('row', { name: /lan to internet/ })
    expect(within(row).getByText('42')).toBeInTheDocument()
    expect(within(row).getByText('3 flows blocked by app')).toBeInTheDocument()
    expect(
      within(screen.getByRole('row', { name: /block rest/ })).getByText('0'),
    ).toBeInTheDocument()
    expect(screen.getByText(/Default action: 7/)).toBeInTheDocument()
    // Hit history (FW-05): the 30 days' connections and last hit; a rule not hit is marked.
    expect(await screen.findByRole('columnheader', { name: '30 days' })).toBeInTheDocument()
    expect(within(row).getByText('1,200')).toBeInTheDocument()
    expect(within(row).getByText(/^last /)).toBeInTheDocument()
    expect(
      within(screen.getByRole('row', { name: /block rest/ })).getByText('not hit'),
    ).toBeInTheDocument()
  })

  it('hides the hits column when the data plane is off', async () => {
    setup(true, false)
    renderAt('/policy')
    expect(await screen.findByRole('row', { name: /lan to internet/ })).toBeInTheDocument()
    expect(screen.queryByRole('columnheader', { name: 'Hits' })).not.toBeInTheDocument()
    expect(screen.queryByRole('columnheader', { name: '30 days' })).not.toBeInTheDocument()
  })

  it('lists live connections and closes one after confirmation', async () => {
    const { closed } = setup()
    const user = userEvent.setup()
    renderAt('/policy/connections')
    expect(await screen.findByText('10.20.0.5:51000')).toBeInTheDocument()
    expect(screen.getByText('port forward')).toBeInTheDocument()
    expect(screen.getByText('Only connections through NAT.')).toBeInTheDocument()
    await user.type(screen.getByLabelText('Search'), '40000')
    expect(screen.queryByText('10.20.0.5:51000')).not.toBeInTheDocument()
    await user.clear(screen.getByLabelText('Search'))
    await user.click(
      screen.getByRole('button', { name: 'Close connection 10.20.0.5:51000 → 198.51.100.10:443' }),
    )
    const dialog = screen.getByRole('dialog')
    await user.click(within(dialog).getByRole('button', { name: 'Close connection' }))
    await waitFor(() => expect(closed).toHaveLength(1))
    expect(closed[0]).toEqual({ proto: 6, inside: '10.20.0.5:51000', remote: '198.51.100.10:443' })
    await waitFor(() => expect(screen.queryByRole('dialog')).not.toBeInTheDocument())

    // A connection without NAT, listed by the session firewall v2 (FW-05): its rule and zones,
    // closed by its session.
    expect(screen.getByText('admin ssh')).toBeInTheDocument()
    expect(screen.getByText('lan → dmz')).toBeInTheDocument()
    await user.click(
      screen.getByRole('button', {
        name: 'Close connection [2001:db8::5]:40000 → [2001:db8:1::9]:22',
      }),
    )
    const dialog2 = screen.getByRole('dialog')
    expect(within(dialog2).getByText(/session firewall forgets it/)).toBeInTheDocument()
    await user.click(within(dialog2).getByRole('button', { name: 'Close connection' }))
    await waitFor(() => expect(closed).toHaveLength(2))
    expect(closed[1]).toEqual({
      proto: 6,
      inside: '[2001:db8::5]:40000',
      remote: '[2001:db8:1::9]:22',
      session: '12:ff',
    })
  })
})

describe('Policy routes', () => {
  const withLinks = {
    network: {
      ...network,
      multi_wan: {
        links: [
          { name: 'fiber', interface: 'wan0', gateway: '203.0.113.1' },
          { name: 'lte', interface: 'dmz0', gateway: '198.51.100.254', tier: 2 },
        ],
      },
    },
  }

  it('asks for links first', async () => {
    setup()
    renderAt('/policy/wan-routes')
    expect(await screen.findByText(/Add the links first/)).toBeInTheDocument()
    expect(screen.queryByRole('button', { name: 'Add policy route' })).not.toBeInTheDocument()
  })

  it('sends a network by a link, without fallback', async () => {
    const patches = setup(true, true, withLinks)
    const user = userEvent.setup()
    renderAt('/policy/wan-routes')
    await user.click(await screen.findByRole('button', { name: 'Add policy route' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'lan web by lte')
    await user.click(
      within(within(dialog).getByRole('group', { name: 'Source' })).getByLabelText('lan-net'),
    )
    await user.click(within(dialog).getByLabelText('https'))
    await user.selectOptions(within(dialog).getByLabelText('Link'), 'lte')
    await user.selectOptions(within(dialog).getByLabelText('While the link is down'), 'none')
    await user.click(within(dialog).getByRole('button', { name: 'Save to candidate' }))
    await waitFor(() => expect(patches).toHaveLength(1))
    const [op] = patches[0] as Array<{
      op: string
      path: string
      value: Array<Record<string, unknown>>
    }>
    expect(op.op).toBe('add')
    expect(op.path).toBe('/policy/wan_rules')
    expect(op.value[0]).toMatchObject({
      name: 'lan web by lte',
      enabled: true,
      src: ['lan-net'],
      services: ['https'],
      link: 'lte',
      fallback: 'none',
    })
    expect(op.value[0].id).toMatch(/^[0-9a-f-]{36}$/)
  })
})
