import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi, problem } from '../test/mockApi'
import { CentralApp } from './App'
import { CentralAuthProvider } from './auth'
import { auditExportUrl } from './api'
import type { Device, Me } from './api'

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

const admin: Me = {
  kind: 'user',
  id: 'u1',
  name: 'root',
  role: 'admin',
  bindings: [{ role: 'admin', group_id: null }],
  mfa_enabled: true,
  restricted: false,
}
const groups = [{ id: 'g1', name: 'emea', description: '', devices: 1 }]
const tpl = {
  id: 't1',
  name: 'branch',
  description: '',
  document: { schema_version: 1 },
  defaults: { tz: 'UTC' },
  revision: 3,
  updated_by: 'root',
  updated_at: '2026-11-16T10:00:00Z',
}
const device: Device = {
  id: 'd1',
  name: 'lhr-fw-1',
  serial: '',
  group_id: 'g1',
  labels: {},
  status: 'active',
  agent_version: '1',
  running_version: 1,
  last_seen: new Date().toISOString(),
  hostname: '',
  awaiting_approval: false,
  cert_not_after: null,
  health: { healthy: true },
  config: { desired_version: 0, applied_version: 0, status: 'none', drift: false },
}

/** Text fields typed character by character interpret braces; paste-like changes avoid that. */
const setText = (el: HTMLElement, value: string) => fireEvent.change(el, { target: { value } })

describe('Central configuration objects', () => {
  it('edits a template, refuses invalid JSON and saves the parsed document', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/templates': () => json([tpl]),
      'GET /api/v1/policy-packages': () => json([]),
      'PUT /api/v1/templates/t1': ({ body }) => json({ ...tpl, ...(body as object), revision: 4 }),
    })
    const user = userEvent.setup()
    renderAt('/config')
    await user.click(await screen.findByRole('button', { name: 'Edit' }))
    const dialog = await screen.findByRole('dialog')
    const doc = within(dialog).getByLabelText('Appliance configuration (JSON)')
    expect((doc as HTMLTextAreaElement).value).toContain('"schema_version": 1')
    setText(doc, '{ broken')
    expect(within(dialog).getByRole('button', { name: 'Save' })).toBeDisabled()
    setText(doc, '{"schema_version": 1, "system": {"hostname": "${device.name}"}}')
    setText(within(dialog).getByLabelText('Variable defaults (JSON)'), '{"tz": "Asia/Karachi"}')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    const put = calls.find((c) => c.method === 'PUT')!
    expect(put.body).toMatchObject({
      name: 'branch',
      document: { system: { hostname: '${device.name}' } },
      defaults: { tz: 'Asia/Karachi' },
    })
  })
})

describe('Central object libraries (ADR-0161)', () => {
  it('lists libraries and lets a package use one', async () => {
    const lib = {
      id: 'l1',
      name: 'corp-objects',
      description: '',
      document: { address_objects: [] },
      revision: 2,
      updated_by: 'op',
      updated_at: '2026-12-27T10:00:00Z',
      created_at: '2026-12-27T10:00:00Z',
    }
    const pkg = { ...lib, id: 'p1', name: 'branch', document: { schema_version: 1 }, libraries: [] }
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/templates': () => json([]),
      'GET /api/v1/policy-packages': () => json([pkg]),
      'GET /api/v1/object-libraries': () => json([lib]),
      'PUT /api/v1/policy-packages/p1': ({ body }) => json({ ...pkg, ...(body as object) }),
    })
    const user = userEvent.setup()
    renderAt('/config')
    await user.click(await screen.findByRole('tab', { name: 'Object libraries' }))
    const table = await screen.findByRole('table', { name: 'Object libraries' })
    expect(within(table).getByText('corp-objects')).toBeInTheDocument()
    await user.click(screen.getByRole('tab', { name: 'Policy packages' }))
    await user.click(await screen.findByRole('button', { name: 'Edit' }))
    const dialog = await screen.findByRole('dialog')
    await user.click(await within(dialog).findByLabelText('corp-objects'))
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true))
    expect(calls.find((c) => c.method === 'PUT')!.body).toMatchObject({ libraries: ['l1'] })
  })
})

describe('Central secrets', () => {
  it('lists secrets without values, creates one and replaces a value', async () => {
    const sec = {
      name: 'vpn-hq-psk',
      description: 'HQ tunnel',
      version: 2,
      updated_at: '2026-12-20T10:00:00Z',
      updated_by: 'root',
      devices: 3,
    }
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/templates': () => json([]),
      'GET /api/v1/policy-packages': () => json([]),
      'GET /api/v1/secrets': () => json([sec]),
      'PUT /api/v1/secrets/vpn-hq-psk': ({ body }) =>
        json({ ...sec, ...(body as object), version: 3 }),
      'PUT /api/v1/secrets/radius-key': () => json({ ...sec, name: 'radius-key', devices: 0 }),
    })
    const user = userEvent.setup()
    renderAt('/config')
    await user.click(await screen.findByRole('tab', { name: 'Secrets' }))
    const table = await screen.findByRole('table', { name: 'Secrets' })
    expect(within(table).getByText('secret://vpn-hq-psk')).toBeInTheDocument()
    // In use by devices: cannot be deleted.
    expect(within(table).getByRole('button', { name: 'Delete secret vpn-hq-psk' })).toBeDisabled()

    await user.click(within(table).getByRole('button', { name: 'Replace value' }))
    let dialog = await screen.findByRole('dialog', { name: 'Replace the value of vpn-hq-psk' })
    expect(within(dialog).getByText(/3 devices use it/)).toBeInTheDocument()
    await user.type(within(dialog).getByLabelText('Value'), 'n3w-Key')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(calls.filter((c) => c.method === 'PUT')).toHaveLength(1))
    expect(calls.find((c) => c.method === 'PUT')!.body).toEqual({
      value: 'n3w-Key',
      description: 'HQ tunnel',
    })

    await user.click(screen.getByRole('button', { name: 'New secret' }))
    dialog = await screen.findByRole('dialog', { name: 'New secret' })
    await user.type(within(dialog).getByLabelText('Name'), 'bad name')
    expect(within(dialog).getByRole('button', { name: 'Save' })).toBeDisabled()
    await user.clear(within(dialog).getByLabelText('Name'))
    await user.type(within(dialog).getByLabelText('Name'), 'radius-key')
    await user.type(within(dialog).getByLabelText('Value'), 'k')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() =>
      expect(calls.some((c) => c.method === 'PUT' && c.path.endsWith('/radius-key'))).toBe(true),
    )
  })
})

describe('Central sign-out', () => {
  it('continues to the identity provider after a SAML sign-in', async () => {
    const assign = vi.fn()
    vi.stubGlobal('location', { ...window.location, assign })
    mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/devices': () => json([]),
      'GET /api/v1/groups': () => json(groups),
      'POST /api/v1/auth/logout': () =>
        json({ redirect: 'https://idp.example.com/slo?SAMLRequest=x&Signature=y' }),
    })
    const user = userEvent.setup()
    renderAt('/devices')
    await user.click(await screen.findByRole('button', { name: 'Log out' }))
    await waitFor(() =>
      expect(assign).toHaveBeenCalledWith('https://idp.example.com/slo?SAMLRequest=x&Signature=y'),
    )
  })
})

describe('Central sign-in providers', () => {
  it('lists providers, flags an expiring certificate and saves an OIDC provider with a mapping', async () => {
    const soon = new Date(Date.now() + 10 * 86_400_000).toISOString()
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/groups': () => json(groups),
      'GET /api/v1/oidc-providers': () =>
        json([
          {
            id: 'o1',
            name: 'Keycloak',
            issuer: 'https://kc.example.com/realms/corp',
            client_id: 'central',
            has_client_secret: true,
            scopes: ['openid', 'profile'],
            username_claim: 'preferred_username',
            groups_claim: 'groups',
            mappings: [],
            trust_idp_mfa: false,
            enabled: true,
            created_at: '2026-12-01T00:00:00Z',
            redirect_uri: 'https://central.example.com/api/v1/auth/oidc/callback',
          },
        ]),
      'GET /api/v1/saml-providers': () =>
        json([
          {
            id: 's1',
            name: 'ADFS',
            metadata_xml: '<EntityDescriptor/>',
            entity_id: 'http://adfs.example.com/adfs/services/trust',
            username_attribute: '',
            email_attribute: 'email',
            display_name_attribute: 'displayName',
            groups_attribute: 'groups',
            mappings: [],
            trust_idp_mfa: false,
            enabled: false,
            created_at: '2026-12-01T00:00:00Z',
            sso_url: 'https://adfs.example.com/adfs/ls/',
            certificates: [
              { subject: 'CN=ADFS Signing', not_after: soon, sha256: 'ab'.repeat(32) },
            ],
            sp_entity_id: 'https://central.example.com/saml/metadata',
            acs_url: 'https://central.example.com/saml/acs',
          },
        ]),
      'PUT /api/v1/oidc-providers/o1': ({ body }) => json(body),
    })
    const user = userEvent.setup()
    renderAt('/sign-in')
    const saml = await screen.findByRole('table', { name: 'SAML 2.0' })
    expect(await within(saml).findByText(/^expires /)).toHaveClass('gc-badge--warning')
    expect(within(saml).getByText('Disabled')).toBeInTheDocument()

    const oidc = await screen.findByRole('table', { name: 'OpenID Connect' })
    await user.click(within(oidc).getByRole('button', { name: 'Edit' }))
    const dialog = await screen.findByRole('dialog', { name: 'Edit Keycloak' })
    expect(within(dialog).getByLabelText('Redirect URI to register at the IdP')).toHaveValue(
      'https://central.example.com/api/v1/auth/oidc/callback',
    )
    await user.click(within(dialog).getByRole('button', { name: 'Add mapping' }))
    expect(within(dialog).getByRole('button', { name: 'Save' })).toBeDisabled()
    await user.type(within(dialog).getByLabelText('IdP group'), 'fw-admins')
    await user.selectOptions(within(dialog).getByLabelText('Role'), 'admin')
    await user.selectOptions(within(dialog).getByLabelText('Scope'), 'g1')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'PUT')).toBe(true))
    const body = calls.find((c) => c.method === 'PUT')!.body as Record<string, unknown>
    expect(body).toMatchObject({
      name: 'Keycloak',
      client_id: 'central',
      scopes: ['openid', 'profile'],
      mappings: [{ claim: 'fw-admins', role: 'admin', group_id: 'g1' }],
    })
    // The stored client secret is kept: no client_secret field is sent.
    expect(body).not.toHaveProperty('client_secret')
  })
})

describe('Central assignment and group deploy', () => {
  it('saves a device assignment with variables and an override patch', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/devices/d1': () => json(device),
      'GET /api/v1/devices/d1/config/versions': () => json([]),
      'GET /api/v1/devices/d1/config': () =>
        json({ template_id: null, package_id: null, variables: {}, overrides: {} }),
      'PUT /api/v1/devices/d1/config': ({ body }) => json(body),
      'GET /api/v1/templates': () => json([tpl]),
      'GET /api/v1/policy-packages': () => json([]),
    })
    const user = userEvent.setup()
    renderAt('/devices/d1')
    const tplSelect = await screen.findByLabelText('Template')
    expect(within(tplSelect).getByRole('option', { name: 'From the group' })).toBeInTheDocument()
    await within(tplSelect).findByRole('option', { name: 'branch' })
    await user.selectOptions(tplSelect, 't1')
    setText(screen.getByLabelText('Variables (JSON)'), '{"site": "lhr"}')
    setText(screen.getByLabelText('Override patch (JSON)'), '{"system": {"domain": "lhr.example"}}')
    await user.click(screen.getByRole('button', { name: 'Save assignment' }))
    expect(await screen.findByText('Saved. Deploy to apply it.')).toBeInTheDocument()
    expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({
      template_id: 't1',
      package_id: null,
      variables: { site: 'lhr' },
      overrides: { system: { domain: 'lhr.example' } },
    })
  })

  it('deploys to a group and lists per-device results', async () => {
    mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/groups': () => json(groups),
      'GET /api/v1/devices': () => json([device, { ...device, id: 'd2', name: 'man-fw-1' }]),
      'GET /api/v1/groups/g1/config': () =>
        json({ template_id: 't1', package_id: null, variables: {} }),
      'GET /api/v1/templates': () => json([tpl]),
      'GET /api/v1/policy-packages': () => json([]),
      'POST /api/v1/groups/g1/config/deploy': () =>
        json([
          { device_id: 'd1', name: 'lhr-fw-1', version: { version: 1 } },
          { device_id: 'd2', name: 'man-fw-1', error: 'config.invalid: 1 validation error(s)' },
        ]),
    })
    const user = userEvent.setup()
    renderAt('/groups/g1')
    await user.click(await screen.findByRole('button', { name: 'Deploy to group' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText(/Each of the 2 devices/)).toBeInTheDocument()
    await user.type(within(dialog).getByLabelText('Change message'), 'quarterly')
    await user.click(within(dialog).getByRole('button', { name: 'Deploy' }))
    const results = await screen.findByRole('table', { name: 'Deploy results' })
    expect(within(results).getByText('v1 pending')).toBeInTheDocument()
    expect(within(results).getByText(/validation error/)).toBeInTheDocument()
  })
})

describe('Central users and audit', () => {
  it('creates a group-scoped user', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/users': () => json([]),
      'GET /api/v1/groups': () => json(groups),
      'POST /api/v1/users': ({ body }) =>
        json({ id: 'u2', ...(body as object), bindings: [], source: 'local' }, 201),
    })
    const user = userEvent.setup()
    renderAt('/users')
    await user.click(await screen.findByRole('button', { name: 'New user' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('User name'), 'EMEA-Ops')
    await user.type(within(dialog).getByLabelText('Password'), 'a long passphrase')
    await user.selectOptions(within(dialog).getByLabelText('Role'), 'operator')
    await user.selectOptions(within(dialog).getByLabelText('Scope'), 'g1')
    await user.click(within(dialog).getByRole('button', { name: 'Create user' }))
    expect(await screen.findByText('User emea-ops created.')).toBeInTheDocument()
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({
      username: 'emea-ops',
      display_name: '',
      password: 'a long passphrase',
      bindings: [{ role: 'operator', group_id: 'g1' }],
    })
  })

  it('verifies the audit chain and hides admin navigation from auditors', async () => {
    const auditor: Me = {
      ...admin,
      role: 'auditor',
      bindings: [{ role: 'auditor', group_id: null }],
    }
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(auditor),
      'GET /api/v1/audit': () =>
        json({
          entries: [
            {
              seq: 7,
              ts: '2026-11-16T10:00:00Z',
              actor: 'root',
              method: 'user',
              action: 'devices.config_deploy',
              target: 'd1',
              result: 'success',
              status: 201,
              src_ip: '192.0.2.1',
            },
          ],
        }),
      'GET /api/v1/audit/verify': () => json({ entries: 7, valid: true }),
      'GET /api/v1/compliance': () =>
        json({
          users: 3,
          disabled_users: 0,
          admins_without_mfa: 1,
          require_admin_mfa: false,
          api_tokens_without_expiry: 0,
          auto_approve_enrollment_tokens: 0,
          changes_30d: 12,
          denied_30d: 2,
          devices: 5,
          devices_with_drift: 1,
          devices_with_failed_config: 0,
          device_certs_expiring_30d: 0,
          devices_offline_24h: 0,
          audit_entries: 40,
        }),
      'GET /api/v1/users': () => problem(403, 'auth.forbidden'),
    })
    const user = userEvent.setup()
    renderAt('/audit')
    expect(await screen.findByText('devices.config_deploy')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Verify chain' }))
    expect(await screen.findByText('Chain intact: 7 entries verified.')).toBeInTheDocument()
    const findingsList = await screen.findByRole('list', { name: 'Findings' })
    expect(
      within(findingsList).getByText('1 administrator(s) without a second factor'),
    ).toBeInTheDocument()
    expect(
      within(findingsList).getByText('1 device(s) have configuration drift'),
    ).toBeInTheDocument()
    await user.type(screen.getByLabelText('Action'), 'devices.')
    await user.click(screen.getByRole('button', { name: 'Filter' }))
    await waitFor(() =>
      expect(
        calls.some((c) => c.path === '/api/v1/audit' && c.query.get('action') === 'devices.'),
      ).toBe(true),
    )
    // Exports are fetched (so a provider's tenant header goes along) from the filtered URL.
    expect(screen.getByRole('button', { name: 'Export CSV' })).toBeInTheDocument()
    expect(auditExportUrl('csv', { action: 'devices.' })).toBe(
      '/api/v1/audit/export?format=csv&action=devices.',
    )
    expect(auditExportUrl('ndjson', {}, true)).toBe('/api/v1/provider/audit/export?format=ndjson')
    const nav = screen.getByRole('navigation', { name: 'Primary navigation' })
    expect(within(nav).queryByRole('link', { name: 'Users' })).not.toBeInTheDocument()
    expect(within(nav).getByRole('link', { name: 'Audit log' })).toBeInTheDocument()
  })
})

describe('Central alerts', () => {
  it('shows active alerts and creates a rule with selected channels', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(admin),
      'GET /api/v1/groups': () => json(groups),
      'GET /api/v1/alerts': () =>
        json([
          {
            rule_id: 'r1',
            rule_name: 'offline',
            kind: 'device_offline',
            severity: 'critical',
            subject: 'd1',
            subject_name: 'lhr-fw-1',
            value: 0,
            firing_since: '2026-11-16T10:00:00Z',
          },
        ]),
      'GET /api/v1/alert-rules': () => json([]),
      'GET /api/v1/alert-channels': () =>
        json([
          {
            id: 'c1',
            name: 'noc-hook',
            kind: 'webhook',
            config: { url: 'https://hooks.example.com' },
            has_secret: true,
            enabled: true,
          },
        ]),
      'GET /api/v1/alerts/events': () => json([]),
      'POST /api/v1/alert-rules': ({ body }) => json({ id: 'r2', ...(body as object) }, 201),
    })
    const user = userEvent.setup()
    renderAt('/alerts')
    const table = await screen.findByRole('table', { name: 'Active alerts' })
    expect(await within(table).findByText('lhr-fw-1')).toBeInTheDocument()
    expect(within(table).getByText('Device offline')).toBeInTheDocument()
    await user.click(screen.getByRole('tab', { name: 'Rules' }))
    await user.click(await screen.findByRole('button', { name: 'New rule' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'offline-emea')
    await user.selectOptions(within(dialog).getByLabelText('Severity'), 'critical')
    fireEvent.change(within(dialog).getByLabelText('Parameters (JSON)'), {
      target: { value: '{"minutes": 15}' },
    })
    await user.click(within(dialog).getByLabelText('noc-hook (webhook)'))
    await user.click(within(dialog).getByRole('button', { name: 'Create rule' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'POST')).toBe(true))
    expect(calls.find((c) => c.method === 'POST')?.body).toEqual({
      name: 'offline-emea',
      kind: 'device_offline',
      severity: 'critical',
      group_id: null,
      channel_ids: ['c1'],
      params: { minutes: 15 },
    })
  })
})
