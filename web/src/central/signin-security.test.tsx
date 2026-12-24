import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi, problem } from '../test/mockApi'
import type { FIDOMetadata, SAMLKeys } from './api'
import { AttestationCard, SAMLKeysCard } from './pages/SignInSecurity'
import { parseAAGUIDs, shortFingerprint } from './signinutil'

function wrap(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>{node}</ThemeProvider>
    </QueryClientProvider>,
  )
}

const key = (sha: string, expiring = false) => ({
  sha256: sha,
  created_at: '2026-12-01T00:00:00Z',
  not_after: '2036-12-01T00:00:00Z',
  expiring,
})
const steady: SAMLKeys = {
  current: key('a'.repeat(64)),
  next: null,
  previous: null,
  retire_at: null,
  metadata_url: 'https://central.example.com/api/v1/auth/saml/metadata',
}

afterEach(() => vi.unstubAllGlobals())

describe('SAML key rotation card (ADR-0114)', () => {
  it('walks prepare → activate (confirmed) → retire', async () => {
    const prepared = { ...steady, next: key('b'.repeat(64)) }
    const activated: SAMLKeys = {
      ...steady,
      current: key('b'.repeat(64)),
      previous: key('a'.repeat(64)),
      retire_at: '2027-01-23T00:00:00Z',
    }
    const api = mockApi({
      'GET /api/v1/saml/sp-keys': () => json(steady),
      'POST /api/v1/saml/sp-keys/prepare': () => json(prepared),
      'POST /api/v1/saml/sp-keys/activate': () => json(activated),
      'POST /api/v1/saml/sp-keys/retire': () => json({ ...activated, previous: null }),
    })
    const user = userEvent.setup()
    wrap(<SAMLKeysCard />)
    await user.click(await screen.findByRole('button', { name: 'Prepare new key' }))
    expect(await screen.findByText('Next key (published)')).toBeInTheDocument()
    expect(
      screen.getByText(/refresh Central's metadata at every identity provider/i),
    ).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Activate new key' }))
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).getByText(/cannot be undone/)).toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Activate new key' }))
    expect(await screen.findByText('Previous key (decrypts only)')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Delete previous key' }))
    await vi.waitFor(() => expect(screen.queryByText('Previous key (decrypts only)')).toBeNull())
    expect(api.calls.filter((c) => c.method === 'POST').map((c) => c.path)).toEqual([
      '/api/v1/saml/sp-keys/prepare',
      '/api/v1/saml/sp-keys/activate',
      '/api/v1/saml/sp-keys/retire',
    ])
  })

  it('flags an expiring certificate and explains when SAML is off', async () => {
    mockApi({
      'GET /api/v1/saml/sp-keys': () => json({ ...steady, current: key('c'.repeat(64), true) }),
    })
    wrap(<SAMLKeysCard />)
    expect(await screen.findByText('Expires soon')).toBeInTheDocument()
    expect(shortFingerprint('c'.repeat(64))).toBe('cccccccc…cccccccc')
  })

  it('shows why the card is empty when SAML is not configured', async () => {
    mockApi({
      'GET /api/v1/saml/sp-keys': () =>
        problem(503, 'saml.unavailable', 'GENCORE_CENTRAL_PUBLIC_URL is not configured'),
    })
    wrap(<SAMLKeysCard />)
    expect(await screen.findByText(/PUBLIC_URL is not configured/)).toBeInTheDocument()
  })
})

describe('attestation policy card (ADR-0115)', () => {
  const md: FIDOMetadata = {
    loaded: true,
    number: 81,
    next_update: '2027-01-01',
    loaded_at: '2026-12-24T10:00:00Z',
    source: 'download',
    entries: 512,
    current: true,
    url: 'https://mds3.fidoalliance.org/',
  }

  it('saves a policy with an allow-list and refuses a malformed AAGUID', async () => {
    const api = mockApi({
      'GET /api/v1/settings/webauthn-attestation': () =>
        json({ require_attestation: false, allowed_aaguids: [], download_metadata: true }),
      'GET /api/v1/settings/fido-metadata': () => json(md),
      'PUT /api/v1/settings/webauthn-attestation': (req) => json(req.body),
    })
    const user = userEvent.setup()
    wrap(<AttestationCard />)
    expect(await screen.findByText('Any security key or passkey')).toBeInTheDocument()
    expect(screen.getByText(/No. 81, 512 models/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Change policy' }))
    const dialog = await screen.findByRole('dialog')
    await user.click(
      within(dialog).getByRole('checkbox', { name: /Require keys to prove their model/ }),
    )
    const list = within(dialog).getByRole('textbox', { name: /Allowed models/ })
    await user.type(list, 'not-a-model')
    expect(within(dialog).getByRole('button', { name: 'Save' })).toBeDisabled()
    await user.clear(list)
    await user.type(list, 'CB69481E-8FF7-4039-93EC-0A2729A154A8')
    await user.click(within(dialog).getByRole('button', { name: 'Save' }))
    await vi.waitFor(() =>
      expect(api.calls.find((c) => c.method === 'PUT')?.body).toEqual({
        require_attestation: true,
        allowed_aaguids: ['cb69481e-8ff7-4039-93ec-0a2729a154a8'],
        download_metadata: true,
      }),
    )
    expect(
      await screen.findByText('Only the 1 allowed model(s), proven against the FIDO metadata'),
    ).toBeInTheDocument()
  })

  it('marks stale metadata and shows a failed download', async () => {
    mockApi({
      'GET /api/v1/settings/webauthn-attestation': () =>
        json({ require_attestation: true, allowed_aaguids: [], download_metadata: false }),
      'GET /api/v1/settings/fido-metadata': () => json({ ...md, current: false }),
      'POST /api/v1/settings/fido-metadata/refresh': () =>
        problem(502, 'fido_metadata.download', 'download the FIDO metadata: no route to host'),
    })
    const user = userEvent.setup()
    wrap(<AttestationCard />)
    expect(await screen.findByText('Out of date')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Download now' }))
    expect(await screen.findByText(/no route to host/)).toBeInTheDocument()
  })

  it('parses allow-lists', () => {
    expect(parseAAGUIDs('')).toEqual([])
    expect(
      parseAAGUIDs('cb69481e-8ff7-4039-93ec-0a2729a154a8, CB69481E-8FF7-4039-93EC-0A2729A154A8'),
    ).toEqual(['cb69481e-8ff7-4039-93ec-0a2729a154a8'])
    expect(parseAAGUIDs('cb69481e')).toBeNull()
  })
})
