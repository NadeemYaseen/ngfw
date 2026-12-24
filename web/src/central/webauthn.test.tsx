import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi, problem } from '../test/mockApi'
import { CentralApp } from './App'
import { CentralAuthProvider } from './auth'
import type { Me } from './api'
import { creationOptions, credentialJSON, fromB64url, requestOptions, toB64url } from './webauthn'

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

const bytes = (...b: number[]) => new Uint8Array(b).buffer
const me = (over: Partial<Me> = {}): Me => ({
  kind: 'user',
  id: 'u1',
  name: 'root',
  role: 'admin',
  bindings: [{ role: 'admin', group_id: null }],
  mfa_enabled: false,
  totp_enabled: false,
  security_keys: 0,
  restricted: false,
  ...over,
})

/** Installs a fake browser WebAuthn API; returns the spies. */
function fakeWebAuthn() {
  const create = vi.fn(async () => ({
    id: 'AQID',
    rawId: bytes(1, 2, 3),
    type: 'public-key',
    response: {
      clientDataJSON: bytes(123, 125),
      attestationObject: bytes(0xa3, 0x00),
      getTransports: () => ['usb'],
    },
    getClientExtensionResults: () => ({}),
  }))
  const get = vi.fn(async () => ({
    id: 'AQID',
    rawId: bytes(1, 2, 3),
    type: 'public-key',
    response: {
      clientDataJSON: bytes(123, 125),
      authenticatorData: bytes(9, 9),
      signature: bytes(0x30, 0x01),
      userHandle: bytes(7),
    },
    getClientExtensionResults: () => ({}),
  }))
  vi.stubGlobal('PublicKeyCredential', class {})
  Object.defineProperty(navigator, 'credentials', { value: { create, get }, configurable: true })
  return { create, get }
}

afterEach(() => {
  vi.unstubAllGlobals()
  Object.defineProperty(navigator, 'credentials', { value: undefined, configurable: true })
})

describe('WebAuthn encoding', () => {
  it('round-trips base64url and converts options and credentials', () => {
    expect(toB64url(fromB64url('AQID_-8'))).toBe('AQID_-8')
    expect(toB64url(new Uint8Array([251, 255]))).toBe('-_8')
    const c = creationOptions({
      publicKey: {
        challenge: 'AQID',
        rp: { id: 'central.example.com', name: 'Gencore Central' },
        user: { id: 'BAU', name: 'root', displayName: 'root' },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }],
        excludeCredentials: [{ type: 'public-key', id: 'Bg' }],
      },
    })
    expect(new Uint8Array(c.publicKey!.challenge as ArrayBuffer)).toEqual(new Uint8Array([1, 2, 3]))
    expect(new Uint8Array(c.publicKey!.user.id as ArrayBuffer)).toEqual(new Uint8Array([4, 5]))
    expect(new Uint8Array(c.publicKey!.excludeCredentials![0].id as ArrayBuffer)).toEqual(
      new Uint8Array([6]),
    )
    const r = requestOptions({
      publicKey: { challenge: 'AQID', allowCredentials: [{ type: 'public-key', id: 'Bg' }] },
    })
    expect(r.publicKey!.allowCredentials).toHaveLength(1)
    const assertion = credentialJSON({
      id: 'AQID',
      rawId: bytes(1, 2, 3),
      type: 'public-key',
      response: {
        clientDataJSON: bytes(1),
        authenticatorData: bytes(2),
        signature: bytes(3),
        userHandle: null,
      },
      getClientExtensionResults: () => ({}),
    } as unknown as PublicKeyCredential)
    expect(assertion).toEqual({
      id: 'AQID',
      rawId: 'AQID',
      type: 'public-key',
      response: { clientDataJSON: 'AQ', authenticatorData: 'Ag', signature: 'Aw' },
      clientExtensionResults: {},
    })
  })
})

describe('Central sign-in with a security key', () => {
  it('offers the key after the password and signs in with the assertion', async () => {
    const { get } = fakeWebAuthn()
    let signedIn = false
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () =>
        signedIn ? json(me({ mfa_enabled: true, security_keys: 1 })) : problem(401, 'auth.missing'),
      'GET /api/v1/auth/sso-providers': () => json([]),
      'POST /api/v1/auth/login': () =>
        new Response(
          JSON.stringify({
            type: 'about:blank',
            title: 'Unauthorized',
            status: 401,
            code: 'auth.mfa_required',
            mfa_methods: ['webauthn'],
          }),
          { status: 401, headers: { 'Content-Type': 'application/problem+json' } },
        ),
      'POST /api/v1/auth/login/webauthn/begin': () =>
        json({
          challenge_id: 'c1',
          options: {
            publicKey: {
              challenge: 'AQID',
              allowCredentials: [{ type: 'public-key', id: 'AQID' }],
            },
          },
        }),
      'POST /api/v1/auth/login/webauthn/finish': () => {
        signedIn = true
        return json({ restricted: false })
      },
      'GET /api/v1/devices': () => json([]),
      'GET /api/v1/groups': () => json([]),
    })
    const user = userEvent.setup()
    renderAt('/login')
    await user.type(await screen.findByLabelText('User name'), 'root')
    await user.type(screen.getByLabelText('Password'), 'correct horse battery staple')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    // No code field: this account has only a key.
    await user.click(await screen.findByRole('button', { name: 'Use security key' }))
    expect(screen.queryByLabelText(/code/i)).not.toBeInTheDocument()
    await screen.findByRole('heading', { name: 'Devices' })
    expect(get).toHaveBeenCalledOnce()
    expect(calls.find((c) => c.path.endsWith('/webauthn/begin'))?.body).toEqual({
      username: 'root',
      password: 'correct horse battery staple',
    })
    expect(calls.find((c) => c.path.endsWith('/webauthn/finish'))?.body).toEqual({
      challenge_id: 'c1',
      credential: {
        id: 'AQID',
        rawId: 'AQID',
        type: 'public-key',
        response: {
          clientDataJSON: 'e30',
          authenticatorData: 'CQk',
          signature: 'MAE',
          userHandle: 'Bw',
        },
        clientExtensionResults: {},
      },
    })
  })

  it('reports a refused key', async () => {
    fakeWebAuthn()
    mockApi({
      'GET /api/v1/auth/me': () => problem(401, 'auth.missing'),
      'GET /api/v1/auth/sso-providers': () => json([]),
      'POST /api/v1/auth/login': () =>
        new Response(
          JSON.stringify({
            type: 'about:blank',
            title: 'x',
            status: 401,
            code: 'auth.mfa_required',
            mfa_methods: ['totp', 'webauthn'],
          }),
          { status: 401, headers: { 'Content-Type': 'application/problem+json' } },
        ),
      'POST /api/v1/auth/login/webauthn/begin': () =>
        json({ challenge_id: 'c1', options: { publicKey: { challenge: 'AQID' } } }),
      'POST /api/v1/auth/login/webauthn/finish': () =>
        problem(401, 'auth.webauthn_failed', 'did not verify'),
    })
    const user = userEvent.setup()
    renderAt('/login')
    await user.type(await screen.findByLabelText('User name'), 'root')
    await user.type(screen.getByLabelText('Password'), 'correct horse battery staple')
    await user.click(screen.getByRole('button', { name: 'Sign in' }))
    // Both factors: the code field and the key button.
    expect(await screen.findByLabelText(/code/i)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Use security key' }))
    expect(
      await screen.findByText('The security key was not accepted. Try again.'),
    ).toBeInTheDocument()
  })
})

describe('Central passkeys', () => {
  it('signs in with a passkey, without user name or password', async () => {
    const { get } = fakeWebAuthn()
    let signedIn = false
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () =>
        signedIn ? json(me({ mfa_enabled: true, security_keys: 1 })) : problem(401, 'auth.missing'),
      'GET /api/v1/auth/sso-providers': () => json([]),
      'GET /api/v1/auth/login-options': () => json({ passkeys: true }),
      'POST /api/v1/auth/login/passkey/begin': () =>
        json({
          challenge_id: 'p1',
          options: { publicKey: { challenge: 'AQID', userVerification: 'required' } },
        }),
      'POST /api/v1/auth/login/passkey/finish': () => {
        signedIn = true
        return json({ restricted: false })
      },
      'GET /api/v1/devices': () => json([]),
      'GET /api/v1/groups': () => json([]),
    })
    const user = userEvent.setup()
    renderAt('/login')
    await user.click(await screen.findByRole('button', { name: 'Sign in with a passkey' }))
    await screen.findByRole('heading', { name: 'Devices' })
    expect(get).toHaveBeenCalledOnce()
    const opts = (get.mock.calls[0] as unknown as [CredentialRequestOptions])[0].publicKey!
    expect(opts.allowCredentials).toBeUndefined()
    expect(opts.userVerification).toBe('required')
    expect(calls.find((c) => c.path.endsWith('/passkey/finish'))?.body).toMatchObject({
      challenge_id: 'p1',
    })
  })

  it('hides the passkey button when Central cannot offer passkeys', async () => {
    fakeWebAuthn()
    mockApi({
      'GET /api/v1/auth/me': () => problem(401, 'auth.missing'),
      'GET /api/v1/auth/sso-providers': () => json([]),
      'GET /api/v1/auth/login-options': () => json({ passkeys: false }),
    })
    renderAt('/login')
    await screen.findByLabelText('User name')
    expect(screen.queryByRole('button', { name: 'Sign in with a passkey' })).not.toBeInTheDocument()
  })

  it('registers a passkey from the account page', async () => {
    fakeWebAuthn()
    let keys: unknown[] = []
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(me({ mfa_enabled: keys.length > 0 })),
      'GET /api/v1/auth/mfa/webauthn': () => json(keys),
      'POST /api/v1/auth/mfa/webauthn/register/begin': () =>
        json({
          challenge_id: 'r2',
          options: {
            publicKey: {
              challenge: 'AQID',
              rp: { name: 'Gencore Central' },
              user: { id: 'BAU', name: 'root', displayName: 'root' },
              pubKeyCredParams: [],
            },
          },
        }),
      'POST /api/v1/auth/mfa/webauthn/register/finish': ({ body }) => {
        keys = [
          {
            id: 'k2',
            name: (body as { name: string }).name,
            created_at: '2026-12-24T10:00:00Z',
            last_used_at: null,
            passkey: true,
          },
        ]
        return json(keys[0], 201)
      },
    })
    const user = userEvent.setup()
    renderAt('/account')
    await user.click(await screen.findByRole('button', { name: 'Add passkey' }))
    const d = within(await screen.findByRole('dialog', { name: 'Add passkey' }))
    expect(d.getByText(/signs you in without a password/)).toBeInTheDocument()
    await user.type(d.getByLabelText('Name'), 'Laptop')
    await user.click(d.getByRole('button', { name: 'Register key' }))
    const table = await screen.findByRole('table', { name: 'Security keys' })
    expect(await within(table).findByText('Passkey')).toBeInTheDocument()
    expect(calls.find((c) => c.path.endsWith('/register/begin'))?.query.get('passkey')).toBe('true')
    expect(calls.find((c) => c.path.endsWith('/register/finish'))?.body).toMatchObject({
      challenge_id: 'r2',
      name: 'Laptop',
      passkey: true,
    })
  })
})

describe('Central account security', () => {
  it('lets a restricted admin register a key', async () => {
    const { create } = fakeWebAuthn()
    let keys: unknown[] = []
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () =>
        json(keys.length ? me({ mfa_enabled: true, security_keys: 1 }) : me({ restricted: true })),
      'GET /api/v1/auth/mfa/webauthn': () => json(keys),
      'POST /api/v1/auth/mfa/webauthn/register/begin': () =>
        json({
          challenge_id: 'r1',
          options: {
            publicKey: {
              challenge: 'AQID',
              rp: { name: 'Gencore Central' },
              user: { id: 'BAU', name: 'root', displayName: 'root' },
              pubKeyCredParams: [],
            },
          },
        }),
      'POST /api/v1/auth/mfa/webauthn/register/finish': ({ body }) => {
        keys = [
          {
            id: 'k1',
            name: (body as { name: string }).name,
            created_at: '2026-11-23T10:00:00Z',
            last_used_at: null,
          },
        ]
        return json(keys[0], 201)
      },
    })
    const user = userEvent.setup()
    // Other pages show the notice with a link to the account page.
    const view = renderAt('/devices')
    const notice = await screen.findByText(/must enrol a second factor/)
    expect(within(notice).getByRole('link', { name: 'Account security' })).toHaveAttribute(
      'href',
      '/account',
    )
    view.unmount()

    renderAt('/account')
    expect(await screen.findByText(/Your role requires a second factor/)).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Add security key' }))
    const d = within(await screen.findByRole('dialog'))
    await user.type(d.getByLabelText('Name'), 'YubiKey')
    await user.click(d.getByRole('button', { name: 'Register key' }))
    expect(await screen.findByText('Security key "YubiKey" added.')).toBeInTheDocument()
    expect(create).toHaveBeenCalledOnce()
    const finish = calls.find((c) => c.path.endsWith('/register/finish'))?.body as {
      name: string
      credential: { response: Record<string, unknown> }
    }
    expect(finish.name).toBe('YubiKey')
    expect(finish.credential.response).toEqual({
      clientDataJSON: 'e30',
      attestationObject: 'owA',
      transports: ['usb'],
    })
    expect(await screen.findByRole('table', { name: 'Security keys' })).toHaveTextContent('YubiKey')
    expect(screen.queryByText(/Your role requires a second factor/)).not.toBeInTheDocument()
  })

  it('removes a key with the password', async () => {
    fakeWebAuthn()
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () =>
        json(me({ mfa_enabled: true, totp_enabled: true, security_keys: 1 })),
      'GET /api/v1/auth/mfa/webauthn': () =>
        json([
          {
            id: 'k1',
            name: 'YubiKey',
            created_at: '2026-11-23T10:00:00Z',
            last_used_at: '2026-11-23T11:00:00Z',
          },
        ]),
      'DELETE /api/v1/auth/mfa/webauthn/k1': () => new Response(null, { status: 204 }),
    })
    const user = userEvent.setup()
    renderAt('/account')
    expect(await screen.findByText('On')).toBeInTheDocument()
    await user.click(await screen.findByRole('button', { name: 'Remove' }))
    const d = within(await screen.findByRole('dialog'))
    await user.type(d.getByLabelText('Password'), 'pw-123')
    await user.click(d.getByRole('button', { name: 'Remove' }))
    expect(await screen.findByText('Removed.')).toBeInTheDocument()
    expect(calls.find((c) => c.method === 'DELETE')?.body).toEqual({ password: 'pw-123' })
  })
})
