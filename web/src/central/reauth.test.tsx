import { render, screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi, problem } from '../test/mockApi'
import { call } from './api'
import { ReauthProvider } from './Reauth'

afterEach(() => vi.unstubAllGlobals())

const required = (methods: string[]) =>
  problem(403, 'auth.reauth_required', 'needs a recent sign-in', { reauth_methods: methods })

function mount() {
  render(
    <ThemeProvider>
      <ReauthProvider />
    </ThemeProvider>,
  )
}

describe('step-up re-authentication (ADR-0159)', () => {
  it('asks for the password and sends the change again', async () => {
    let tries = 0
    const api = mockApi({
      'POST /api/v1/tokens': () =>
        ++tries === 1 ? required(['password', 'totp']) : json({ id: 't' }, 201),
      'POST /api/v1/auth/reauth': () =>
        json({ authenticated_at: '2026-12-27T00:00:00Z', valid_for: 300 }),
    })
    mount()
    const user = userEvent.setup()
    const done = call<{ id: string }>('/api/v1/tokens', { method: 'POST', body: { name: 'x' } })
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Password'), 'hunter2hunter2')
    await user.type(within(dialog).getByLabelText('Authenticator code'), '123456')
    await user.click(within(dialog).getByRole('button', { name: 'Confirm' }))
    await expect(done).resolves.toEqual({ id: 't' })
    expect(screen.queryByRole('dialog')).toBeNull()
    expect(api.calls.map((c) => `${c.method} ${c.path}`)).toEqual([
      'POST /api/v1/tokens',
      'POST /api/v1/auth/reauth',
      'POST /api/v1/tokens',
    ])
    expect(api.calls[1].body).toEqual({ password: 'hunter2hunter2', otp: '123456' })
  })

  it('keeps the dialog on a wrong password and fails the change when cancelled', async () => {
    mockApi({
      'POST /api/v1/tokens': () => required(['password']),
      'POST /api/v1/auth/reauth': () =>
        problem(401, 'auth.invalid_credentials', 'wrong user name or password'),
    })
    mount()
    const user = userEvent.setup()
    const done = call('/api/v1/tokens', { method: 'POST', body: {} }).then(
      () => null,
      (e: unknown) => e,
    )
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).queryByLabelText('Authenticator code')).toBeNull()
    await user.type(within(dialog).getByLabelText('Password'), 'wrong')
    await user.click(within(dialog).getByRole('button', { name: 'Confirm' }))
    expect(await within(dialog).findByText('wrong user name or password')).toBeInTheDocument()
    await user.click(within(dialog).getByRole('button', { name: 'Cancel' }))
    expect(await done).toMatchObject({ code: 'auth.reauth_required' })
  })

  it('sends an SSO account to its identity provider', async () => {
    mockApi({ 'DELETE /api/v1/oidc-providers/p1': () => required(['sso']) })
    const assign = vi.fn()
    vi.stubGlobal('location', { ...window.location, pathname: '/sign-in', search: '', assign })
    mount()
    const user = userEvent.setup()
    void call('/api/v1/oidc-providers/p1', { method: 'DELETE' }).catch(() => undefined)
    const dialog = await screen.findByRole('dialog')
    expect(within(dialog).queryByLabelText('Password')).toBeNull()
    await user.click(within(dialog).getByRole('button', { name: 'Sign in again' }))
    expect(assign).toHaveBeenCalledWith('/api/v1/auth/reauth/sso?return_to=%2Fsign-in')
  })
})
