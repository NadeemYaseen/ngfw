import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import type { FormEvent } from 'react'
import { Navigate, useLocation } from 'react-router'
import { ApiError } from '../../api/client'
import { Alert, Button, Card, Input } from '../../design/components'
import { t } from '../../i18n'
import '../../pages/auth/auth.css'
import { Brand } from '../../ipdr/Layout'
import type { Branding } from '../../ipdr/types'
import { api, call } from '../api'
import { useCentralAuth } from '../auth'
import { webauthnSupported } from '../webauthn'

/** Sign-in: password with a TOTP step when the account has MFA, plus one button per OIDC or SAML provider. portal:
 *  the IPDR portal's own page, with the operator's name; ?tenant=<id> names a tenant's portal. */
export function CentralLogin({ portal }: { portal?: boolean }) {
  const home = portal ? '/ipdr' : '/devices'
  const { status, login, loginWithKey, loginWithPasskey } = useCentralAuth()
  const location = useLocation()
  const tenant = new URLSearchParams(location.search).get('tenant') ?? undefined
  const branding = useQuery({
    queryKey: ['ipdr', 'branding', tenant],
    queryFn: () => call<Branding>('/api/v1/ipdr/branding', { quiet401: true, tenant }),
    enabled: !!portal,
    retry: false,
  })
  const providers = useQuery({
    queryKey: ['central', 'providers'],
    queryFn: api.providers,
    retry: false,
  })
  const options = useQuery({
    queryKey: ['central', 'login-options'],
    queryFn: api.loginOptions,
    retry: false,
  })
  const offerPasskey = !!options.data?.passkeys && webauthnSupported()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [otp, setOtp] = useState('')
  // Second factors offered after the password (from auth.mfa_required).
  const [methods, setMethods] = useState<string[]>([])
  const needOtp = methods.includes('totp')
  const offerKey = methods.includes('webauthn')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (status === 'authenticated') {
    const from = (location.state as { from?: string } | null)?.from
    return <Navigate to={from && from !== '/login' ? from : home} replace />
  }

  const showError = (err: unknown) => {
    if (err instanceof ApiError) {
      if (err.code === 'auth.invalid_otp') {
        setOtp('')
        setError(t('login.invalidOtp'))
      } else if (err.code === 'auth.locked') setError(t('login.locked'))
      else if (err.code === 'auth.rate_limited') setError(t('login.rateLimited'))
      else if (err.code === 'auth.webauthn_failed' || err.code === 'webauthn.challenge_invalid')
        setError(t('central.keys.loginFailed'))
      else if (err.code === 'auth.passkey_failed') setError(t('central.passkey.loginFailed'))
      else if (err.status === 401) setError(t('login.invalid'))
      else setError(err.message)
    } else if (err instanceof DOMException) setError(t('central.keys.cancelled'))
    else setError(t('common.error'))
  }

  const onKey = async () => {
    setBusy(true)
    setError(null)
    try {
      await loginWithKey(username.trim().toLowerCase(), password)
    } catch (err) {
      showError(err)
    } finally {
      setBusy(false)
    }
  }

  const onPasskey = async () => {
    setBusy(true)
    setError(null)
    try {
      await loginWithPasskey()
    } catch (err) {
      showError(err)
    } finally {
      setBusy(false)
    }
  }

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const r = await login(
        username.trim().toLowerCase(),
        password,
        needOtp && otp ? otp : undefined,
      )
      if (r.kind === 'mfa_required') setMethods(r.methods)
    } catch (err) {
      showError(err)
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="gc-auth">
      <Card
        title={portal ? <Brand b={branding.data} /> : t('central.login.title')}
        subtitle={t(portal ? 'ipdr.login.subtitle' : 'central.login.subtitle')}
        className="gc-auth__card"
      >
        <form onSubmit={onSubmit} className="gc-form" noValidate>
          {error && <Alert tone="danger">{error}</Alert>}
          <Input
            label={t('login.username')}
            name="username"
            autoComplete="username"
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            required
            autoFocus
          />
          <Input
            label={t('login.password')}
            name="password"
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
          {needOtp && (
            <Input
              label={t('login.otp')}
              name="otp"
              inputMode="numeric"
              autoComplete="one-time-code"
              value={otp}
              onChange={(e) => setOtp(e.target.value.replace(/\D/g, '').slice(0, 6))}
              hint={t('login.otpHint')}
              autoFocus
            />
          )}
          {offerKey && !webauthnSupported() && (
            <Alert tone="warning">{t('central.keys.unsupported')}</Alert>
          )}
          <div className="gc-form__actions">
            {offerKey && (
              <Button
                type="button"
                variant={needOtp ? 'secondary' : 'primary'}
                onClick={() => void onKey()}
                disabled={busy || !username || !password || !webauthnSupported()}
              >
                {t('central.keys.useKey')}
              </Button>
            )}
            {(!offerKey || needOtp) && (
              <Button
                type="submit"
                variant="primary"
                disabled={busy || !username || !password || (needOtp && otp.length !== 6)}
              >
                {busy ? t('common.loading') : t('login.submit')}
              </Button>
            )}
          </div>
          {offerPasskey && (
            <Button
              type="button"
              variant="secondary"
              onClick={() => void onPasskey()}
              disabled={busy}
            >
              {t('central.passkey.signIn')}
            </Button>
          )}
          {(providers.data ?? []).length > 0 && (
            <div className="gc-form" aria-label={t('central.login.sso')}>
              {(providers.data ?? []).map((p) => (
                <a
                  key={p.id}
                  className="gc-btn gc-btn--secondary"
                  href={`${p.start_path}?return_to=${encodeURIComponent(home)}`}
                >
                  {t('central.login.ssoWith', { name: p.name })}
                </a>
              ))}
            </div>
          )}
        </form>
      </Card>
    </div>
  )
}
