import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import type { FormEvent } from 'react'
import { Navigate, useLocation } from 'react-router'
import { ApiError } from '../../api/client'
import { Alert, Button, Card, Input } from '../../design/components'
import { t } from '../../i18n'
import '../../pages/auth/auth.css'
import { api } from '../api'
import { useCentralAuth } from '../auth'

/** Sign-in: password with a TOTP step when the account has MFA, plus one button per OIDC provider. */
export function CentralLogin() {
  const { status, login } = useCentralAuth()
  const location = useLocation()
  const providers = useQuery({
    queryKey: ['central', 'providers'],
    queryFn: api.providers,
    retry: false,
  })
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [otp, setOtp] = useState('')
  const [needOtp, setNeedOtp] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (status === 'authenticated') {
    const from = (location.state as { from?: string } | null)?.from
    return <Navigate to={from && from !== '/login' ? from : '/devices'} replace />
  }

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const r = await login(username.trim().toLowerCase(), password, needOtp ? otp : undefined)
      if (r === 'mfa_required') setNeedOtp(true)
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'auth.invalid_otp') {
          setOtp('')
          setError(t('login.invalidOtp'))
        } else if (err.code === 'auth.locked') setError(t('login.locked'))
        else if (err.code === 'auth.rate_limited') setError(t('login.rateLimited'))
        else if (err.status === 401) setError(t('login.invalid'))
        else setError(err.message)
      } else setError(t('common.error'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="gc-auth">
      <Card
        title={t('central.login.title')}
        subtitle={t('central.login.subtitle')}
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
          <div className="gc-form__actions">
            <Button
              type="submit"
              variant="primary"
              disabled={busy || !username || !password || (needOtp && otp.length !== 6)}
            >
              {busy ? t('common.loading') : t('login.submit')}
            </Button>
          </div>
          {(providers.data ?? []).length > 0 && (
            <div className="gc-form" aria-label={t('central.login.sso')}>
              {(providers.data ?? []).map((p) => (
                <a
                  key={p.id}
                  className="gc-btn gc-btn--secondary"
                  href={`/api/v1/auth/oidc/${p.id}/start?return_to=${encodeURIComponent('/devices')}`}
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
