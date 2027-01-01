import { useState } from 'react'
import type { FormEvent } from 'react'
import { Navigate, useLocation } from 'react-router'
import { useQuery } from '@tanstack/react-query'
import { ApiError, api } from '../../api/client'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Button, Card, Input } from '../../design/components'
import { t } from '../../i18n'
import { Brand } from '../../ipdr/Layout'
import type { Branding } from '../../ipdr/types'
import './auth.css'

/** The sign-in page; portal: the IPDR portal's own one, with the operator's name and logo. */
export function Login({ portal }: { portal?: boolean }) {
  const { status, login } = useAuth()
  const location = useLocation()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [otp, setOtp] = useState('')
  const [needOtp, setNeedOtp] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const branding = useQuery({
    queryKey: ['ipdr', 'branding'],
    queryFn: () => api<Branding>('/api/v1/ipdr/branding', { quiet401: true }),
    enabled: !!portal,
    retry: false,
  })

  if (status === 'setup') return <Navigate to="/setup" replace />
  if (status === 'authenticated') {
    const from = (location.state as { from?: string } | null)?.from
    return (
      <Navigate to={from && from !== '/login' ? from : portal ? '/ipdr' : '/dashboard'} replace />
    )
  }

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login(username, password, needOtp ? otp : undefined)
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'auth.mfa_required') {
          setNeedOtp(true)
          setError(null)
        } else if (err.code === 'auth.invalid_otp') {
          setOtp('')
          setError(t('login.invalidOtp'))
        } else if (err.code === 'auth.locked') setError(t('login.locked'))
        else if (err.code === 'auth.rate_limited') setError(t('login.rateLimited'))
        else if (err.status === 401) setError(t('login.invalid'))
        else setError(err.message)
      } else {
        setError(t('common.error'))
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="gc-auth">
      <Card
        title={portal ? <Brand b={branding.data} /> : t('login.title')}
        subtitle={t(portal ? 'ipdr.login.subtitle' : 'login.subtitle')}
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
        </form>
      </Card>
    </div>
  )
}
