import { useState } from 'react'
import type { FormEvent } from 'react'
import { Navigate, useLocation } from 'react-router'
import { ApiError } from '../../api/client'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Button, Card, Input } from '../../design/components'
import { t } from '../../i18n'
import './auth.css'

export function Login() {
  const { status, login } = useAuth()
  const location = useLocation()
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (status === 'setup') return <Navigate to="/setup" replace />
  if (status === 'authenticated') {
    const from = (location.state as { from?: string } | null)?.from
    return <Navigate to={from && from !== '/login' ? from : '/dashboard'} replace />
  }

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      await login(username, password)
    } catch (err) {
      if (err instanceof ApiError) {
        if (err.code === 'auth.locked') setError(t('login.locked'))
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
      <Card title={t('login.title')} subtitle={t('login.subtitle')} className="gc-auth__card">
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
          <div className="gc-form__actions">
            <Button type="submit" variant="primary" disabled={busy || !username || !password}>
              {busy ? t('common.loading') : t('login.submit')}
            </Button>
          </div>
        </form>
      </Card>
    </div>
  )
}
