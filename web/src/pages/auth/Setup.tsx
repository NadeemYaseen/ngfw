import { useState } from 'react'
import type { FormEvent } from 'react'
import { Navigate } from 'react-router'
import { ApiError } from '../../api/client'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Button, Card, Input, Select } from '../../design/components'
import { t } from '../../i18n'
import './auth.css'

const MIN_LEN = 12

/** First-boot wizard: the factory configuration has no password; this sets the first one. */
export function Setup() {
  const { status, setupUsers, completeSetup } = useAuth()
  const [step, setStep] = useState<1 | 2>(1)
  const [username, setUsername] = useState(setupUsers[0] ?? 'admin')
  const [password, setPassword] = useState('')
  const [confirm, setConfirm] = useState('')
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  if (status === 'authenticated') return <Navigate to="/dashboard" replace />
  if (status === 'anonymous') return <Navigate to="/login" replace />

  const tooShort = password.length > 0 && password.length < MIN_LEN
  const mismatch = confirm.length > 0 && confirm !== password
  const valid = password.length >= MIN_LEN && confirm === password && username !== ''

  const onSubmit = async (e: FormEvent) => {
    e.preventDefault()
    if (!valid) return
    setBusy(true)
    setError(null)
    try {
      await completeSetup(username, password)
    } catch (err) {
      setError(err instanceof ApiError ? err.message : t('common.error'))
    } finally {
      setBusy(false)
    }
  }

  const userOptions = (setupUsers.length ? setupUsers : ['admin']).map((u) => ({
    value: u,
    label: u,
  }))

  return (
    <div className="gc-auth">
      <Card title={t('setup.title')} subtitle={t('setup.subtitle')} className="gc-auth__card">
        <ol className="gc-steps" aria-label={t('setup.steps')}>
          <li aria-current={step === 1 ? 'step' : undefined}>{t('setup.step1')}</li>
          <li aria-current={step === 2 ? 'step' : undefined}>{t('setup.step2')}</li>
        </ol>
        {step === 1 && (
          <div className="gc-form">
            <p>{t('setup.intro')}</p>
            <ul>
              <li>{t('setup.point1')}</li>
              <li>{t('setup.point2')}</li>
              <li>{t('setup.point3')}</li>
            </ul>
            <div className="gc-form__actions">
              <Button variant="primary" onClick={() => setStep(2)}>
                {t('common.next')}
              </Button>
            </div>
          </div>
        )}
        {step === 2 && (
          <form onSubmit={onSubmit} className="gc-form" noValidate>
            {error && <Alert tone="danger">{error}</Alert>}
            <Select
              label={t('setup.username')}
              options={userOptions}
              value={username}
              onChange={(e) => setUsername(e.target.value)}
            />
            <Input
              label={t('setup.password')}
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              hint={t('setup.passwordHint', { min: MIN_LEN })}
              error={tooShort ? t('setup.passwordShort', { min: MIN_LEN }) : undefined}
              required
              autoFocus
            />
            <Input
              label={t('setup.confirm')}
              type="password"
              autoComplete="new-password"
              value={confirm}
              onChange={(e) => setConfirm(e.target.value)}
              error={mismatch ? t('setup.mismatch') : undefined}
              required
            />
            <div className="gc-form__actions">
              <Button variant="ghost" onClick={() => setStep(1)}>
                {t('common.back')}
              </Button>
              <Button type="submit" variant="primary" disabled={!valid || busy}>
                {busy ? t('common.loading') : t('setup.submit')}
              </Button>
            </div>
          </form>
        )}
      </Card>
    </div>
  )
}
