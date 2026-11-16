import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import type { FormEvent } from 'react'
import { auth } from '../../api/endpoints'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Badge, Button, Card, Input } from '../../design/components'
import { t } from '../../i18n'
import { MfaCard } from './Mfa'
import { errorMessage, formatDateTime } from './util'

/** The caller's own account: session details, permissions, password change. */
export function Account() {
  const { session } = useAuth()
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const change = useMutation({
    mutationFn: () => auth.changePassword(current, next),
    onSuccess: () => {
      setNotice({ tone: 'success', text: t('account.changed') })
      setCurrent('')
      setNext('')
      setConfirm('')
    },
    onError: (e) => setNotice({ tone: 'danger', text: errorMessage(e) }),
  })
  const valid = current.length > 0 && next.length >= 12 && next === confirm
  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (valid) change.mutate()
  }
  return (
    <div className="gc-grid gc-grid--2">
      <Card title={t('account.title')}>
        <dl className="gc-kv">
          <dt>{t('users.name')}</dt>
          <dd className="mono">{session?.user}</dd>
          <dt>{t('users.role')}</dt>
          <dd>
            <Badge tone="info">{session?.role}</Badge>
          </dd>
          <dt>{t('account.method')}</dt>
          <dd>{session?.method}</dd>
          <dt>{t('users.expires')}</dt>
          <dd>{formatDateTime(session?.expires_at)}</dd>
          <dt>{t('account.permissions')}</dt>
          <dd>
            <span className="gc-toolbar" style={{ marginBottom: 0 }}>
              {session?.permissions.map((p) => (
                <Badge key={p}>{p}</Badge>
              ))}
            </span>
          </dd>
        </dl>
      </Card>
      <Card title={t('account.changePassword')}>
        <form className="gc-form" onSubmit={onSubmit} noValidate>
          {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
          <Input
            label={t('account.current')}
            type="password"
            autoComplete="current-password"
            value={current}
            onChange={(e) => setCurrent(e.target.value)}
          />
          <Input
            label={t('users.newPassword')}
            type="password"
            autoComplete="new-password"
            value={next}
            onChange={(e) => setNext(e.target.value)}
            hint={t('setup.passwordHint', { min: 12 })}
            error={next && next.length < 12 ? t('setup.passwordShort', { min: 12 }) : undefined}
          />
          <Input
            label={t('setup.confirm')}
            type="password"
            autoComplete="new-password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
            error={confirm && confirm !== next ? t('setup.mismatch') : undefined}
          />
          <div className="gc-form__actions">
            <Button type="submit" variant="primary" disabled={!valid || change.isPending}>
              {t('account.changePassword')}
            </Button>
          </div>
        </form>
      </Card>
      <MfaCard />
    </div>
  )
}
