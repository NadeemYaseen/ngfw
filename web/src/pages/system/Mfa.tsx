import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { auth } from '../../api/endpoints'
import type { MFAEnrollResponse } from '../../api/types'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Badge, Button, Card, Input } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from './util'

/** Groups a base32 key in blocks of four for readable manual entry. */
function grouped(secret: string): string {
  return secret.replace(/(.{4})/g, '$1 ').trim()
}

const digits = (v: string) => v.replace(/\D/g, '').slice(0, 6)

/** Enrol, confirm and disable the caller's TOTP second factor. */
export function MfaCard() {
  const qc = useQueryClient()
  const { session, refresh } = useAuth()
  const status = useQuery({ queryKey: ['auth', 'mfa'], queryFn: auth.mfaStatus })
  const [enrol, setEnrol] = useState<MFAEnrollResponse | null>(null)
  const [code, setCode] = useState('')
  const [password, setPassword] = useState('')
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const done = (text: string) => {
    setNotice({ tone: 'success', text })
    setCode('')
    setPassword('')
    void qc.invalidateQueries({ queryKey: ['auth', 'mfa'] })
  }
  const fail = (e: unknown) => setNotice({ tone: 'danger', text: errorMessage(e) })
  const start = useMutation({
    mutationFn: auth.mfaEnroll,
    onSuccess: (r) => {
      setEnrol(r)
      setNotice(null)
    },
    onError: fail,
  })
  const confirm = useMutation({
    mutationFn: () => auth.mfaConfirm(code),
    onSuccess: async () => {
      setEnrol(null)
      done(t('mfa.confirmed'))
      // A restricted session is unlocked by the confirmation; reload it.
      if (session?.mfa_enrollment_required) await refresh()
    },
    onError: fail,
  })
  const disable = useMutation({
    mutationFn: () => auth.mfaDisable(password, code),
    onSuccess: () => done(t('mfa.disabledDone')),
    onError: fail,
  })
  const st = status.data
  return (
    <Card
      title={t('mfa.title')}
      subtitle={t('mfa.subtitle')}
      actions={
        st && (
          <Badge tone={st.enabled ? 'success' : 'neutral'}>
            {st.enabled ? t('mfa.enabled') : t('mfa.disabled')}
          </Badge>
        )
      }
    >
      <div className="gc-form">
        {session?.mfa_enrollment_required && (
          <Alert tone="warning">{t('mfa.requiredBanner')}</Alert>
        )}
        {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
        {status.isError && <Alert tone="danger">{errorMessage(status.error)}</Alert>}
        {st?.required && <p className="gc-note">{t('mfa.requiredNote')}</p>}
        {st && !st.enabled && !enrol && (
          <div className="gc-form__actions">
            <Button variant="primary" onClick={() => start.mutate()} disabled={start.isPending}>
              {t('mfa.enrol')}
            </Button>
          </div>
        )}
        {enrol && (
          <>
            <p>{t('mfa.step1')}</p>
            <div>
              <div className="gc-field__label">{t('mfa.secret')}</div>
              <code className="gc-token" aria-label={t('mfa.secret')}>
                {grouped(enrol.secret)}
              </code>
            </div>
            <div>
              <div className="gc-field__label">{t('mfa.uri')}</div>
              <code className="gc-token" aria-label={t('mfa.uri')}>
                {enrol.uri}
              </code>
            </div>
            <p className="gc-note">
              {t('mfa.expires', { time: formatDateTime(enrol.expires_at) })}
            </p>
            <Input
              label={t('mfa.code')}
              inputMode="numeric"
              autoComplete="one-time-code"
              value={code}
              onChange={(e) => setCode(digits(e.target.value))}
            />
            <div className="gc-form__actions">
              <Button
                variant="primary"
                onClick={() => confirm.mutate()}
                disabled={confirm.isPending || code.length !== 6}
              >
                {t('mfa.confirm')}
              </Button>
            </div>
          </>
        )}
        {st?.enabled && !st.required && (
          <>
            <p className="gc-note">{t('mfa.disableHelp')}</p>
            <div className="gc-form__row">
              <Input
                label={t('account.current')}
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
              <Input
                label={t('mfa.code')}
                inputMode="numeric"
                autoComplete="one-time-code"
                value={code}
                onChange={(e) => setCode(digits(e.target.value))}
              />
            </div>
            <div className="gc-form__actions">
              <Button
                variant="danger"
                onClick={() => disable.mutate()}
                disabled={disable.isPending || !password || code.length !== 6}
              >
                {t('mfa.disable')}
              </Button>
            </div>
          </>
        )}
      </div>
    </Card>
  )
}
