import { useEffect, useRef, useState } from 'react'
import type { FormEvent } from 'react'
import { ApiError } from '../api/client'
import { Alert, Button, Dialog, Input } from '../design/components'
import { t } from '../i18n'
import { api, setReauthHandler, ssoReauthURL } from './api'
import { getAssertion, webauthnSupported } from './webauthn'

interface Pending {
  methods: string[]
  resolve: (ok: boolean) => void
}

/**
 * The step-up prompt (ADR-0159): a sensitive change on a session that signed in more than five
 * minutes ago asks the user to confirm their identity, then the change is sent again. A local
 * account gives its password (and TOTP code) or a security key; an account of an identity
 * provider signs in there again and repeats the change afterwards.
 */
export function ReauthProvider() {
  const [pending, setPending] = useState<Pending | null>(null)
  const [password, setPassword] = useState('')
  const [otp, setOtp] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const pendingRef = useRef<Pending | null>(null)

  useEffect(() => {
    setReauthHandler(
      (methods) =>
        new Promise<boolean>((resolve) => {
          const p = { methods, resolve }
          pendingRef.current = p
          setPassword('')
          setOtp('')
          setError('')
          setPending(p)
        }),
    )
    return () => setReauthHandler(null)
  }, [])

  const finish = (ok: boolean) => {
    pendingRef.current?.resolve(ok)
    pendingRef.current = null
    setPending(null)
  }

  const fail = (err: unknown) => {
    if (err instanceof ApiError && err.code === 'auth.mfa_required')
      setError(t('central.reauth.useKey'))
    else setError(err instanceof Error ? err.message : String(err))
  }

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true)
    setError('')
    try {
      await api.reauth(password, otp)
      finish(true)
    } catch (err) {
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  const withKey = async () => {
    setBusy(true)
    setError('')
    try {
      const begin = await api.reauthWebauthnBegin(password)
      const cred = await getAssertion(begin.options)
      await api.reauthWebauthnFinish(begin.challenge_id, cred)
      finish(true)
    } catch (err) {
      fail(err)
    } finally {
      setBusy(false)
    }
  }

  if (!pending) return null
  const sso = pending.methods.includes('sso')
  const totp = pending.methods.includes('totp')
  const key = pending.methods.includes('webauthn') && webauthnSupported()
  const here = window.location.pathname + window.location.search
  return (
    <Dialog
      open
      title={t('central.reauth.title')}
      onClose={() => finish(false)}
      closeLabel={t('central.reauth.cancel')}
      actions={
        sso ? (
          <Button variant="primary" onClick={() => window.location.assign(ssoReauthURL(here))}>
            {t('central.reauth.sso')}
          </Button>
        ) : (
          <>
            {key && (
              <Button onClick={withKey} disabled={busy}>
                {t('central.reauth.key')}
              </Button>
            )}
            <Button variant="primary" type="submit" form="gc-reauth" disabled={busy || !password}>
              {t('central.reauth.confirm')}
            </Button>
          </>
        )
      }
    >
      <p>{t('central.reauth.why')}</p>
      {sso ? (
        <p>{t('central.reauth.ssoNote')}</p>
      ) : (
        <form id="gc-reauth" onSubmit={submit}>
          <Input
            label={t('central.reauth.password')}
            type="password"
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
          {totp && (
            <Input
              label={t('central.reauth.otp')}
              inputMode="numeric"
              autoComplete="one-time-code"
              value={otp}
              onChange={(e) => setOtp(e.target.value)}
            />
          )}
        </form>
      )}
      {error && <Alert tone="danger">{error}</Alert>}
    </Dialog>
  )
}
