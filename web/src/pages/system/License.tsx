import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { system } from '../../api/endpoints'
import type { LicenseState, LicenseStatus } from '../../api/types'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Badge, Button, Card, Dialog, Textarea } from '../../design/components'
import type { BadgeTone } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { errorMessage, formatDateTime } from './util'

const STATE_TONE: Record<LicenseState, BadgeTone> = {
  unlicensed: 'neutral',
  not_yet_valid: 'warning',
  valid: 'success',
  expiring: 'warning',
  grace: 'danger',
  expired: 'danger',
}

function licenseStateLabel(s: LicenseState): string {
  return t(`license.state.${s}` as MessageKey)
}

function featureLabel(f: string): string {
  const key = `license.feature.${f}` as MessageKey
  const v = t(key)
  return v === key ? f : v
}

function dateOnly(iso?: string): string {
  return iso ? iso.slice(0, 10) : ''
}

/** System › Licence: the licence in effect, its entitlements, installing a file (DOC-04, ADR-0132). */
export function License() {
  const qc = useQueryClient()
  const { can } = useAuth()
  const admin = can('system:reset')
  const q = useQuery({ queryKey: ['system', 'license'], queryFn: system.license })
  const [text, setText] = useState('')
  const [installed, setInstalled] = useState('')
  const [confirm, setConfirm] = useState(false)
  const done = (st: LicenseStatus) => qc.setQueryData(['system', 'license'], st)
  const install = useMutation({
    mutationFn: () => system.installLicense(text.trim()),
    onSuccess: (st) => {
      done(st)
      setText('')
      setInstalled(st.local?.id ?? st.license?.id ?? '')
    },
  })
  const remove = useMutation({
    mutationFn: system.removeLicense,
    onSuccess: (st) => {
      done(st)
      setConfirm(false)
      setInstalled('')
    },
  })
  const st = q.data
  const lic = st?.license

  return (
    <div className="gc-stack">
      {q.isError && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      {st?.warnings.map((w) => (
        <Alert
          key={w}
          tone={st.state === 'valid' || st.state === 'unlicensed' ? 'info' : 'warning'}
        >
          {w}
        </Alert>
      ))}
      {st?.errors.map((e) => (
        <Alert key={e} tone="danger">
          {e}
        </Alert>
      ))}
      {st?.clock_held && <Alert tone="warning">{t('license.clockHeld')}</Alert>}
      {st?.source === 'central' && st.local && (
        <Alert tone="info">{t('license.centralManaged', { id: st.local.id })}</Alert>
      )}
      {st && (
        <div className="gc-grid gc-grid--2">
          <Card
            title={t('license.title')}
            subtitle={t('license.subtitle')}
            actions={<Badge tone={STATE_TONE[st.state]}>{licenseStateLabel(st.state)}</Badge>}
          >
            <dl className="gc-kv">
              {lic && (
                <>
                  <dt>{t('license.id')}</dt>
                  <dd className="mono">
                    {lic.id}
                    {(lic.dev || lic.dev_key) && (
                      <>
                        {' '}
                        <Badge tone="warning">{t('license.dev')}</Badge>
                      </>
                    )}
                  </dd>
                  <dt>{t('license.customer')}</dt>
                  <dd>{lic.customer}</dd>
                  <dt>{t('license.kind')}</dt>
                  <dd>
                    {t(`license.kind.${lic.kind}` as MessageKey)} · {t('license.tier')} {lic.tier}
                  </dd>
                  <dt>{t('license.term')}</dt>
                  <dd>
                    {dateOnly(lic.not_before)} – {dateOnly(lic.expires_at)}
                    {st.days_left !== undefined && (
                      <>
                        {' '}
                        (
                        {st.days_left >= 0
                          ? t('license.expiresIn', { days: st.days_left })
                          : t('license.expiredAgo', { days: -st.days_left })}
                        )
                      </>
                    )}
                  </dd>
                  <dt>{t('license.issued')}</dt>
                  <dd>{formatDateTime(lic.issued_at)}</dd>
                  <dt>{t('license.grace')}</dt>
                  <dd>
                    {t('license.graceDays', { days: lic.grace_days })}
                    {st.grace_ends_at && <> · {dateOnly(st.grace_ends_at)}</>}
                  </dd>
                  <dt>{t('license.source')}</dt>
                  <dd>{t(`license.source.${st.source || 'local'}` as MessageKey)}</dd>
                  <dt>{t('license.bound')}</dt>
                  <dd className="mono">
                    {lic.device_ids?.length ? lic.device_ids.join(', ') : t('license.unbound')}
                  </dd>
                  <dt>{t('license.key')}</dt>
                  <dd className="mono">{lic.key_id}</dd>
                  {lic.note && (
                    <>
                      <dt>{t('license.note')}</dt>
                      <dd>{lic.note}</dd>
                    </>
                  )}
                </>
              )}
              {!lic && st.evaluation_ends_at && (
                <>
                  <dt>{t('license.evaluation')}</dt>
                  <dd>
                    {new Date(st.evaluation_ends_at) > new Date()
                      ? t('license.evaluationEnds', { date: dateOnly(st.evaluation_ends_at) })
                      : t('license.evaluationEnded', { date: dateOnly(st.evaluation_ends_at) })}
                  </dd>
                </>
              )}
              <dt>{t('license.deviceId')}</dt>
              <dd className="mono">{st.device_id}</dd>
            </dl>
            <p className="gc-note">{t('license.traffic')}</p>
            {admin && st.source === 'local' && (
              <Button variant="danger" onClick={() => setConfirm(true)}>
                {t('license.remove')}
              </Button>
            )}
          </Card>
          <Card title={t('license.entitlements')}>
            <dl className="gc-kv">
              {st.entitlements.map((e) => (
                <div key={e.feature} style={{ display: 'contents' }}>
                  <dt>{featureLabel(e.feature)}</dt>
                  <dd>
                    {!st.enforced ? (
                      <Badge tone="neutral">{t('license.notEnforced')}</Badge>
                    ) : e.allowed ? (
                      <Badge tone="success">{t('license.allowed')}</Badge>
                    ) : (
                      <Badge tone="danger">{t('license.notAllowed')}</Badge>
                    )}
                    {st.enforced && !e.allowed && e.reason && (
                      <div className="gc-note">{e.reason}</div>
                    )}
                  </dd>
                </div>
              ))}
            </dl>
          </Card>
        </div>
      )}
      {st && admin && (
        <Card title={t('license.install')}>
          <form
            className="gc-stack"
            onSubmit={(e) => {
              e.preventDefault()
              if (text.trim()) install.mutate()
            }}
          >
            <p className="gc-note">{t('license.installHelp')}</p>
            {!lic && <p className="gc-note">{t('license.copyDeviceId')}</p>}
            {install.isError && <Alert tone="danger">{errorMessage(install.error)}</Alert>}
            {installed && <Alert tone="success">{t('license.installed', { id: installed })}</Alert>}
            <label>
              {t('license.file')}{' '}
              <input
                type="file"
                accept=".lic,.json,application/json,text/plain"
                aria-label={t('license.file')}
                onChange={(e) => {
                  const f = e.target.files?.[0]
                  if (f) void f.text().then(setText)
                }}
              />
            </label>
            <Textarea
              label={t('license.text')}
              value={text}
              onChange={(e) => setText(e.target.value)}
              rows={6}
              className="mono"
            />
            <div>
              <Button type="submit" variant="primary" disabled={!text.trim() || install.isPending}>
                {t('license.install')}
              </Button>
            </div>
          </form>
        </Card>
      )}
      <Dialog
        open={confirm}
        title={t('license.removeTitle')}
        onClose={() => setConfirm(false)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setConfirm(false)}>
              {t('common.cancel')}
            </Button>
            <Button variant="danger" onClick={() => remove.mutate()} disabled={remove.isPending}>
              {t('license.remove')}
            </Button>
          </>
        }
      >
        {remove.isError && <Alert tone="danger">{errorMessage(remove.error)}</Alert>}
        <p>{t('license.removeHelp')}</p>
      </Dialog>
    </div>
  )
}
