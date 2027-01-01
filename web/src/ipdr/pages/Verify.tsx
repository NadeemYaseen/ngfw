import { useMutation } from '@tanstack/react-query'
import { Alert, Card, Input, PageHeader } from '../../design/components'
import { t } from '../../i18n'
import { errorText, useIPDR, useMe } from '../client'
import type { Verdict } from '../types'
import { useTime } from '../view'

/** Checks whether an evidence file somebody shows is the one made here, unchanged. */
export function Verify() {
  const api = useIPDR()
  const me = useMe()
  const time = useTime()
  const check = useMutation({
    mutationFn: (f: File) =>
      api.call<Verdict>('/verify', {
        method: 'POST',
        raw: { body: f, contentType: 'application/json' },
      }),
  })
  const v = check.data
  return (
    <div className="ipdr-stack">
      <PageHeader title={t('ipdr.nav.verify')} subtitle={t('ipdr.verify.subtitle')} />
      <Card>
        <Input
          label={t('ipdr.verify.file')}
          hint={t('ipdr.verify.hint')}
          type="file"
          accept=".json,application/json"
          onChange={(e) => {
            const f = e.target.files?.[0]
            if (f) check.mutate(f)
          }}
        />
      </Card>
      {check.isError && <Alert tone="danger">{errorText(check.error)}</Alert>}
      {v && (
        <Alert
          tone={v.valid ? 'success' : 'danger'}
          title={t(v.valid ? 'ipdr.verify.valid' : 'ipdr.verify.invalid')}
        >
          <p>{v.detail}</p>
          {v.valid && (
            <p>
              {t('ipdr.verify.facts', { by: v.by ?? '', at: time(v.created) })}{' '}
              {v.case && t('ipdr.caseNo', { n: v.case })}{' '}
              {t(v.known ? 'ipdr.verify.known' : 'ipdr.verify.unknown')}
            </p>
          )}
        </Alert>
      )}
      <Card title={t('ipdr.verify.key')} subtitle={t('ipdr.verify.keyHelp')}>
        <dl className="ipdr-who" style={{ marginBottom: 0 }}>
          <div>
            <dt>{t('ipdr.verify.keyId')}</dt>
            <dd className="mono">{me.key_id}</dd>
          </div>
          <div>
            <dt>{t('ipdr.verify.publicKey')}</dt>
            <dd className="mono">{me.public_key}</dd>
          </div>
        </dl>
      </Card>
    </div>
  )
}
