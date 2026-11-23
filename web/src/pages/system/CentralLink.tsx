import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { system } from '../../api/endpoints'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Badge, Button, Card, Dialog, Textarea } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from './util'

/** Link to Gencore Central and the local override (AGT-07, ADR-0023). */
export function CentralLink() {
  const qc = useQueryClient()
  const { can } = useAuth()
  const q = useQuery({ queryKey: ['system', 'central'], queryFn: system.central })
  const [dialog, setDialog] = useState<'on' | 'off' | null>(null)
  const [reason, setReason] = useState('')
  const set = useMutation({
    mutationFn: (enabled: boolean) => system.setOverride(enabled, reason.trim()),
    onSuccess: (info) => {
      qc.setQueryData(['system', 'central'], info)
      setDialog(null)
      setReason('')
    },
  })
  const info = q.data
  const link = info?.link
  const override = link?.local_override
  const admin = can('system:reset')

  return (
    <div className="gc-stack">
      {q.isError && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      {info && !info.enrolled && <Alert tone="info">{t('centralLink.notEnrolled')}</Alert>}
      {override && (
        <Alert
          tone="warning"
          title={t('centralLink.overrideOn')}
          actions={
            admin && (
              <Button size="sm" onClick={() => setDialog('off')}>
                {t('centralLink.turnOff')}
              </Button>
            )
          }
        >
          {t('centralLink.overrideSince', {
            since: formatDateTime(override.since),
            by: override.by,
          })}
          {override.reason && (
            <>
              {' '}
              {t('centralLink.reason')}: {override.reason}
            </>
          )}
        </Alert>
      )}
      {link && (
        <div className="gc-grid gc-grid--2">
          <Card title={t('centralLink.title')} subtitle={t('centralLink.subtitle')}>
            <dl className="gc-kv">
              <dt>{t('centralLink.url')}</dt>
              <dd className="mono">{link.central_url}</dd>
              <dt>{t('centralLink.deviceId')}</dt>
              <dd className="mono">{link.device_id}</dd>
              <dt>{t('centralLink.lastContact')}</dt>
              <dd>
                {link.last_contact && !link.last_contact.startsWith('0001-')
                  ? formatDateTime(link.last_contact)
                  : t('centralLink.never')}
                {link.last_error && (
                  <>
                    {' '}
                    <Badge tone="danger">{link.last_error}</Badge>
                  </>
                )}
              </dd>
              <dt>{t('centralLink.certExpires')}</dt>
              <dd>{formatDateTime(link.cert_not_after)}</dd>
            </dl>
          </Card>
          <Card title={t('centralLink.config')}>
            <dl className="gc-kv">
              <dt>{t('centralLink.applied')}</dt>
              <dd>{link.applied_version ? `v${link.applied_version}` : t('centralLink.none')}</dd>
              {!!link.pending_version && (
                <>
                  <dt>{t('centralLink.pending')}</dt>
                  <dd>
                    v{link.pending_version} <Badge tone="info">{t('centralLink.confirming')}</Badge>
                  </dd>
                </>
              )}
              {!!link.failed_version && (
                <>
                  <dt>{t('centralLink.failed')}</dt>
                  <dd>
                    v{link.failed_version} <Badge tone="danger">{t('centralLink.rejected')}</Badge>
                  </dd>
                </>
              )}
              <dt>{t('centralLink.override')}</dt>
              <dd>
                {override ? (
                  <Badge tone="warning">{t('centralLink.on')}</Badge>
                ) : (
                  <Badge tone="success">{t('centralLink.off')}</Badge>
                )}
              </dd>
            </dl>
            <p className="gc-note">{t('centralLink.overrideHelp')}</p>
            {admin && !override && (
              <Button variant="danger" onClick={() => setDialog('on')}>
                {t('centralLink.turnOn')}
              </Button>
            )}
          </Card>
        </div>
      )}
      <Dialog
        open={dialog !== null}
        title={dialog === 'on' ? t('centralLink.onTitle') : t('centralLink.offTitle')}
        onClose={() => setDialog(null)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setDialog(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant={dialog === 'on' ? 'danger' : 'primary'}
              onClick={() => set.mutate(dialog === 'on')}
              disabled={set.isPending}
            >
              {dialog === 'on' ? t('centralLink.turnOn') : t('centralLink.turnOff')}
            </Button>
          </>
        }
      >
        {set.isError && <Alert tone="danger">{errorMessage(set.error)}</Alert>}
        {dialog === 'on' ? (
          <>
            <p>{t('centralLink.onHelp')}</p>
            <Textarea
              label={t('centralLink.reason')}
              hint={t('centralLink.reasonHint')}
              value={reason}
              onChange={(e) => setReason(e.target.value.replace(/[\r\n]/g, ' '))}
              maxLength={256}
              rows={2}
            />
          </>
        ) : (
          <p>{t('centralLink.offHelp')}</p>
        )}
      </Dialog>
    </div>
  )
}
