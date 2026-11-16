import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import { saveBlob } from '../../api/client'
import { system } from '../../api/endpoints'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Button, Card } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from './util'

const CONTENTS = [
  'support.item.versions',
  'support.item.config',
  'support.item.audit',
  'support.item.hardware',
  'support.item.engines',
  'support.item.logs',
  'support.item.vpp',
] as const

export function Support() {
  const { can } = useAuth()
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const download = useMutation({
    mutationFn: system.supportBundle,
    onSuccess: ({ blob, name }) => {
      saveBlob(blob, name)
      setNotice({ tone: 'success', text: t('backup.downloaded', { name }) })
    },
    onError: (e) => setNotice({ tone: 'danger', text: errorMessage(e) }),
  })
  return (
    <Card title={t('system.support')} subtitle={t('support.subtitle')}>
      <div className="gc-form">
        {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
        <p>{t('support.contents')}</p>
        <ul>
          {CONTENTS.map((k) => (
            <li key={k}>{t(k)}</li>
          ))}
        </ul>
        <Alert tone="info">{t('support.redaction')}</Alert>
        {can('system:backup') ? (
          <div className="gc-form__actions">
            <Button
              variant="primary"
              onClick={() => download.mutate()}
              disabled={download.isPending}
            >
              {download.isPending ? t('support.collecting') : t('support.download')}
            </Button>
          </div>
        ) : (
          <p className="gc-note">{t('support.adminOnly')}</p>
        )}
      </div>
    </Card>
  )
}
