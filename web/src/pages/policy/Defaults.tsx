import { useState } from 'react'
import type { Action, LogMode } from '../../api/policy'
import { Alert, Button, Card, Select } from '../../design/components'
import { t } from '../../i18n'
import { useCanEdit, useSave } from '../network/shared'
import { ACTIONS, LOG_MODES, usePolicy } from './common'

export function Defaults() {
  const data = usePolicy()
  if (!data) return null
  const d = data.policy.defaults
  return <DefaultsForm key={JSON.stringify(d)} action={d.inter_zone_action} log={d.log ?? 'none'} />
}

function DefaultsForm({
  action: initialAction,
  log: initialLog,
}: {
  action: Action
  log: LogMode
}) {
  const canEdit = useCanEdit()
  const [action, setAction] = useState<Action>(initialAction)
  const [log, setLog] = useState<LogMode>(initialLog)
  const [saved, setSaved] = useState(false)
  const { save, busy, error } = useSave(() => setSaved(true))
  const changed = action !== initialAction || log !== initialLog
  return (
    <Card title={t('policy.defaults')} subtitle={t('policy.defaultsSub')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
        {action === 'allow' && <Alert tone="warning">{t('policy.allowDefaultWarning')}</Alert>}
        <div className="gc-form__row">
          <Select
            label={t('policy.interZone')}
            value={action}
            onChange={(e) => setAction(e.target.value as Action)}
            options={ACTIONS}
            disabled={!canEdit}
          />
          <Select
            label={t('policy.logging')}
            value={log}
            onChange={(e) => setLog(e.target.value as LogMode)}
            options={LOG_MODES}
            disabled={!canEdit}
          />
        </div>
        {canEdit && (
          <div className="gc-form__actions">
            <Button
              variant="primary"
              disabled={busy || !changed}
              onClick={() => {
                setSaved(false)
                save([
                  {
                    op: 'replace',
                    path: '/policy/defaults',
                    value:
                      log === 'none'
                        ? { inter_zone_action: action }
                        : { inter_zone_action: action, log },
                  },
                ])
              }}
            >
              {t('network.saveToCandidate')}
            </Button>
          </div>
        )}
      </div>
    </Card>
  )
}
