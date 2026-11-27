import { useState } from 'react'
import type { Action, LogMode } from '../../api/policy'
import type { ApplianceConfig } from '../../api/appconfig'
import { Alert, Button, Card, Checkbox, Input, Select } from '../../design/components'
import { t } from '../../i18n'
import { useCanEdit, useSave } from '../network/shared'
import { ACTIONS, LOG_MODES, usePolicy } from './common'

export function Defaults() {
  const data = usePolicy()
  if (!data) return null
  const d = data.policy.defaults
  const cp = data.config.security?.control_plane
  return (
    <div className="gc-stack">
      <DefaultsForm key={JSON.stringify(d)} action={d.inter_zone_action} log={d.log ?? 'none'} />
      <ControlPlaneForm key={JSON.stringify(cp ?? {})} config={data.config} />
    </div>
  )
}

/** Control-plane policing (FW-06, ADR-0041): security.control_plane. */
function ControlPlaneForm({ config }: { config: ApplianceConfig }) {
  const canEdit = useCanEdit()
  const cp = config.security?.control_plane ?? {}
  const [off, setOff] = useState(!!cp.disabled)
  const [rate, setRate] = useState(cp.rate_pps ? String(cp.rate_pps) : '')
  const [saved, setSaved] = useState(false)
  const { save, busy, error } = useSave(() => setSaved(true))
  const rateNum = rate === '' ? 0 : Number(rate)
  const bad = rate !== '' && (!Number.isInteger(rateNum) || rateNum < 100 || rateNum > 10_000_000)
  const value = { ...(off ? { disabled: true } : {}), ...(rateNum ? { rate_pps: rateNum } : {}) }
  return (
    <Card title={t('policy.controlPlane')} subtitle={t('policy.controlPlaneSub')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
        <Checkbox
          label={t('policy.controlPlaneOff')}
          checked={off}
          onChange={(e) => setOff(e.target.checked)}
          disabled={!canEdit}
        />
        {!off && (
          <Input
            label={t('policy.controlPlaneRate')}
            inputMode="numeric"
            value={rate}
            placeholder="10000"
            onChange={(e) => setRate(e.target.value.replace(/\D/g, ''))}
            error={bad ? t('policy.controlPlaneRange') : undefined}
            disabled={!canEdit}
          />
        )}
        {canEdit && (
          <div className="gc-form__actions">
            <Button
              variant="primary"
              disabled={busy || bad}
              onClick={() => {
                setSaved(false)
                save([
                  config.security
                    ? { op: 'add', path: '/security/control_plane', value }
                    : { op: 'add', path: '/security', value: { control_plane: value } },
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
