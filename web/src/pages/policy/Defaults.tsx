import { useState } from 'react'
import type { Action, LogMode } from '../../api/policy'
import type { ApplianceConfig } from '../../api/appconfig'
import { useDenyLog } from '../../api/hooks'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Button, Card, Checkbox, Input, Select } from '../../design/components'
import { formatNumber, t } from '../../i18n'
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
      <DenyLogCard />
      <ControlPlaneForm key={JSON.stringify(cp ?? {})} config={data.config} />
    </div>
  )
}

/** What the data plane does with denied connections (gfw, ADR-0056): whether they are logged,
 *  and how many were recorded, deduplicated and held back by the rate limit. */
function DenyLogCard() {
  const q = useDenyLog(useAuth().can('analytics:read'))
  const s = q.data
  if (!s) return null
  return (
    <Card title={t('policy.denyLog')} subtitle={t('policy.denyLogSub')}>
      {!s.available ? (
        <Alert tone="warning">{t('policy.denyLogUnavailable')}</Alert>
      ) : !s.enabled ? (
        <p className="gc-note">{t('policy.denyLogOff')}</p>
      ) : (
        <>
          {!s.export_ready && <Alert tone="warning">{t('policy.denyLogNoExport')}</Alert>}
          <dl className="gc-kv">
            <dt>{t('policy.denyLogLogged')}</dt>
            <dd>{formatNumber(s.logged)}</dd>
            <dt>{t('policy.denyLogDeduplicated')}</dt>
            <dd>{formatNumber(s.deduplicated)}</dd>
            <dt>{t('policy.denyLogRateLimited')}</dt>
            <dd>
              {formatNumber(s.rate_limited + s.inspect_skipped)}
              {s.rate_limited + s.inspect_skipped > 0 && (
                <span className="gc-note">
                  {' '}
                  {t('policy.denyLogLimit', { rate: formatNumber(s.records_per_second) })}
                </span>
              )}
            </dd>
            <dt>{t('policy.denyLogNotLogged')}</dt>
            <dd>{formatNumber(s.not_logged)}</dd>
          </dl>
        </>
      )}
    </Card>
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
            hint={t('policy.logDefaultHint')}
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
