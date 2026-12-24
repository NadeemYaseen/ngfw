import { useState } from 'react'
import { compact, ptr } from '../../api/appconfig'
import type {
  AccessControl as AccessControlCfg,
  ApplianceConfig,
  CaptivePortal,
} from '../../api/appconfig'
import { secrets } from '../../api/endpoints'
import type { Problem } from '../../api/types'
import {
  Alert,
  Badge,
  Button,
  Card,
  CheckList,
  Dialog,
  Input,
  Select,
  Textarea,
} from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { problemsUnder, useSave } from '../network/shared'
import { errorMessage } from '../system/util'

const MODES: Array<{ value: NonNullable<AccessControlCfg['mode']>; key: MessageKey }> = [
  { value: 'approval_or_portal', key: 'nac.modeBoth' },
  { value: 'approval', key: 'nac.modeApproval' },
  { value: 'portal', key: 'nac.modePortal' },
]

const ADDR4 = /^\d{1,3}(\.\d{1,3}){3}$|^[0-9a-fA-F:]*:[0-9a-fA-F:.]*$/

/** Policy › Users › Network access control: the zones, the mode and the portal (ADR-0112). */
export function AccessControl({
  cfg,
  canEdit,
  problems,
}: {
  cfg: ApplianceConfig
  canEdit: boolean
  problems: Problem[]
}) {
  const ac = cfg.identity?.access_control
  const [editing, setEditing] = useState(false)
  const off = useSave()
  const probs = problemsUnder(problems, '/identity/access_control')
  const mode = MODES.find((m) => m.value === (ac?.mode ?? 'approval_or_portal'))
  return (
    <Card
      title={t('nac.title')}
      subtitle={t('nac.subtitle')}
      actions={
        canEdit && (
          <span className="gc-toolbar" style={{ marginBottom: 0 }}>
            {ac && (
              <Button
                size="sm"
                variant="danger"
                disabled={off.busy}
                onClick={() =>
                  off.save([{ op: 'remove', path: ptr('identity', 'access_control') }])
                }
              >
                {t('nac.turnOff')}
              </Button>
            )}
            <Button size="sm" variant="primary" onClick={() => setEditing(true)}>
              {ac ? t('common.edit') : t('nac.turnOn')}
            </Button>
          </span>
        )
      }
    >
      {off.error && <Alert tone="danger">{off.error}</Alert>}
      {probs.map((p) => (
        <Alert key={p.path + p.code} tone={p.severity === 'error' ? 'danger' : 'warning'}>
          {p.message}
        </Alert>
      ))}
      {ac ? (
        <dl className="gc-kv">
          <dt>{t('nac.zones')}</dt>
          <dd>
            {ac.zones.map((z) => (
              <Badge key={z}>{z}</Badge>
            ))}
          </dd>
          <dt>{t('nac.mode')}</dt>
          <dd>{mode ? t(mode.key) : ac.mode}</dd>
          <dt>{t('nac.exempt')}</dt>
          <dd>{(ac.exempt ?? []).join(', ') || '—'}</dd>
          {ac.mode !== 'approval' && (
            <>
              <dt>{t('nac.signIn')}</dt>
              <dd>
                {[
                  (ac.portal?.directory_groups ?? []).length > 0 &&
                    t('nac.signInGroups', {
                      groups: (ac.portal?.directory_groups ?? []).join(', '),
                    }),
                  (ac.portal?.radius ?? []).length > 0 &&
                    t('nac.signInRadius', {
                      servers: (ac.portal?.radius ?? []).map((r) => r.address).join(', '),
                    }),
                ]
                  .filter(Boolean)
                  .join('; ') || '—'}
              </dd>
              <dt>{t('nac.session')}</dt>
              <dd>{t('nac.hours', { n: (ac.portal?.session_minutes ?? 480) / 60 })}</dd>
            </>
          )}
        </dl>
      ) : (
        <p>{t('nac.offExplain')}</p>
      )}
      {editing && <AccessDialog cfg={cfg} onClose={() => setEditing(false)} />}
    </Card>
  )
}

function AccessDialog({ cfg, onClose }: { cfg: ApplianceConfig; onClose: () => void }) {
  const cur = cfg.identity?.access_control
  const p = cur?.portal
  const [zones, setZones] = useState<string[]>(cur?.zones ?? [])
  const [mode, setMode] = useState<NonNullable<AccessControlCfg['mode']>>(
    cur?.mode ?? 'approval_or_portal',
  )
  const [exempt, setExempt] = useState<string[]>(cur?.exempt ?? [])
  const [title, setTitle] = useState(p?.title ?? '')
  const [message, setMessage] = useState(p?.message ?? '')
  const [terms, setTerms] = useState(p?.terms ?? '')
  const [hours, setHours] = useState(String((p?.session_minutes ?? 480) / 60))
  const [groups, setGroups] = useState<string[]>(p?.directory_groups ?? [])
  const [radAddr, setRadAddr] = useState(p?.radius?.[0]?.address ?? '')
  const [radSecret, setRadSecret] = useState('')
  const [secretErr, setSecretErr] = useState<string | null>(null)
  const { save, busy, error } = useSave(onClose)
  const portal = mode !== 'approval'
  const h = Number(hours)
  const hoursBad = portal && (!Number.isFinite(h) || h * 60 < 5 || h * 60 > 43200)
  const radBad = radAddr !== '' && !ADDR4.test(radAddr)
  // A new RADIUS server needs its shared secret; a kept one keeps its stored secret.
  const radNeedsSecret = radAddr !== '' && radAddr !== p?.radius?.[0]?.address && radSecret === ''
  const nobody = portal && groups.length === 0 && radAddr === ''
  const zoneNames = (cfg.policy?.zones ?? []).map((z) => z.name)
  const objects = (cfg.policy?.address_objects ?? []).map((o) => o.name)
  const groupNames = ['*', ...(cfg.identity?.groups ?? []).map((g) => g.name)]

  const submit = async () => {
    setSecretErr(null)
    let radius: CaptivePortal['radius']
    if (portal && radAddr) {
      let ref = p?.radius?.[0]?.secret ?? ''
      if (radSecret) {
        const id = `portal-radius-${radAddr.replace(/[^a-zA-Z0-9]/g, '-')}`
        try {
          await secrets.set(id, radSecret)
        } catch (e) {
          setSecretErr(errorMessage(e))
          return
        }
        ref = `secret://${id}`
      }
      radius = [compact({ address: radAddr, port: p?.radius?.[0]?.port, secret: ref })]
    }
    const value: AccessControlCfg = compact({
      zones,
      mode: mode === 'approval_or_portal' ? undefined : mode,
      exempt: exempt.length ? exempt : undefined,
      portal: portal
        ? compact({
            title: title.trim() || undefined,
            message: message.trim() || undefined,
            terms: terms.trim() || undefined,
            session_minutes: Math.round(h * 60) === 480 ? undefined : Math.round(h * 60),
            directory_groups: groups.length ? groups : undefined,
            radius,
          })
        : undefined,
    })
    save([
      cfg.identity
        ? { op: 'add', path: ptr('identity', 'access_control'), value }
        : { op: 'add', path: '/identity', value: { access_control: value } },
    ])
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={t('nac.title')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button
            variant="primary"
            disabled={busy || zones.length === 0 || hoursBad || radBad || radNeedsSecret || nobody}
            onClick={() => void submit()}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {(error || secretErr) && <Alert tone="danger">{error ?? secretErr}</Alert>}
        <p>{t('nac.explain')}</p>
        <CheckList
          label={t('nac.zones')}
          options={zoneNames.map((z) => ({ value: z }))}
          value={zones}
          onChange={setZones}
          hint={t('nac.zonesHint')}
        />
        <Select
          label={t('nac.mode')}
          value={mode}
          onChange={(e) => setMode(e.target.value as NonNullable<AccessControlCfg['mode']>)}
          options={MODES.map((m) => ({ value: m.value, label: t(m.key) }))}
        />
        <CheckList
          label={t('nac.exempt')}
          options={objects.map((o) => ({ value: o }))}
          value={exempt}
          onChange={setExempt}
          hint={t('nac.exemptHint')}
          emptyLabel={t('nac.none')}
        />
        {portal && (
          <>
            <Input
              label={t('nac.pageTitle')}
              value={title}
              maxLength={80}
              placeholder={t('access.title')}
              onChange={(e) => setTitle(e.target.value)}
            />
            <Textarea
              label={t('nac.message')}
              value={message}
              maxLength={2000}
              rows={3}
              onChange={(e) => setMessage(e.target.value)}
            />
            <Textarea
              label={t('nac.terms')}
              value={terms}
              maxLength={8000}
              rows={4}
              hint={t('nac.termsHint')}
              onChange={(e) => setTerms(e.target.value)}
            />
            <Input
              label={t('nac.sessionHours')}
              type="number"
              min={0.1}
              max={720}
              step="any"
              value={hours}
              onChange={(e) => setHours(e.target.value)}
              error={hoursBad ? t('nac.hoursBad') : undefined}
            />
            <CheckList
              label={t('nac.groups')}
              options={groupNames.map((g) => ({
                value: g,
                label: g === '*' ? t('nac.allUsers') : g,
              }))}
              value={groups}
              onChange={setGroups}
              hint={t('nac.groupsHint')}
              emptyLabel={t('nac.none')}
            />
            <div className="gc-form__row">
              <Input
                label={t('nac.radius')}
                value={radAddr}
                placeholder="10.0.0.5"
                onChange={(e) => setRadAddr(e.target.value.trim())}
                error={radBad ? t('block.badAddr') : undefined}
              />
              <Input
                label={t('nac.radiusSecret')}
                type="password"
                value={radSecret}
                autoComplete="new-password"
                hint={p?.radius?.[0] ? t('nac.radiusSecretKeep') : undefined}
                onChange={(e) => setRadSecret(e.target.value)}
                error={radNeedsSecret ? t('nac.radiusSecretNeeded') : undefined}
              />
            </div>
            {nobody && <Alert tone="warning">{t('nac.nobody')}</Alert>}
          </>
        )}
      </div>
    </Dialog>
  )
}
