import { useState } from 'react'
import type { Action, LogMode, PolicyDefaults, SessionTimeouts } from '../../api/policy'
import type { ApplianceConfig } from '../../api/appconfig'
import { useDenyLog, useGfwV2 } from '../../api/hooks'
import type { FloodClass, GfwV2Connection, ZoneFlood } from '../../api/types'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Button, Card, Checkbox, DataTable, Input, Select } from '../../design/components'
import type { Column } from '../../design/components/DataTable'
import { formatNumber, formatTime, t } from '../../i18n'
import { useCanEdit, useSave } from '../network/shared'
import { ACTIONS, LOG_MODES, usePolicy } from './common'

export function Defaults() {
  const data = usePolicy()
  if (!data) return null
  const d = data.policy.defaults
  const cp = data.config.security?.control_plane
  return (
    <div className="gc-stack">
      <DefaultsForm key={JSON.stringify(d)} defaults={d} />
      <TimeoutsForm
        key={JSON.stringify(d.session_timeouts ?? {})}
        initial={d.session_timeouts ?? {}}
      />
      <NatLimitForm key={d.nat_session_limit ?? 0} initial={d.nat_session_limit} />
      <DenyLogCard />
      <FirewallV2Card key={data.config.security?.firewall_engine ?? 'v1'} config={data.config} />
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

const v2Columns: Column<GfwV2Connection>[] = [
  {
    id: 'conn',
    header: t('policy.v2Connection'),
    accessor: (c) => `${c.src} → ${c.dst}`,
    cell: (c) => (
      <span className="mono">
        {c.src} → {c.dst} (
        {c.proto === 6
          ? 'TCP'
          : c.proto === 17
            ? 'UDP'
            : c.proto === 1 || c.proto === 58
              ? 'ICMP'
              : c.proto}
        )
      </span>
    ),
  },
  { id: 'zones', header: t('policy.v2Zones'), accessor: (c) => `${c.src_zone} → ${c.dst_zone}` },
  {
    id: 'origin',
    header: t('policy.v2Origin'),
    accessor: (c) => c.rule_name || c.origin,
    cell: (c) =>
      c.origin === 'default' || c.origin.startsWith('intra:')
        ? t('policy.v2Default')
        : c.rule_name || c.origin,
  },
  {
    id: 'at',
    header: t('policy.v2When'),
    accessor: (c) => c.at,
    cell: (c) => formatTime(c.at),
    sortable: true,
  },
]

/** The session firewall v2 (ADR-0130): the engine setting (security.firewall_engine) and, in
 *  shadow mode, what v2 judged and would deny while v1 enforces. */
function FirewallV2Card({ config }: { config: ApplianceConfig }) {
  const canEdit = useCanEdit()
  const q = useGfwV2(useAuth().can('analytics:read'))
  const s = q.data
  const [engine, setEngine] = useState(config.security?.firewall_engine ?? 'v1')
  const [saved, setSaved] = useState(false)
  const { save, busy, error } = useSave(() => setSaved(true))
  const current = config.security?.firewall_engine ?? 'v1'
  return (
    <Card title={t('policy.v2')} subtitle={t('policy.v2Sub')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
        <Select
          label={t('policy.v2Engine')}
          value={engine}
          onChange={(e) => setEngine(e.target.value as 'v1' | 'v2-shadow' | 'v2')}
          disabled={!canEdit}
          options={[
            { value: 'v1', label: t('policy.v2EngineV1') },
            { value: 'v2-shadow', label: t('policy.v2EngineShadow') },
            { value: 'v2', label: t('policy.v2EngineEnforce') },
          ]}
        />
        {engine === 'v2' && current !== 'v2' && (
          <Alert tone="info">{t('policy.v2EnforceHint')}</Alert>
        )}
        {canEdit && engine !== current && (
          <div className="gc-form__actions">
            <Button
              variant="primary"
              disabled={busy}
              onClick={() => {
                setSaved(false)
                const value = engine === 'v1' ? undefined : engine
                save([
                  config.security
                    ? value
                      ? { op: 'add', path: '/security/firewall_engine', value }
                      : { op: 'remove', path: '/security/firewall_engine' }
                    : { op: 'add', path: '/security', value: { firewall_engine: value } },
                ])
              }}
            >
              {t('network.saveToCandidate')}
            </Button>
          </div>
        )}
      </div>
      {s && current !== 'v1' && !s.available && (
        <Alert tone="warning">{t('policy.v2Unavailable')}</Alert>
      )}
      {s && s.available && s.mode !== 'off' && (
        <>
          {s.unjudged.table_full > 0 && (
            <Alert tone="warning">
              {t('policy.v2TableFull', {
                n: formatNumber(s.unjudged.table_full),
                max: formatNumber(s.max_sessions),
              })}
            </Alert>
          )}
          <dl className="gc-kv">
            <dt>{t('policy.v2Judged')}</dt>
            <dd>{formatNumber(s.judged)}</dd>
            <dt>{t('policy.v2Allowed')}</dt>
            <dd>
              {formatNumber(s.allow_rule)} / {formatNumber(s.allow_default)}
            </dd>
            <dt>{t(s.mode === 'enforce' ? 'policy.v2DeniedEnforce' : 'policy.v2Denied')}</dt>
            <dd>
              {formatNumber(s.deny_rule)} / {formatNumber(s.deny_default)}
            </dd>
            {s.mode === 'enforce' && (
              <>
                <dt>{t('policy.v2DenyState')}</dt>
                <dd>{formatNumber(s.deny_state)}</dd>
                <dt>{t('policy.v2Stateless')}</dt>
                <dd>
                  {formatNumber(s.stateless.judged)} / {formatNumber(s.stateless.denied)}
                </dd>
              </>
            )}
            <dt>{t('policy.v2NoZone')}</dt>
            <dd>{formatNumber(s.no_zone)}</dd>
            <dt>{t('policy.v2Table')}</dt>
            <dd>{formatNumber(s.max_sessions)}</dd>
          </dl>
          {s.flood.length > 0 && <FloodState zones={s.flood} />}
          <h4>{t('policy.v2DeniedTitle')}</h4>
          <DataTable
            columns={v2Columns}
            rows={s.denied}
            rowKey={(c) => `${c.src}-${c.dst}-${c.proto}-${c.at}`}
            emptyMessage={t('policy.v2DeniedEmpty')}
            initialSort={{ column: 'at', dir: 'desc' }}
            maxHeight={320}
          />
        </>
      )}
    </Card>
  )
}

const FLOOD_LABEL = { syn: 'TCP SYN', udp: 'UDP', icmp: 'ICMP' } as const

/** The zones' flood protection now (FW-06, ADR-0134): alarms first, then each zone's classes. */
function FloodState({ zones }: { zones: ZoneFlood[] }) {
  const cls = (z: ZoneFlood) =>
    (['syn', 'udp', 'icmp'] as const)
      .map((k) => [k, z[k]] as [keyof typeof FLOOD_LABEL, FloodClass])
      .filter(([, c]) => c.maximum)
  return (
    <>
      <h4>{t('policy.v2Flood')}</h4>
      {zones.flatMap((z) =>
        cls(z)
          .filter(([, c]) => c.alarming)
          .map(([k, c]) => (
            <Alert tone="warning" key={`${z.zone}-${k}`}>
              {t('policy.v2FloodAlarm', {
                zone: z.zone,
                cls: FLOOD_LABEL[k],
                rate: formatNumber(c.alarm ?? 0),
              })}
            </Alert>
          )),
      )}
      <dl className="gc-kv">
        {zones.map((z) => (
          <div key={z.zone} style={{ display: 'contents' }}>
            {cls(z).map(([k, c]) => (
              <div key={k} style={{ display: 'contents' }}>
                <dt>
                  {z.zone}: {FLOOD_LABEL[k]}
                </dt>
                <dd>
                  {formatNumber(c.rate)} / {formatNumber(c.maximum ?? 0)} ·{' '}
                  {t('policy.v2FloodDropped')} {formatNumber(c.dropped)}
                </dd>
              </div>
            ))}
            {z.max_sessions_per_source ? (
              <>
                <dt>
                  {z.zone}: {t('policy.v2FloodSource')}
                </dt>
                <dd>{formatNumber(z.source_drops)}</dd>
              </>
            ) : null}
          </div>
        ))}
      </dl>
    </>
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

function DefaultsForm({ defaults }: { defaults: PolicyDefaults }) {
  const canEdit = useCanEdit()
  const initialAction = defaults.inter_zone_action
  const initialLog = defaults.log ?? 'none'
  const initialOff = defaults.disabled_algs ?? []
  const [action, setAction] = useState<Action>(initialAction)
  const [log, setLog] = useState<LogMode>(initialLog)
  const [algOff, setAlgOff] = useState<Array<'ftp' | 'tftp'>>(initialOff)
  const [saved, setSaved] = useState(false)
  const { save, busy, error } = useSave(() => setSaved(true))
  const changed =
    action !== initialAction ||
    log !== initialLog ||
    [...algOff].sort().join() !== [...initialOff].sort().join()
  const toggleAlg = (a: 'ftp' | 'tftp', on: boolean) =>
    setAlgOff(on ? algOff.filter((x) => x !== a) : [...algOff, a])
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
        <fieldset className="gc-fieldset">
          <legend>{t('policy.algs')}</legend>
          <p className="gc-note">{t('policy.algsHint')}</p>
          <Checkbox
            label={t('policy.algFtp')}
            checked={!algOff.includes('ftp')}
            onChange={(e) => toggleAlg('ftp', e.target.checked)}
            disabled={!canEdit}
          />
          <Checkbox
            label={t('policy.algTftp')}
            checked={!algOff.includes('tftp')}
            onChange={(e) => toggleAlg('tftp', e.target.checked)}
            disabled={!canEdit}
          />
        </fieldset>
        {canEdit && (
          <div className="gc-form__actions">
            <Button
              variant="primary"
              disabled={busy || !changed}
              onClick={() => {
                setSaved(false)
                // The other defaults (session timeouts) are kept as they are.
                const rest = { ...defaults }
                delete rest.log
                delete rest.disabled_algs
                save([
                  {
                    op: 'replace',
                    path: '/policy/defaults',
                    value: {
                      ...rest,
                      inter_zone_action: action,
                      ...(log === 'none' ? {} : { log }),
                      ...(algOff.length ? { disabled_algs: algOff } : {}),
                    },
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

/** The timeouts and their defaults and limits in seconds, as pkg/policy checks them. */
const TIMEOUTS: Array<{ key: keyof SessionTimeouts; def: number; min: number; max: number }> = [
  { key: 'tcp_established', def: 7440, min: 60, max: 86400 },
  { key: 'tcp_closing', def: 240, min: 10, max: 3600 },
  { key: 'udp', def: 120, min: 10, max: 3600 },
  { key: 'icmp', def: 60, min: 5, max: 600 },
]

/** Connection timeouts (ADR-0065): policy.defaults.session_timeouts. */
function TimeoutsForm({ initial }: { initial: SessionTimeouts }) {
  const canEdit = useCanEdit()
  const [vals, setVals] = useState<Record<string, string>>(
    Object.fromEntries(TIMEOUTS.map((f) => [f.key, initial[f.key] ? String(initial[f.key]) : ''])),
  )
  const [saved, setSaved] = useState(false)
  const { save, busy, error } = useSave(() => setSaved(true))
  const bad = (f: (typeof TIMEOUTS)[number]) => {
    const v = vals[f.key]
    return v !== '' && (Number(v) < f.min || Number(v) > f.max)
  }
  const value: SessionTimeouts = Object.fromEntries(
    TIMEOUTS.filter((f) => vals[f.key] !== '').map((f) => [f.key, Number(vals[f.key])]),
  )
  return (
    <Card title={t('policy.timeouts')} subtitle={t('policy.timeoutsSub')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
        <div className="gc-form__row">
          {TIMEOUTS.map((f) => (
            <Input
              key={f.key}
              label={t(`policy.timeout.${f.key}` as 'policy.timeout.udp')}
              inputMode="numeric"
              value={vals[f.key]}
              placeholder={String(f.def)}
              onChange={(e) => setVals({ ...vals, [f.key]: e.target.value.replace(/\D/g, '') })}
              error={bad(f) ? t('policy.timeoutRange', { min: f.min, max: f.max }) : undefined}
              hint={
                vals[f.key] !== '' && Number(vals[f.key]) < f.def
                  ? t('policy.timeoutBelowRFC', { min: f.def })
                  : undefined
              }
              disabled={!canEdit}
            />
          ))}
        </div>
        <p className="gc-note">{t('policy.timeoutsNote')}</p>
        {canEdit && (
          <div className="gc-form__actions">
            <Button
              variant="primary"
              disabled={busy || TIMEOUTS.some(bad)}
              onClick={() => {
                setSaved(false)
                save(
                  Object.keys(value).length
                    ? [{ op: 'add', path: '/policy/defaults/session_timeouts', value }]
                    : initial && Object.keys(initial).length
                      ? [{ op: 'remove', path: '/policy/defaults/session_timeouts' }]
                      : [],
                )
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

const NAT_LIMIT = { min: 1000, max: 262144 }

/** NAT session limit (FW-03): policy.defaults.nat_session_limit, per data-plane thread. */
function NatLimitForm({ initial }: { initial?: number }) {
  const canEdit = useCanEdit()
  const [val, setVal] = useState(initial ? String(initial) : '')
  const [saved, setSaved] = useState(false)
  const { save, busy, error } = useSave(() => setSaved(true))
  const bad = val !== '' && (Number(val) < NAT_LIMIT.min || Number(val) > NAT_LIMIT.max)
  return (
    <Card title={t('policy.natLimit')} subtitle={t('policy.natLimitSub')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
        <Input
          label={t('policy.natLimitLabel')}
          inputMode="numeric"
          value={val}
          placeholder={String(NAT_LIMIT.max)}
          onChange={(e) => setVal(e.target.value.replace(/\D/g, ''))}
          error={
            bad
              ? t('policy.natLimitRange', {
                  min: formatNumber(NAT_LIMIT.min),
                  max: formatNumber(NAT_LIMIT.max),
                })
              : undefined
          }
          disabled={!canEdit}
        />
        <p className="gc-note">{t('policy.natLimitNote')}</p>
        {canEdit && (
          <div className="gc-form__actions">
            <Button
              variant="primary"
              disabled={busy || bad}
              onClick={() => {
                setSaved(false)
                save(
                  val !== ''
                    ? [
                        {
                          op: 'add',
                          path: '/policy/defaults/nat_session_limit',
                          value: Number(val),
                        },
                      ]
                    : initial
                      ? [{ op: 'remove', path: '/policy/defaults/nat_session_limit' }]
                      : [],
                )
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
