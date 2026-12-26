import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../../api/client'
import type { ApplianceConfig } from '../../api/appconfig'
import { secrets } from '../../api/endpoints'
import { useWorkingConfig } from '../../api/hooks'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  DataTable,
  Input,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { CandidateBanner, useCanEdit, useSave } from '../network/shared'
import {
  emptyGroup,
  fromDraft,
  groupTone,
  haErrors,
  runPriority,
  stateTone,
  toDraft,
} from './hautil'
import type { GroupDraft, HAConfig, HADraft, HAStatus } from './hautil'

type Group = HAStatus['groups'][number]

const when = (s?: string) => (s ? new Date(s).toLocaleString() : '—')

/** System › High availability: the pair's state and settings (AGT-10, DP-09, ADR-0122). */
export function HighAvailability() {
  const working = useWorkingConfig()
  const status = useQuery({
    queryKey: ['ha'],
    queryFn: () => api<HAStatus>('/api/v1/ha'),
    refetchInterval: 5_000,
    retry: false,
  })
  if (!working.data) return null
  const cfg = working.data.config as ApplianceConfig & { ha?: HAConfig }
  return (
    <div className="gc-stack">
      <CandidateBanner working={working.data} />
      <StatusCard status={status.data} error={status.error} />
      <SettingsCard key={JSON.stringify(cfg.ha ?? {})} cfg={cfg} />
    </div>
  )
}

function StatusCard({ status, error }: { status?: HAStatus; error: unknown }) {
  const columns: Column<Group>[] = [
    {
      id: 'if',
      header: t('ha.interface'),
      accessor: (g) => g.interface,
      cell: (g) => <span className="mono">{g.interface}</span>,
    },
    { id: 'vrid', header: t('ha.vrid'), accessor: (g) => g.vrid, numeric: true },
    {
      id: 'state',
      header: t('ha.groupState'),
      accessor: (g) => g.state,
      cell: (g) => <Badge tone={groupTone(g.state)}>{t(`ha.vr.${g.state}` as MessageKey)}</Badge>,
    },
    {
      id: 'prio',
      header: t('ha.priority'),
      accessor: (g) => g.adjusted_priority,
      numeric: true,
      cell: (g) =>
        g.adjusted_priority === g.priority
          ? String(g.priority)
          : t('ha.priorityAdjusted', { p: g.priority, a: g.adjusted_priority }),
    },
    {
      id: 'vips',
      header: t('ha.vips'),
      accessor: (g) => g.addresses.join(', '),
      cell: (g) => <span className="mono">{g.addresses.join(', ')}</span>,
    },
    {
      id: 'track',
      header: t('ha.track'),
      accessor: (g) => (g.tracked ?? []).join(', '),
      cell: (g) => <span className="mono">{(g.tracked ?? []).join(', ') || '—'}</span>,
    },
  ]
  if (!status) {
    return (
      <Card title={t('ha.status')}>
        {error ? <Alert tone="warning">{t('ha.statusUnavailable')}</Alert> : null}
      </Card>
    )
  }
  const sync = status.sync
  const sessions = status.sessions
  return (
    <Card title={t('ha.status')} subtitle={t('ha.statusSubtitle')}>
      <p>
        <Badge tone={stateTone(status.state)}>{t(`ha.state.${status.state}` as MessageKey)}</Badge>{' '}
        {status.mode !== 'standalone' && (
          <>
            {t(`ha.role.${status.role ?? 'primary'}` as MessageKey)} · {t('ha.peer')}{' '}
            <span className="mono">{status.peer}</span> ·{' '}
            {t('ha.since', { at: when(status.since) })}
          </>
        )}
      </p>
      {status.error && <Alert tone="danger">{status.error}</Alert>}
      {status.state === 'partial' && <Alert tone="warning">{t('ha.partial')}</Alert>}
      {status.mode !== 'standalone' && (
        <>
          <DataTable
            columns={columns}
            rows={status.groups}
            rowKey={(g) => `${g.interface}|${g.vrid}|${g.ipv6}`}
            caption={t('ha.groups')}
            emptyMessage={t('ha.noGroups')}
          />
          {sync && (
            <dl className="gc-kv">
              <dt>{t('ha.sync')}</dt>
              <dd>
                {sync.error ? (
                  <Badge tone="danger">{t('ha.syncError')}</Badge>
                ) : sync.in_sync ? (
                  <Badge tone="success">{t('ha.inSync')}</Badge>
                ) : (
                  <Badge tone="warning">{t('ha.notInSync')}</Badge>
                )}{' '}
                {status.role === 'secondary'
                  ? t('ha.syncSecondary', {
                      at: when(sync.last_received),
                      v: sync.last_applied_version ?? '—',
                    })
                  : t('ha.syncPrimary', { at: when(sync.last_ack), v: sync.peer_version ?? '—' })}
              </dd>
              {sync.error && (
                <>
                  <dt>{t('ha.syncProblem')}</dt>
                  <dd>{sync.error}</dd>
                </>
              )}
            </dl>
          )}
          {sessions && (
            <dl className="gc-kv">
              <dt>{t('ha.sessions')}</dt>
              <dd>
                {sessions.error ? <Badge tone="danger">{t('ha.syncError')}</Badge> : null}{' '}
                {status.state === 'active'
                  ? t('ha.sessionsActive', { n: sessions.known, at: when(sessions.last_full) })
                  : t('ha.sessionsStandby', {
                      n: sessions.imported,
                      r: sessions.refused,
                      at: when(sessions.last_received),
                    })}
              </dd>
              {sessions.error && (
                <>
                  <dt>{t('ha.syncProblem')}</dt>
                  <dd>{sessions.error}</dd>
                </>
              )}
              {sessions.preempt_hold && (
                <>
                  <dt>{t('ha.preemptHold')}</dt>
                  <dd>{t('ha.preemptHoldHint')}</dd>
                </>
              )}
              {sessions.nat && (
                <>
                  <dt>{t('ha.natSessions')}</dt>
                  <dd>
                    {sessions.nat.error ? (
                      <Badge tone="warning">{t('ha.natNotSynced')}</Badge>
                    ) : null}{' '}
                    {status.state === 'active'
                      ? t('ha.natActive', { n: sessions.nat.known })
                      : t('ha.natStandby', { n: sessions.nat.imported, r: sessions.nat.refused })}
                  </dd>
                  {sessions.nat.error && (
                    <>
                      <dt>{t('ha.syncProblem')}</dt>
                      <dd>{sessions.nat.error}</dd>
                    </>
                  )}
                </>
              )}
            </dl>
          )}
          {status.role === 'secondary' && <Alert tone="info">{t('ha.secondaryNote')}</Alert>}
        </>
      )}
    </Card>
  )
}

function SettingsCard({ cfg }: { cfg: ApplianceConfig & { ha?: HAConfig } }) {
  const canEdit = useCanEdit()
  const [d, setD] = useState<HADraft>(() => toDraft(cfg.ha))
  const [saved, setSaved] = useState(false)
  const [keyError, setKeyError] = useState('')
  const { save, busy, error } = useSave(() => setSaved(true))
  const net = cfg.network
  const interfaces = [
    ...(net.interfaces ?? []).filter((i) => !i.management).map((i) => i.name),
    ...(net.vlans ?? []).map((v) => v.name),
    ...(net.bonds ?? []).map((b) => b.name),
    ...(net.bridges ?? []).map((b) => b.name),
  ]
  const errs = haErrors(d, interfaces)
  const err = (k: string) => (errs[k] ? t(`ha.err.${errs[k]}` as MessageKey) : undefined)
  const setGroup = (i: number, patch: Partial<GroupDraft>) =>
    setD({ ...d, groups: d.groups.map((g, k) => (k === i ? { ...g, ...patch } : g)) })
  const submit = async () => {
    setKeyError('')
    setSaved(false)
    let ref = d.pairKeyRef ?? 'secret://ha-pair'
    if (d.enabled && d.pairKey) {
      const id = ref.startsWith('secret://') ? ref.slice(9) : 'ha-pair'
      try {
        await secrets.set(id, d.pairKey)
      } catch (e) {
        setKeyError(e instanceof Error ? e.message : String(e))
        return
      }
      ref = `secret://${id}`
    }
    save([{ op: 'add', path: '/ha', value: fromDraft(d, ref) }])
  }
  const options = interfaces.map((n) => ({ value: n, label: n }))
  return (
    <Card title={t('ha.settings')} subtitle={t('ha.settingsSubtitle')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {keyError && <Alert tone="danger">{keyError}</Alert>}
        {saved && <Alert tone="success">{t('ha.saved')}</Alert>}
        <Checkbox
          label={t('ha.enabled')}
          checked={d.enabled}
          onChange={(e) => setD({ ...d, enabled: e.target.checked })}
          disabled={!canEdit}
        />
        {d.enabled && (
          <>
            <Select
              label={t('ha.roleLabel')}
              hint={t('ha.roleHint')}
              value={d.role}
              onChange={(e) => setD({ ...d, role: e.target.value as HADraft['role'] })}
              options={[
                { value: 'primary', label: t('ha.role.primary') },
                { value: 'secondary', label: t('ha.role.secondary') },
              ]}
              disabled={!canEdit}
            />
            <Input
              label={t('ha.peerAddr')}
              hint={t('ha.peerAddrHint')}
              value={d.peerAddr}
              onChange={(e) => setD({ ...d, peerAddr: e.target.value })}
              error={err('peer')}
              disabled={!canEdit}
            />
            <Input
              label={t('ha.pairKey')}
              hint={t('ha.pairKeyHint')}
              type="password"
              autoComplete="new-password"
              value={d.pairKey}
              placeholder={d.pairKeyRef ? t('notify.passwordKept') : ''}
              onChange={(e) => setD({ ...d, pairKey: e.target.value })}
              error={err('key')}
              disabled={!canEdit}
            />
            <h3>{t('ha.groups')}</h3>
            {errs.groups && <Alert tone="warning">{t('ha.err.groupsRequired')}</Alert>}
            {d.groups.map((g, i) => (
              <fieldset key={i} className="gc-fieldset">
                <legend>{t('ha.groupN', { n: i + 1 })}</legend>
                <Select
                  label={t('ha.interface')}
                  value={g.interface}
                  placeholder={t('ha.choose')}
                  onChange={(e) => setGroup(i, { interface: e.target.value })}
                  options={options}
                  error={err(`g${i}.interface`)}
                  disabled={!canEdit}
                />
                <Input
                  label={t('ha.vrid')}
                  hint={t('ha.vridHint')}
                  inputMode="numeric"
                  value={g.vrid}
                  onChange={(e) => setGroup(i, { vrid: e.target.value })}
                  error={err(`g${i}.vrid`)}
                  disabled={!canEdit}
                />
                <Input
                  label={t('ha.vips')}
                  hint={t('ha.vipsHint')}
                  value={g.vips}
                  onChange={(e) => setGroup(i, { vips: e.target.value })}
                  error={err(`g${i}.vips`)}
                  disabled={!canEdit}
                />
                <Input
                  label={t('ha.priority')}
                  hint={t('ha.priorityHint', { p: runPriority(g, d.role) })}
                  inputMode="numeric"
                  value={g.priority}
                  placeholder="200"
                  onChange={(e) => setGroup(i, { priority: e.target.value })}
                  error={err(`g${i}.priority`)}
                  disabled={!canEdit}
                />
                <Checkbox
                  label={t('ha.preempt')}
                  checked={g.preempt}
                  onChange={(e) => setGroup(i, { preempt: e.target.checked })}
                  disabled={!canEdit}
                />
                <Input
                  label={t('ha.advert')}
                  hint={t('ha.advertHint')}
                  inputMode="numeric"
                  value={g.advertisementMs}
                  placeholder="1000"
                  onChange={(e) => setGroup(i, { advertisementMs: e.target.value })}
                  error={err(`g${i}.advert`)}
                  disabled={!canEdit}
                />
                <Input
                  label={t('ha.track')}
                  hint={t('ha.trackHint')}
                  value={g.track}
                  onChange={(e) => setGroup(i, { track: e.target.value })}
                  error={err(`g${i}.track`)}
                  disabled={!canEdit}
                />
                <Input
                  label={t('ha.unicastPeers')}
                  hint={t('ha.unicastPeersHint')}
                  value={g.peers}
                  onChange={(e) => setGroup(i, { peers: e.target.value })}
                  error={err(`g${i}.peers`)}
                  disabled={!canEdit}
                />
                {canEdit && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setD({ ...d, groups: d.groups.filter((_, k) => k !== i) })}
                  >
                    {t('ha.removeGroup', { n: i + 1 })}
                  </Button>
                )}
              </fieldset>
            ))}
            {canEdit && (
              <Button
                size="sm"
                onClick={() =>
                  setD({
                    ...d,
                    groups: [
                      ...d.groups,
                      emptyGroup(Math.max(0, ...d.groups.map((g) => Number(g.vrid) || 0)) + 1),
                    ],
                  })
                }
              >
                {t('ha.addGroup')}
              </Button>
            )}
          </>
        )}
        {canEdit && (
          <div>
            <Button
              variant="primary"
              onClick={submit}
              disabled={busy || Object.keys(errs).length > 0}
            >
              {t('ha.save')}
            </Button>
          </div>
        )}
      </div>
    </Card>
  )
}
