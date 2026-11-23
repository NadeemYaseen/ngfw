import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useParams } from 'react-router'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Dialog,
  PageHeader,
  StatTile,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { can } from '../access'
import { api } from '../api'
import type { RolloutDetail as Detail, RolloutDevice, RolloutStage } from '../api'
import { useCentralAuth } from '../auth'
import {
  deviceStateLabel,
  deviceTone,
  formatMinutes,
  rolloutLabel,
  rolloutTone,
  weekdayLabel,
} from './releaseState'

type Action = 'pause' | 'resume' | 'cancel'

function stageBadge(d: Detail, i: number) {
  if (d.status === 'completed' || i < d.stage)
    return <Badge tone="success">{t('central.rollouts.stageDone')}</Badge>
  if (i === d.stage && (d.status === 'running' || d.status === 'paused'))
    return <Badge tone={rolloutTone(d.status)}>{t('central.rollouts.stageCurrent')}</Badge>
  return <Badge>{t('central.rollouts.stageWaiting')}</Badge>
}

/** One rollout: stage progress, device counts, per-device status and pause/resume/cancel. */
export function RolloutDetail() {
  const { id = '' } = useParams()
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const ro = useQuery({
    queryKey: ['central', 'rollout', id],
    queryFn: () => api.rollout(id),
    refetchInterval: (q) =>
      q.state.data && (q.state.data.status === 'running' || q.state.data.status === 'paused')
        ? 15_000
        : false,
  })
  const groups = useQuery({ queryKey: ['central', 'groups'], queryFn: api.groups })
  const [confirmCancel, setConfirmCancel] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const act = useMutation({
    mutationFn: (a: Action) => api.transitionRollout(id, a),
    onSuccess: () => {
      setConfirmCancel(false)
      setNotice(null)
      void qc.invalidateQueries({ queryKey: ['central', 'rollout', id] })
      void qc.invalidateQueries({ queryKey: ['central', 'rollouts'] })
    },
    onError: (e) => {
      setConfirmCancel(false)
      setNotice(errorMessage(e))
    },
  })
  const d = ro.data
  const live = d && (d.status === 'running' || d.status === 'paused')
  const operator = can(me, 'operator')
  const admin = can(me, 'admin')

  const stageCols: Column<RolloutStage & { i: number }>[] = [
    { id: 'n', header: '#', accessor: (s) => s.i + 1, numeric: true },
    {
      id: 'percent',
      header: t('central.rollouts.devicesPercent'),
      accessor: (s) => s.percent,
      numeric: true,
      cell: (s) => `${s.percent}%`,
    },
    {
      id: 'soak',
      header: t('central.rollouts.soak'),
      accessor: (s) => s.soak_minutes,
      cell: (s) => formatMinutes(s.soak_minutes),
    },
    { id: 'state', header: '', accessor: (s) => s.i, cell: (s) => d && stageBadge(d, s.i) },
  ]
  const deviceCols: Column<RolloutDevice>[] = [
    {
      id: 'name',
      header: t('central.devices.name'),
      accessor: (x) => x.device_name,
      sortable: true,
      cell: (x) => <Link to={`/devices/${x.device_id}`}>{x.device_name}</Link>,
    },
    {
      id: 'state',
      header: t('central.rollouts.statusCol'),
      accessor: (x) => x.state,
      sortable: true,
      cell: (x) => (
        <>
          <Badge tone={deviceTone(x.state)}>{deviceStateLabel(x.state)}</Badge>
          {x.reboot_pending && <Badge tone="warning">{t('central.rollouts.rebootPending')}</Badge>}
        </>
      ),
    },
    {
      id: 'version',
      header: t('central.releases.version'),
      accessor: (x) => x.version,
      cell: (x) => <span className="mono">{x.version}</span>,
    },
    { id: 'detail', header: t('central.rollouts.detail'), accessor: (x) => x.detail },
    {
      id: 'updated',
      header: t('central.rollouts.updated'),
      accessor: (x) => x.updated_at,
      sortable: true,
      cell: (x) => formatDateTime(x.updated_at),
    },
  ]

  if (ro.error)
    return (
      <>
        <PageHeader
          title={t('central.rollouts.title')}
          subtitle={<Link to="/releases">{t('central.releases.title')}</Link>}
        />
        <Alert tone="danger">{errorMessage(ro.error)}</Alert>
      </>
    )
  const w = d?.maintenance_window
  const scope = d?.group_id
    ? (groups.data?.find((g) => g.id === d.group_id)?.name ?? d.group_id)
    : t('central.rollouts.allDevices')
  return (
    <>
      <PageHeader
        title={d?.name ?? t('common.loading')}
        subtitle={<Link to="/releases">{t('central.releases.title')}</Link>}
        actions={
          live && (
            <>
              {operator && d.status === 'running' && (
                <Button onClick={() => act.mutate('pause')} disabled={act.isPending}>
                  {t('central.rollouts.pause')}
                </Button>
              )}
              {operator && d.status === 'paused' && (
                <Button
                  variant="primary"
                  onClick={() => act.mutate('resume')}
                  disabled={act.isPending}
                >
                  {t('central.rollouts.resume')}
                </Button>
              )}
              {admin && (
                <Button variant="danger" onClick={() => setConfirmCancel(true)}>
                  {t('central.rollouts.cancel')}
                </Button>
              )}
            </>
          )
        }
      />
      {notice && <Alert tone="danger">{notice}</Alert>}
      {d && (
        <>
          <p className="gc-note">
            <Badge tone={rolloutTone(d.status)}>{rolloutLabel(d.status)}</Badge>{' '}
            <span className="mono">{d.target}</span> · {t('central.rollouts.what')}: {d.class}{' '}
            {d.version} · {t('central.rollouts.scope')}: {scope} ·{' '}
            {t('central.rollouts.createdBy', { by: d.created_by })} {formatDateTime(d.created_at)}
          </p>
          {d.status_reason && (
            <Alert tone={d.status === 'paused' ? 'warning' : 'info'}>{d.status_reason}</Alert>
          )}
          <div className="gc-grid gc-grid--stats">
            <StatTile label={t('central.rollouts.eligible')} value={d.summary.eligible} />
            <StatTile label={t('central.rollouts.inStage')} value={d.summary.in_stage} />
            <StatTile label={t('central.rollouts.device.installed')} value={d.summary.installed} />
            <StatTile label={t('central.rollouts.inProgress')} value={d.summary.in_progress} />
            <StatTile label={t('central.rollouts.device.pending')} value={d.summary.pending} />
            <StatTile label={t('central.rollouts.device.failed')} value={d.summary.failed} />
            <StatTile label={t('central.rollouts.device.rejected')} value={d.summary.rejected} />
          </div>
          <div className="gc-grid gc-grid--2">
            <Card title={t('central.rollouts.stages')} flush>
              <DataTable
                columns={stageCols}
                rows={d.stages.map((s, i) => ({ ...s, i }))}
                rowKey={(s) => String(s.i)}
                caption={t('central.rollouts.stages')}
              />
            </Card>
            <Card title={t('central.rollouts.policy')}>
              <dl className="gc-kv">
                <dt>{t('central.rollouts.maxFailures')}</dt>
                <dd>{d.max_failures}</dd>
                <dt>{t('central.rollouts.maxFailurePercent')}</dt>
                <dd>
                  {d.max_failure_percent ? `${d.max_failure_percent}%` : t('central.rollouts.off')}
                </dd>
                <dt>{t('central.rollouts.window')}</dt>
                <dd>
                  {w
                    ? t('central.rollouts.windowText', {
                        days: w.days.map(weekdayLabel).join(', '),
                        start: w.start,
                        duration: formatMinutes(w.duration_minutes),
                        zone: w.time_zone,
                      })
                    : t('central.rollouts.anyTime')}
                </dd>
                <dt>{t('central.rollouts.reboot')}</dt>
                <dd>{d.reboot ? t('central.rollouts.yes') : t('central.rollouts.no')}</dd>
                <dt>{t('central.rollouts.downgrade')}</dt>
                <dd>{d.allow_downgrade ? t('central.rollouts.yes') : t('central.rollouts.no')}</dd>
              </dl>
            </Card>
          </div>
          <Card title={t('central.rollouts.devices')} flush>
            <DataTable
              columns={deviceCols}
              rows={d.devices}
              rowKey={(x) => x.device_id}
              caption={t('central.rollouts.devices')}
              emptyMessage={t('central.rollouts.noDevices')}
            />
          </Card>
        </>
      )}
      <Dialog
        open={confirmCancel}
        title={t('central.rollouts.cancelTitle', { name: d?.name ?? '' })}
        onClose={() => setConfirmCancel(false)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setConfirmCancel(false)}>
              {t('central.rollouts.keep')}
            </Button>
            <Button variant="danger" onClick={() => act.mutate('cancel')} disabled={act.isPending}>
              {t('central.rollouts.cancelConfirm')}
            </Button>
          </>
        }
      >
        <p>{t('central.rollouts.cancelHelp')}</p>
      </Dialog>
    </>
  )
}
