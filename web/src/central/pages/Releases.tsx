import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router'
import { Alert, Badge, Button, Card, DataTable, PageHeader, Tabs } from '../../design/components'
import type { Column } from '../../design/components'
import { ApiError } from '../../api/client'
import { formatBytes, t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { can } from '../access'
import { api } from '../api'
import type { ReleaseRole, ReleaseTarget, Rollout } from '../api'
import { useCentralAuth } from '../auth'
import { RolloutDialog } from './RolloutDialog'
import { rolloutLabel, rolloutTone } from './releaseState'

/** Roles whose signature lapses within this many days are flagged. */
const EXPIRY_WARN_DAYS = 7

function expiryBadge(r: ReleaseRole, now: number) {
  const left = (new Date(r.expires_at).getTime() - now) / 86_400_000
  if (left < 0) return <Badge tone="danger">{t('central.releases.expired')}</Badge>
  if (left < EXPIRY_WARN_DAYS)
    return <Badge tone="warning">{t('central.releases.expiresSoon')}</Badge>
  return <Badge tone="success">{t('central.releases.valid')}</Badge>
}

/** Release repository, published targets and staged rollouts (CEN-05, ADR-0022). */
export function Releases() {
  const qc = useQueryClient()
  const navigate = useNavigate()
  const { me } = useCentralAuth()
  const admin = can(me, 'admin')
  const status = useQuery({ queryKey: ['central', 'release-status'], queryFn: api.releaseStatus })
  const targets = useQuery({
    queryKey: ['central', 'release-targets'],
    queryFn: api.releaseTargets,
  })
  const rollouts = useQuery({
    queryKey: ['central', 'rollouts'],
    queryFn: api.rollouts,
    refetchInterval: 30_000,
  })
  const groups = useQuery({ queryKey: ['central', 'groups'], queryFn: api.groups })
  const [dialog, setDialog] = useState<{ target?: string } | null>(null)
  const [now] = useState(() => Date.now())

  const unavailable =
    status.error instanceof ApiError && status.error.code === 'release.unavailable'
  const groupName = new Map((groups.data ?? []).map((g) => [g.id, g.name]))
  // Before init-release and the root install, targets answer 409; the warning below covers it.
  const expected = (e: unknown) =>
    e instanceof ApiError &&
    (e.code === 'release.unavailable' || e.code === 'release.not_initialised')
  const loadError = [status.error, targets.error, rollouts.error].find((e) => e && !expected(e))

  const rolloutCols: Column<Rollout>[] = [
    {
      id: 'name',
      header: t('central.rollouts.name'),
      accessor: (r) => r.name,
      sortable: true,
      cell: (r) => <Link to={`/releases/rollouts/${r.id}`}>{r.name}</Link>,
    },
    {
      id: 'status',
      header: t('central.rollouts.statusCol'),
      accessor: (r) => r.status,
      cell: (r) => <Badge tone={rolloutTone(r.status)}>{rolloutLabel(r.status)}</Badge>,
    },
    {
      id: 'what',
      header: t('central.rollouts.what'),
      accessor: (r) => `${r.class} ${r.version}`,
      cell: (r) => (
        <span className="mono">
          {r.class} {r.version}
        </span>
      ),
    },
    {
      id: 'scope',
      header: t('central.rollouts.scope'),
      accessor: (r) =>
        r.group_id ? (groupName.get(r.group_id) ?? r.group_id) : t('central.rollouts.allDevices'),
    },
    {
      id: 'stage',
      header: t('central.rollouts.stage'),
      accessor: (r) => r.stage,
      cell: (r) =>
        t('central.rollouts.stageOf', {
          n: Math.min(r.stage + 1, r.stages.length),
          total: r.stages.length,
          percent: r.stages[Math.min(r.stage, r.stages.length - 1)]?.percent ?? 0,
        }),
    },
    {
      id: 'created',
      header: t('central.rollouts.created'),
      accessor: (r) => r.created_at,
      sortable: true,
      cell: (r) => formatDateTime(r.created_at),
    },
  ]
  const targetCols: Column<ReleaseTarget>[] = [
    {
      id: 'path',
      header: t('central.releases.path'),
      accessor: (x) => x.path,
      sortable: true,
      cell: (x) => <span className="mono">{x.path}</span>,
    },
    { id: 'class', header: t('central.releases.class'), accessor: (x) => x.custom.class },
    {
      id: 'version',
      header: t('central.releases.version'),
      accessor: (x) => x.custom.version,
      cell: (x) => <span className="mono">{x.custom.version}</span>,
    },
    { id: 'channel', header: t('central.releases.channel'), accessor: (x) => x.custom.channel },
    {
      id: 'size',
      header: t('central.releases.size'),
      accessor: (x) => x.length,
      numeric: true,
      cell: (x) => formatBytes(x.length),
    },
    {
      id: 'available',
      header: t('central.releases.artefact'),
      accessor: (x) => (x.available ? 1 : 0),
      cell: (x) =>
        x.available ? (
          <Badge tone="success">{t('central.releases.uploaded')}</Badge>
        ) : (
          <Badge tone="warning">{t('central.releases.missing')}</Badge>
        ),
    },
    {
      id: 'actions',
      header: '',
      accessor: (x) => x.path,
      cell: (x) =>
        admin && x.available ? (
          <Button size="sm" variant="ghost" onClick={() => setDialog({ target: x.path })}>
            {t('central.releases.rollOut')}
          </Button>
        ) : null,
    },
  ]
  const roleCols: Column<ReleaseRole>[] = [
    { id: 'role', header: t('central.releases.role'), accessor: (r) => r.role },
    {
      id: 'version',
      header: t('central.releases.version'),
      accessor: (r) => r.version,
      numeric: true,
    },
    {
      id: 'expires',
      header: t('central.releases.expires'),
      accessor: (r) => r.expires_at,
      cell: (r) => (
        <>
          {formatDateTime(r.expires_at)} {expiryBadge(r, now)}
        </>
      ),
    },
    { id: 'by', header: t('central.releases.by'), accessor: (r) => r.created_by },
    {
      id: 'at',
      header: t('central.releases.at'),
      accessor: (r) => r.created_at,
      cell: (r) => formatDateTime(r.created_at),
    },
  ]

  if (unavailable)
    return (
      <>
        <PageHeader title={t('central.releases.title')} />
        <Alert tone="info">{t('central.releases.unavailable')}</Alert>
      </>
    )
  const st = status.data
  return (
    <>
      <PageHeader
        title={t('central.releases.title')}
        subtitle={t('central.releases.subtitle')}
        actions={
          admin &&
          st?.configured && (
            <Button variant="primary" onClick={() => setDialog({})}>
              {t('central.rollouts.new')}
            </Button>
          )
        }
      />
      {loadError && <Alert tone="danger">{errorMessage(loadError)}</Alert>}
      {st && !st.configured && <Alert tone="warning">{t('central.releases.notInitialised')}</Alert>}
      <Tabs
        items={[
          {
            id: 'rollouts',
            label: t('central.rollouts.title'),
            content: (
              <Card flush>
                <DataTable
                  columns={rolloutCols}
                  rows={rollouts.data ?? []}
                  rowKey={(r) => r.id}
                  loading={rollouts.isLoading}
                  caption={t('central.rollouts.title')}
                  emptyMessage={t('central.rollouts.empty')}
                />
              </Card>
            ),
          },
          {
            id: 'targets',
            label: t('central.releases.targets'),
            content: (
              <Card flush>
                <DataTable
                  columns={targetCols}
                  rows={targets.data ?? []}
                  rowKey={(x) => x.path}
                  loading={targets.isLoading}
                  caption={t('central.releases.targets')}
                  emptyMessage={t('central.releases.noTargets')}
                />
              </Card>
            ),
          },
          {
            id: 'repository',
            label: t('central.releases.repository'),
            content: (
              <Card
                flush
                title={t('central.releases.repository')}
                subtitle={
                  st?.online_key_id && (
                    <>
                      {t('central.releases.onlineKey')}{' '}
                      <span className="mono">{st.online_key_id}</span>
                    </>
                  )
                }
              >
                <DataTable
                  columns={roleCols}
                  rows={st?.roles ?? []}
                  rowKey={(r) => r.role}
                  loading={status.isLoading}
                  caption={t('central.releases.repository')}
                  emptyMessage={t('central.releases.noRoles')}
                />
              </Card>
            ),
          },
        ]}
      />
      {dialog && (
        <RolloutDialog
          initialTarget={dialog.target}
          onClose={() => setDialog(null)}
          onCreated={(r) => {
            setDialog(null)
            void qc.invalidateQueries({ queryKey: ['central', 'rollouts'] })
            void navigate(`/releases/rollouts/${r.id}`)
          }}
        />
      )}
    </>
  )
}
