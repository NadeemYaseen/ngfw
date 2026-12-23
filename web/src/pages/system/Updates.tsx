import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { system } from '../../api/endpoints'
import type { InstalledClass, UpdateResult } from '../../api/types'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Badge, Button, Card, DataTable, Dialog } from '../../design/components'
import type { BadgeTone, Column } from '../../design/components'
import { formatBytes, t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { OsUpdate } from './OsUpdate'
import { UpdateServer } from './UpdateServer'
import { errorMessage, formatDateTime } from './util'

const STATES = ['downloading', 'installing', 'installed', 'failed', 'rejected']

const stateTone = (s: string): BadgeTone =>
  s === 'installed' ? 'success' : s === 'failed' ? 'danger' : s === 'rejected' ? 'warning' : 'info'
const stateLabel = (s: string) => (STATES.includes(s) ? t(`updates.state.${s}` as MessageKey) : s)

const installedColumns: Column<InstalledClass>[] = [
  { id: 'class', header: t('updates.class'), accessor: (c) => c.class, sortable: true },
  {
    id: 'version',
    header: t('updates.version'),
    accessor: (c) => c.version,
    cell: (c) => <span className="mono">{c.version}</span>,
  },
  {
    id: 'targets',
    header: t('updates.target'),
    accessor: (c) => (c.targets ?? []).join(', '),
    cell: (c) => <span className="mono">{(c.targets ?? []).join(', ')}</span>,
  },
  {
    id: 'at',
    header: t('updates.installedAt'),
    accessor: (c) => c.installed_at,
    cell: (c) => formatDateTime(c.installed_at),
  },
]

const historyColumns: Column<UpdateResult>[] = [
  {
    id: 'at',
    header: t('table.time'),
    accessor: (r) => r.at,
    sortable: true,
    cell: (r) => formatDateTime(r.at),
  },
  {
    id: 'target',
    header: t('updates.target'),
    accessor: (r) => r.target,
    cell: (r) => <span className="mono">{r.target}</span>,
  },
  {
    id: 'version',
    header: t('updates.version'),
    accessor: (r) => r.version ?? '',
    cell: (r) => <span className="mono">{r.version ?? ''}</span>,
  },
  {
    id: 'state',
    header: t('updates.result'),
    accessor: (r) => r.state,
    cell: (r) => (
      <>
        <Badge tone={stateTone(r.state)}>{stateLabel(r.state)}</Badge>
        {r.reboot_pending && <Badge tone="warning">{t('updates.needsReboot')}</Badge>}
      </>
    ),
  },
  { id: 'detail', header: t('updates.detail'), accessor: (r) => r.detail ?? '' },
  { id: 'attempts', header: t('updates.attempts'), accessor: (r) => r.attempts, numeric: true },
]

/** Software updates from Central rollouts or the update server (AGT-08, ADR-0022, ADR-0085). */
export function Updates() {
  const { can } = useAuth()
  const [confirm, setConfirm] = useState(false)
  const [rebooting, setRebooting] = useState(false)
  const q = useQuery({
    queryKey: ['system', 'updates'],
    queryFn: system.updates,
    // Poll quickly while an update is being applied.
    refetchInterval: (query) => (query.state.data?.status?.current ? 5_000 : 30_000),
  })
  const reboot = useMutation({
    mutationFn: system.rebootForUpdate,
    onSuccess: () => {
      setConfirm(false)
      setRebooting(true)
    },
    onError: () => setConfirm(false),
  })
  const info = q.data
  const st = info?.status
  const cur = st?.current

  return (
    <div className="gc-stack">
      <OsUpdate />
      {q.isError && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      {reboot.isError && <Alert tone="danger">{errorMessage(reboot.error)}</Alert>}
      {rebooting && <Alert tone="info">{t('updates.rebooting')}</Alert>}
      {info && !info.enabled && (
        <Alert tone="info">
          {t('updates.off')} {info.reason}
        </Alert>
      )}
      {st?.reboot_pending && !rebooting && (
        <Alert tone="warning">
          {t('updates.rebootPending')} {!st.can_reboot && t('updates.noRebootCommand')}
          {st.can_reboot && can('system:reset') && (
            <Button size="sm" variant="primary" onClick={() => setConfirm(true)}>
              {t('updates.rebootNow')}
            </Button>
          )}
        </Alert>
      )}
      {st && (
        <div className="gc-grid gc-grid--2">
          <Card title={t('updates.title')} subtitle={t('updates.subtitle')}>
            <dl className="gc-kv">
              <dt>{t('updates.agentVersion')}</dt>
              <dd className="mono">{st.agent_version || '—'}</dd>
              <dt>{t('updates.compatible')}</dt>
              <dd className="mono">{st.compatible || t('updates.noRauc')}</dd>
              <dt>{t('updates.classes')}</dt>
              <dd>{(st.classes ?? []).join(', ') || '—'}</dd>
              <dt>{t('updates.bootedAt')}</dt>
              <dd>{formatDateTime(st.booted_at)}</dd>
            </dl>
          </Card>
          <Card title={t('updates.current')}>
            {cur ? (
              <dl className="gc-kv">
                <dt>{t('updates.target')}</dt>
                <dd className="mono">{cur.target}</dd>
                <dt>{t('updates.version')}</dt>
                <dd className="mono">
                  {cur.class} {cur.version}
                </dd>
                <dt>{t('updates.result')}</dt>
                <dd>
                  <Badge tone="info">{stateLabel(cur.state)}</Badge>
                </dd>
                <dt>{t('updates.size')}</dt>
                <dd>{formatBytes(cur.length)}</dd>
                <dt>{t('updates.startedAt')}</dt>
                <dd>{formatDateTime(cur.started_at)}</dd>
              </dl>
            ) : (
              <p className="gc-note">{t('updates.idle')}</p>
            )}
          </Card>
        </div>
      )}
      {info?.mirror && <UpdateServer mirror={info.mirror} />}
      {st && (
        <Card title={t('updates.installed')} flush>
          <DataTable
            columns={installedColumns}
            rows={st.installed ?? []}
            rowKey={(c) => c.class}
            caption={t('updates.installed')}
            emptyMessage={t('updates.noneInstalled')}
          />
        </Card>
      )}
      {st && (
        <Card title={t('updates.history')} flush>
          <DataTable
            columns={historyColumns}
            rows={st.history ?? []}
            rowKey={(r) => `${r.rollout_id}|${r.target}`}
            caption={t('updates.history')}
            emptyMessage={t('updates.noHistory')}
          />
        </Card>
      )}
      <Dialog
        open={confirm}
        title={t('updates.rebootTitle')}
        onClose={() => setConfirm(false)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setConfirm(false)}>
              {t('common.cancel')}
            </Button>
            <Button variant="danger" onClick={() => reboot.mutate()} disabled={reboot.isPending}>
              {t('updates.rebootNow')}
            </Button>
          </>
        }
      >
        <p>{t('updates.rebootHelp')}</p>
      </Dialog>
    </div>
  )
}
