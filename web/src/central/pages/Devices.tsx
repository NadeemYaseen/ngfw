import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router'
import { Badge, Card, DataTable, PageHeader, StatTile } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { formatDateTime } from '../../pages/system/util'
import { api } from '../api'
import type { Device } from '../api'
import { configBadge, haBadge, isOnline } from './deviceState'

export function Devices() {
  const devices = useQuery({
    queryKey: ['central', 'devices'],
    queryFn: api.devices,
    refetchInterval: 30_000,
  })
  const groups = useQuery({ queryKey: ['central', 'groups'], queryFn: api.groups })
  const groupName = new Map((groups.data ?? []).map((g) => [g.id, g.name]))
  const rows = devices.data ?? []
  const online = rows.filter((d) => isOnline(d)).length
  const attention = rows.filter(
    (d) =>
      d.awaiting_approval || d.config.drift || d.config.status === 'failed' || !d.health.healthy,
  ).length

  const columns: Column<Device>[] = [
    {
      id: 'name',
      header: t('central.devices.name'),
      accessor: (d) => d.name,
      sortable: true,
      cell: (d) => <Link to={`/devices/${d.id}`}>{d.name}</Link>,
    },
    {
      id: 'group',
      header: t('central.devices.group'),
      accessor: (d) => (d.group_id ? (groupName.get(d.group_id) ?? '') : ''),
      sortable: true,
    },
    {
      id: 'state',
      header: t('central.devices.state'),
      accessor: (d) => (d.awaiting_approval ? 'approval' : d.status),
      cell: (d) =>
        d.awaiting_approval ? (
          <Badge tone="warning">{t('central.devices.awaitingApproval')}</Badge>
        ) : d.status === 'active' ? (
          <Badge tone={isOnline(d) ? 'success' : 'danger'}>
            {isOnline(d) ? t('central.devices.online') : t('central.devices.offline')}
          </Badge>
        ) : (
          <Badge>{d.status}</Badge>
        ),
    },
    {
      id: 'ha',
      header: t('central.ha.column'),
      accessor: (d) => (d.ha ? `${d.ha.role} ${d.ha.state}` : ''),
      cell: (d) => {
        const b = haBadge(d)
        return b ? <Badge tone={b.tone}>{b.label}</Badge> : '–'
      },
    },
    {
      id: 'config',
      header: t('central.devices.config'),
      accessor: (d) => d.config.status,
      cell: (d) => {
        const b = configBadge(d)
        return (
          <>
            <Badge tone={b.tone}>{b.label}</Badge>
            {d.local_override && <Badge tone="warning">{t('central.override.badge')}</Badge>}
          </>
        )
      },
    },
    {
      id: 'version',
      header: t('central.devices.agent'),
      accessor: (d) => d.agent_version,
      cell: (d) => <span className="mono">{d.agent_version || '–'}</span>,
    },
    {
      id: 'seen',
      header: t('central.devices.lastSeen'),
      accessor: (d) => d.last_seen ?? '',
      sortable: true,
      cell: (d) => formatDateTime(d.last_seen ?? undefined),
    },
  ]

  return (
    <>
      <PageHeader title={t('central.devices.title')} subtitle={t('central.devices.subtitle')} />
      <div className="gc-grid gc-grid--stats">
        <StatTile label={t('central.devices.total')} value={String(rows.length)} />
        <StatTile label={t('central.devices.online')} value={String(online)} />
        <StatTile label={t('central.devices.attention')} value={String(attention)} />
      </div>
      <Card flush>
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(d) => d.id}
          loading={devices.isLoading}
          caption={t('central.devices.title')}
          emptyMessage={t('central.devices.empty')}
          initialSort={{ column: 'name', dir: 'asc' }}
        />
      </Card>
    </>
  )
}
