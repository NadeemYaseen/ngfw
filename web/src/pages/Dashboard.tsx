import { useMemo } from 'react'
import { TimeSeriesChart, TopNBarChart } from '../design/charts'
import { Badge, Card, DataTable, PageHeader, SeverityBadge, StatTile } from '../design/components'
import type { Column } from '../design/components'
import { formatBits, formatBytes, formatNumber, formatTime, t } from '../i18n'
import { recentAlerts, throughputSeries, topApps, topClients } from './sampleData'
import type { SampleAlert } from './sampleData'

const alertColumns: Column<SampleAlert>[] = [
  {
    id: 'ts',
    header: t('table.time'),
    accessor: (r) => r.ts,
    cell: (r) => <span className="mono">{formatTime(r.ts)}</span>,
    sortable: true,
    width: 110,
  },
  {
    id: 'severity',
    header: t('table.severity'),
    accessor: (r) => r.severity,
    cell: (r) => <SeverityBadge severity={r.severity} />,
    sortable: true,
    width: 110,
  },
  { id: 'signature', header: t('table.signature'), accessor: (r) => r.signature, sortable: true },
  {
    id: 'src',
    header: t('table.source'),
    accessor: (r) => r.src,
    cell: (r) => <span className="mono">{r.src}</span>,
  },
  {
    id: 'dst',
    header: t('table.destination'),
    accessor: (r) => r.dst,
    cell: (r) => <span className="mono">{r.dst}</span>,
  },
  {
    id: 'action',
    header: t('table.action'),
    accessor: (r) => r.action,
    cell: (r) => <Badge tone={r.action === 'drop' ? 'danger' : 'neutral'}>{r.action}</Badge>,
    width: 90,
  },
]

export function Dashboard() {
  const series = useMemo(() => throughputSeries(), [])
  const current = series.reduce((sum, s) => sum + (s.points.at(-1)?.[1] ?? 0), 0)
  return (
    <>
      <PageHeader title={t('dashboard.title')} subtitle={t('dashboard.subtitle')} />
      <p className="gc-note" role="note">
        {t('app.sampleData')}
      </p>

      <div className="gc-grid gc-grid--stats">
        <StatTile label={t('dashboard.throughput')} value={formatBits(current)} delta={4.2} />
        <StatTile label={t('dashboard.sessions')} value={formatNumber(184_320)} delta={-1.3} />
        <StatTile label={t('dashboard.newSessions')} value={formatNumber(2_410)} />
        <StatTile
          label={t('dashboard.alerts24h')}
          value={formatNumber(37)}
          delta={12.5}
          deltaInverted
        />
        <StatTile
          label={t('dashboard.blocked24h')}
          value={formatNumber(1_206)}
          delta={-8.1}
          deltaInverted
        />
        <StatTile label={t('dashboard.cpu')} value="31%" meta={t('dashboard.lastHour')} />
      </div>

      <Card title={t('dashboard.trafficByZone')} subtitle={t('dashboard.lastHour')}>
        <TimeSeriesChart
          series={series}
          stacked
          valueFormatter={formatBits}
          ariaLabel={`${t('dashboard.trafficByZone')}, ${t('dashboard.lastHour')}`}
        />
      </Card>

      <div className="gc-grid gc-grid--2" style={{ marginTop: 'var(--space-4)' }}>
        <Card title={t('dashboard.topApps')}>
          <TopNBarChart
            items={topApps}
            valueFormatter={formatBytes}
            ariaLabel={t('dashboard.topApps')}
          />
        </Card>
        <Card title={t('dashboard.topClients')}>
          <TopNBarChart
            items={topClients}
            valueFormatter={formatBytes}
            ariaLabel={t('dashboard.topClients')}
          />
        </Card>
      </div>

      <Card title={t('dashboard.recentAlerts')} flush>
        <DataTable
          columns={alertColumns}
          rows={recentAlerts}
          rowKey={(r) => r.id}
          caption={t('dashboard.recentAlerts')}
          initialSort={{ column: 'ts', dir: 'desc' }}
        />
      </Card>
    </>
  )
}
