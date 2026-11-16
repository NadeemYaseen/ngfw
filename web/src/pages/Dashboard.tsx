import { useState } from 'react'
import { useDashboard } from '../api/hooks'
import type { AnalyticsAlert } from '../api/types'
import { TimeSeriesChart, TopNBarChart } from '../design/charts'
import {
  Alert,
  Badge,
  Card,
  DataTable,
  PageHeader,
  Select,
  SeverityBadge,
  severityFromSuricata,
  StatTile,
} from '../design/components'
import type { Column } from '../design/components'
import { formatBits, formatBytes, formatNumber, formatTime, t } from '../i18n'

const WINDOWS = ['15m', '1h', '6h', '24h', '7d'].map((w) => ({
  value: w,
  label: t(`dashboard.window.${w}` as 'dashboard.window.1h'),
}))

const alertColumns: Column<AnalyticsAlert>[] = [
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
    cell: (r) => <SeverityBadge severity={severityFromSuricata(r.severity)} />,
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
    cell: (r) => <span className="mono">{r.dst_port ? `${r.dst}:${r.dst_port}` : r.dst}</span>,
  },
  {
    id: 'action',
    header: t('table.action'),
    accessor: (r) => r.action,
    cell: (r) => <Badge tone={r.action === 'blocked' ? 'danger' : 'neutral'}>{r.action}</Badge>,
    width: 90,
  },
]

function Empty({ text }: { text: string }) {
  return <p className="gc-note gc-empty">{text}</p>
}

export function Dashboard() {
  const [window, setWindow] = useState('1h')
  const q = useDashboard(window)
  const d = q.data
  const label = t(`dashboard.window.${window}` as 'dashboard.window.1h')
  return (
    <>
      <PageHeader
        title={t('dashboard.title')}
        subtitle={t('dashboard.subtitle')}
        actions={
          <Select
            label={t('dashboard.window')}
            value={window}
            onChange={(e) => setWindow(e.target.value)}
            options={WINDOWS}
          />
        }
      />
      {q.isError && (
        <Alert tone="info" title={t('dashboard.unavailableTitle')}>
          {t('dashboard.unavailable')}
        </Alert>
      )}

      <div className="gc-grid gc-grid--stats">
        <StatTile
          label={t('dashboard.throughput')}
          value={d ? formatBits(d.totals.current_bps) : '—'}
          loading={q.isLoading}
        />
        <StatTile
          label={t('dashboard.volume')}
          value={d ? formatBytes(d.totals.bytes_window) : '—'}
          meta={label}
          loading={q.isLoading}
        />
        <StatTile
          label={t('dashboard.flows')}
          value={d ? formatNumber(d.totals.flows_window) : '—'}
          meta={label}
          loading={q.isLoading}
        />
        <StatTile
          label={t('dashboard.activeClients')}
          value={d ? formatNumber(d.totals.active_clients) : '—'}
          meta={t('dashboard.last5m')}
          loading={q.isLoading}
        />
        <StatTile
          label={t('dashboard.alerts24h')}
          value={d ? formatNumber(d.totals.alerts_24h) : '—'}
          loading={q.isLoading}
        />
        <StatTile
          label={t('dashboard.blocked24h')}
          value={d ? formatNumber(d.totals.blocked_24h) : '—'}
          loading={q.isLoading}
        />
      </div>

      <Card title={t('dashboard.trafficByZone')} subtitle={label}>
        {d && d.traffic.length > 0 ? (
          <TimeSeriesChart
            series={d.traffic}
            stacked
            valueFormatter={formatBits}
            ariaLabel={`${t('dashboard.trafficByZone')}, ${label}`}
            loading={q.isFetching && !d}
          />
        ) : (
          <Empty text={q.isLoading ? t('common.loading') : t('dashboard.noFlows')} />
        )}
      </Card>

      <div className="gc-grid gc-grid--2" style={{ marginTop: 'var(--space-4)' }}>
        <Card title={t('dashboard.topApps')} subtitle={label}>
          {d && d.top_apps.length > 0 ? (
            <TopNBarChart
              items={d.top_apps}
              valueFormatter={formatBytes}
              ariaLabel={t('dashboard.topApps')}
            />
          ) : (
            <Empty text={q.isLoading ? t('common.loading') : t('dashboard.noFlows')} />
          )}
        </Card>
        <Card title={t('dashboard.topClients')} subtitle={label}>
          {d && d.top_clients.length > 0 ? (
            <TopNBarChart
              items={d.top_clients}
              valueFormatter={formatBytes}
              ariaLabel={t('dashboard.topClients')}
            />
          ) : (
            <Empty text={q.isLoading ? t('common.loading') : t('dashboard.noFlows')} />
          )}
        </Card>
      </div>

      <Card title={t('dashboard.recentAlerts')} subtitle={t('dashboard.last24h')} flush>
        <DataTable
          columns={alertColumns}
          rows={d?.alerts ?? []}
          rowKey={(r) => `${r.ts}-${r.sid}-${r.src}`}
          caption={t('dashboard.recentAlerts')}
          initialSort={{ column: 'ts', dir: 'desc' }}
          loading={q.isLoading}
          emptyMessage={t('dashboard.noAlerts')}
        />
      </Card>
    </>
  )
}
