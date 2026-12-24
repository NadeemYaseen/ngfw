import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router'
import { analytics, firewall } from '../../api/endpoints'
import type { AnalyticsApplication, AppsLive } from '../../api/types'
import { TimeSeriesChart } from '../../design/charts'
import { Alert, Card, DataTable, Input, PageHeader } from '../../design/components'
import type { Column } from '../../design/components'
import { formatBits, formatBytes, formatNumber, t } from '../../i18n'
import { errorMessage } from '../system/util'
import { useFilters, WindowSelect } from './common'

/** Applications (UI-07): what the network is used for, by traffic, connections and clients. */
export function Applications() {
  const f = useFilters({ window: '24h' })
  const window = f.get('window')
  const q = useQuery({
    queryKey: ['analytics', 'applications', window],
    queryFn: () => analytics.applications(window),
    retry: false,
  })
  const search = f.get('q').toLowerCase()
  const rows = (q.data?.applications ?? []).filter(
    (a) =>
      !search || a.app.toLowerCase().includes(search) || a.category.toLowerCase().includes(search),
  )
  const total = (q.data?.applications ?? []).reduce((s, a) => s + a.bytes, 0) || 1
  const columns: Column<AnalyticsApplication>[] = [
    {
      id: 'app',
      header: t('table.app'),
      accessor: (a) => a.app,
      sortable: true,
      cell: (a) =>
        a.app === 'Unknown' ? (
          <span className="gc-note">{t('apps.unknown')}</span>
        ) : (
          <Link
            to={`/clients?view=sessions&app=${encodeURIComponent(a.app)}&window=${window}`}
            aria-label={t('apps.sessionsOf', { app: a.app })}
          >
            {a.app}
          </Link>
        ),
    },
    { id: 'cat', header: t('apps.category'), accessor: (a) => a.category, sortable: true },
    {
      id: 'bytes',
      header: t('table.bytes'),
      accessor: (a) => a.bytes,
      numeric: true,
      sortable: true,
      cell: (a) => formatBytes(a.bytes),
    },
    {
      id: 'share',
      header: t('apps.share'),
      accessor: (a) => a.bytes / total,
      numeric: true,
      cell: (a) => `${((100 * a.bytes) / total).toFixed(1)} %`,
    },
    {
      id: 'flows',
      header: t('dashboard.flows'),
      accessor: (a) => a.flows,
      numeric: true,
      sortable: true,
      cell: (a) => formatNumber(a.flows),
    },
    {
      id: 'clients',
      header: t('nav.clients'),
      accessor: (a) => a.clients,
      numeric: true,
      sortable: true,
      cell: (a) => formatNumber(a.clients),
    },
  ]
  return (
    <>
      <PageHeader title={t('nav.applications')} subtitle={t('apps.subtitle')} />
      <div className="gc-stack">
        <Card>
          <div className="gc-form__row">
            <WindowSelect value={window} onChange={(v) => f.set({ window: v })} />
            <Input
              label={t('apps.search')}
              value={f.get('q')}
              onChange={(e) => f.set({ q: e.target.value })}
              placeholder="YouTube, Media"
            />
          </div>
        </Card>
        {q.isError && (
          <Alert tone="info" title={t('dashboard.unavailableTitle')}>
            {errorMessage(q.error)}
          </Alert>
        )}
        <LiveApps />
        {q.data && q.data.top.length > 0 && (
          <Card title={t('apps.topOverTime')}>
            <TimeSeriesChart
              series={q.data.top}
              valueFormatter={formatBits}
              ariaLabel={t('apps.topOverTime')}
            />
          </Card>
        )}
        <Card title={t('nav.applications')} flush>
          <DataTable
            columns={columns}
            rows={rows}
            rowKey={(a) => a.app}
            caption={t('nav.applications')}
            loading={q.isLoading}
            emptyMessage={t('apps.none')}
            initialSort={{ column: 'bytes', dir: 'desc' }}
          />
        </Card>
      </div>
    </>
  )
}

type LiveApp = AppsLive['applications'][number]

/** Right now (DPI-03, ADR-0104): the data plane's per-application counters, every 2 s. Shown
 *  only while DPI runs on an interface. */
function LiveApps() {
  const q = useQuery({
    queryKey: ['firewall', 'apps-live'],
    queryFn: firewall.appsLive,
    refetchInterval: 2000,
    retry: false,
  })
  if (!q.data?.available) return null
  const rows = q.data.applications.filter((a) => a.bps > 0).slice(0, 10)
  const columns: Column<LiveApp>[] = [
    { id: 'app', header: t('table.app'), accessor: (a) => a.name },
    {
      id: 'bps',
      header: t('apps.liveRate'),
      accessor: (a) => a.bps,
      numeric: true,
      cell: (a) => formatBits(a.bps),
    },
    {
      id: 'flows',
      header: t('apps.liveNewFlows'),
      accessor: (a) => a.flows_per_s,
      numeric: true,
      cell: (a) => formatNumber(a.flows_per_s, { maximumFractionDigits: 1 }),
    },
    {
      id: 'total',
      header: t('apps.liveTotal'),
      accessor: (a) => a.bytes,
      numeric: true,
      cell: (a) => formatBytes(a.bytes),
    },
  ]
  return (
    <Card title={t('apps.live')} subtitle={t('apps.liveHint')} flush>
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(a) => a.name}
        caption={t('apps.live')}
        emptyMessage={t('apps.liveIdle')}
      />
    </Card>
  )
}
