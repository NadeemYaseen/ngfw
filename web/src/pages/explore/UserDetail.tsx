import { useQuery } from '@tanstack/react-query'
import { Link, useParams, useSearchParams } from 'react-router'
import { analytics } from '../../api/endpoints'
import type { AnalyticsUserDetail } from '../../api/types'
import { TimeSeriesChart } from '../../design/charts'
import { Alert, Card, DataTable, PageHeader, StatTile } from '../../design/components'
import type { Column } from '../../design/components'
import { formatBytes, formatMonth, formatNumber, t } from '../../i18n'
import { errorMessage } from '../system/util'
import { ClientWindowSelect } from './ClientSections'
import { formatDateTimeMs } from './common'

type Addr = AnalyticsUserDetail['addresses'][number]
type App = AnalyticsUserDetail['apps'][number]
type Month = AnalyticsUserDetail['monthly'][number]

/** One user (TEL-07): their traffic over every address they used, from the traffic stamped with
 *  the user (ADR-0055), kept a year. */
export function UserDetail() {
  const { user = '' } = useParams()
  const [params, setParams] = useSearchParams()
  const window = params.get('window') || '24h'
  const q = useQuery({
    queryKey: ['analytics', 'user', user, window],
    queryFn: () => analytics.user(user, window),
    retry: false,
  })
  const d = q.data
  const addrs: Column<Addr>[] = [
    {
      id: 'addr',
      header: t('clients.address'),
      accessor: (a) => a.addr,
      cell: (a) => (
        <Link className="mono" to={`/clients/${encodeURIComponent(a.addr)}?window=${window}`}>
          {a.addr}
        </Link>
      ),
    },
    {
      id: 'bytes',
      header: t('table.bytes'),
      accessor: (a) => a.bytes,
      numeric: true,
      sortable: true,
      cell: (a) => formatBytes(a.bytes),
    },
    {
      id: 'flows',
      header: t('clientDetail.flows'),
      accessor: (a) => a.flows,
      numeric: true,
      cell: (a) => formatNumber(a.flows),
    },
    {
      id: 'seen',
      header: t('userDetail.lastSeen'),
      accessor: (a) => a.last_seen,
      sortable: true,
      cell: (a) => formatDateTimeMs(a.last_seen),
    },
  ]
  const apps: Column<App>[] = [
    { id: 'app', header: t('table.app'), accessor: (a) => a.app },
    {
      id: 'bytes',
      header: t('table.bytes'),
      accessor: (a) => a.bytes,
      numeric: true,
      sortable: true,
      cell: (a) => formatBytes(a.bytes),
    },
    {
      id: 'flows',
      header: t('clientDetail.flows'),
      accessor: (a) => a.flows,
      numeric: true,
      cell: (a) => formatNumber(a.flows),
    },
  ]
  const months: Column<Month>[] = [
    {
      id: 'month',
      header: t('clientDetail.month'),
      accessor: (m) => m.ts,
      cell: (m) => formatMonth(m.ts),
    },
    {
      id: 'bytes',
      header: t('table.bytes'),
      accessor: (m) => m.bytes,
      numeric: true,
      cell: (m) => formatBytes(m.bytes),
    },
  ]
  return (
    <>
      <PageHeader
        title={user}
        subtitle={
          <span>
            <Link to="/clients?view=users">{t('userDetail.back')}</Link>
            {' · '}
            <Link to={`/clients?view=sessions&user=${encodeURIComponent(user)}`}>
              {t('userDetail.sessions')}
            </Link>
          </span>
        }
        actions={
          <ClientWindowSelect
            value={window}
            onChange={(v) => setParams({ window: v }, { replace: true })}
          />
        }
      />
      {q.error && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      <div className="gc-grid gc-grid--stats">
        <StatTile
          label={t('userDetail.total')}
          value={d ? formatBytes(d.bytes) : '–'}
          meta={t(`dashboard.window.${window}` as 'dashboard.window.1h')}
          loading={q.isLoading}
        />
        <StatTile
          label={t('clientDetail.flows')}
          value={d ? formatNumber(d.flows) : '–'}
          loading={q.isLoading}
        />
        <StatTile
          label={t('userDetail.addresses')}
          value={d ? formatNumber(d.addresses.length) : '–'}
          loading={q.isLoading}
        />
      </div>
      <div className="gc-grid gc-grid--2">
        <Card title={t('clientDetail.traffic')}>
          <TimeSeriesChart
            ariaLabel={t('clientDetail.traffic')}
            loading={q.isLoading}
            valueFormatter={formatBytes}
            series={[
              {
                name: t('userDetail.total'),
                points: (d?.timeline ?? []).map((p) => [p.ts, p.bytes]),
                area: true,
              },
            ]}
          />
        </Card>
        <Card title={t('userDetail.addresses')} subtitle={t('userDetail.addressesSub')} flush>
          <DataTable
            columns={addrs}
            rows={d?.addresses ?? []}
            rowKey={(a) => a.addr}
            loading={q.isLoading}
            caption={t('userDetail.addresses')}
            emptyMessage={t('userDetail.noAddresses')}
            initialSort={{ column: 'bytes', dir: 'desc' }}
          />
        </Card>
      </div>
      <div className="gc-grid gc-grid--2">
        <Card title={t('clientDetail.apps')} flush>
          <DataTable
            columns={apps}
            rows={d?.apps ?? []}
            rowKey={(a) => a.app}
            loading={q.isLoading}
            caption={t('clientDetail.apps')}
          />
        </Card>
        <Card title={t('clientDetail.monthly')} flush>
          <DataTable
            columns={months}
            rows={[...(d?.monthly ?? [])].reverse()}
            rowKey={(m) => String(m.ts)}
            loading={q.isLoading}
            caption={t('clientDetail.monthly')}
            emptyMessage={t('clientDetail.noMonthly')}
          />
        </Card>
      </div>
    </>
  )
}
