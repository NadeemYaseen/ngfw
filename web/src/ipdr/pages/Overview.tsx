import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router'
import { TimeSeriesChart } from '../../design/charts/TimeSeriesChart'
import { Alert, Card, DataTable, PageHeader, StatTile } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { errorText, keys, useIPDR, useMe } from '../client'
import type { Attention, Overview as Data, Point } from '../types'
import { SearchTable, useTime } from '../view'

const delta = (now: number, prior: number) => (prior ? ((now - prior) / prior) * 100 : undefined)
const points = (ps: Point[] | null): Array<[number, number]> =>
  (ps ?? []).map((p) => [p.ts, p.count])

function link(a: Attention, admin: boolean) {
  if (a.link?.startsWith('case/')) return `/ipdr/cases/${a.link.slice(5)}`
  if (a.link === 'capacity') return '/ipdr/capacity'
  if (a.link === 'routers' && admin) return '/ipdr/routers'
  return ''
}

/** The portal's first page: what needs attention, how much is recorded, and recent work. */
export function Overview() {
  const api = useIPDR()
  const me = useMe()
  const time = useTime()
  const q = useQuery({
    queryKey: keys.overview,
    queryFn: () => api.call<Data>('/overview'),
    refetchInterval: 60_000,
  })
  const d = q.data
  const begins = Object.values(d?.begins ?? {}).filter((v) => v > 0)
  return (
    <div className="ipdr-stack">
      <PageHeader
        title={t('ipdr.title')}
        subtitle={t('ipdr.overview.subtitle', { host: me.host })}
        actions={
          <Link className="gc-btn gc-btn--primary" to="/ipdr/search">
            {t('ipdr.overview.newSearch')}
          </Link>
        }
      />
      {q.isError && <Alert tone="danger">{errorText(q.error)}</Alert>}
      {(d?.attention ?? []).map((a) => (
        <Alert
          key={a.text}
          tone={a.level === 'critical' ? 'danger' : a.level === 'warning' ? 'warning' : 'info'}
          actions={
            link(a, me.admin) ? (
              <Link to={link(a, me.admin)}>{t('ipdr.overview.open')}</Link>
            ) : undefined
          }
        >
          {a.text}
        </Alert>
      ))}
      <div className="gc-grid gc-grid--stats" style={{ marginBottom: 0 }}>
        <StatTile
          label={t('ipdr.overview.online')}
          value={d ? formatNumber(d.online) : '…'}
          loading={q.isLoading}
        />
        <StatTile
          label={t('ipdr.overview.logins')}
          value={d ? formatNumber(d.logins_24h) : '…'}
          delta={d && delta(d.logins_24h, d.logins_prior_24h)}
          loading={q.isLoading}
        />
        <StatTile
          label={t('ipdr.overview.nat')}
          value={d ? formatNumber(d.nat_24h) : '…'}
          delta={d && delta(d.nat_24h, d.nat_prior_24h)}
          loading={q.isLoading}
        />
        <StatTile
          label={t('ipdr.overview.cases')}
          value={d ? formatNumber(d.open_cases) : '…'}
          meta={d?.overdue_cases ? t('ipdr.overview.overdue', { n: d.overdue_cases }) : undefined}
          loading={q.isLoading}
        />
        <StatTile
          label={t('ipdr.overview.searches')}
          value={d ? formatNumber(d.searches_30d) : '…'}
          loading={q.isLoading}
        />
      </div>
      <div className="gc-grid gc-grid--2" style={{ marginBottom: 0 }}>
        <Card title={t('ipdr.overview.natChart')}>
          <TimeSeriesChart
            series={[
              { name: t('ipdr.overview.translations'), points: points(d?.timeline ?? null) },
            ]}
            ariaLabel={t('ipdr.overview.natChart')}
            height={220}
            valueFormatter={formatNumber}
            loading={q.isLoading}
          />
        </Card>
        <Card title={t('ipdr.overview.loginChart')}>
          <TimeSeriesChart
            series={[
              { name: t('ipdr.subscribers.logins'), points: points(d?.login_timeline ?? null) },
            ]}
            ariaLabel={t('ipdr.overview.loginChart')}
            height={220}
            valueFormatter={formatNumber}
            loading={q.isLoading}
          />
        </Card>
      </div>
      <Card
        title={t('ipdr.overview.feeds')}
        subtitle={
          begins.length > 0
            ? t('ipdr.overview.begins', { at: time(Math.min(...begins)) })
            : undefined
        }
        flush
      >
        <DataTable
          caption={t('ipdr.overview.feeds')}
          rows={d?.feeds ?? []}
          loading={q.isLoading}
          rowKey={(f) => f.device_id}
          emptyMessage={t('ipdr.overview.noFeeds')}
          columns={[
            { id: 'device', header: t('ipdr.source'), accessor: (f) => f.device },
            {
              id: 'nat',
              header: t('ipdr.overview.lastNat'),
              accessor: (f) => f.last_nat,
              cell: (f) => <span className="mono">{time(f.last_nat)}</span>,
            },
            {
              id: 'login',
              header: t('ipdr.overview.lastLogin'),
              accessor: (f) => f.last_login,
              cell: (f) => <span className="mono">{time(f.last_login)}</span>,
            },
            {
              id: 'n',
              header: t('ipdr.overview.nat'),
              accessor: (f) => f.nat_24h,
              cell: (f) => formatNumber(f.nat_24h),
              numeric: true,
            },
            {
              id: 'online',
              header: t('ipdr.overview.online'),
              accessor: (f) => f.online,
              cell: (f) => formatNumber(f.online),
              numeric: true,
            },
          ]}
        />
      </Card>
      {!!d?.gaps?.length && (
        <Card title={t('ipdr.overview.gaps')} subtitle={t('ipdr.overview.gapsHelp')} flush>
          <DataTable
            caption={t('ipdr.overview.gaps')}
            rows={d.gaps}
            rowKey={(g) => `${g.device}/${g.start}/${g.detail}`}
            columns={[
              { id: 'device', header: t('ipdr.source'), accessor: (g) => g.device },
              {
                id: 'start',
                header: t('ipdr.from'),
                accessor: (g) => g.start,
                cell: (g) => time(g.start),
              },
              { id: 'end', header: t('ipdr.to'), accessor: (g) => g.end, cell: (g) => time(g.end) },
              { id: 'detail', header: t('ipdr.overview.detail'), accessor: (g) => g.detail },
            ]}
          />
        </Card>
      )}
      <Card title={t('ipdr.overview.recent')} flush>
        <SearchTable searches={d?.recent_searches ?? []} loading={q.isLoading} />
      </Card>
    </div>
  )
}
