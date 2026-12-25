import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { api } from '../api/client'
import { useDashboard } from '../api/hooks'
import { Link, useNavigate } from 'react-router'
import { useLiveClients, useLiveRates } from '../api/live'
import type { LiveClientSeries } from '../api/live'
import { useAuth } from '../auth/AuthProvider'
import type { AnalyticsAlert } from '../api/types'
import { TimeSeriesChart, TopNBarChart } from '../design/charts'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Input,
  PageHeader,
  Select,
  SeverityBadge,
  severityFromSuricata,
  StatTile,
} from '../design/components'
import type { Column } from '../design/components'
import { countryName, formatBits, formatBytes, formatNumber, formatTime, t } from '../i18n'
import type { WANLinksStatus } from './network/MultiWan'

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

/** The live card (ADR-0064): every interface's rate each second, and one interface's graph. */
function LiveTraffic({ live }: { live: ReturnType<typeof useLiveRates> }) {
  const [picked, setPicked] = useState('')
  const ifs = live.interfaces
  const shown = ifs.find((i) => i.name === picked) ?? ifs.find((i) => i.name === 'wan') ?? ifs[0]
  const series = useMemo(
    () =>
      shown
        ? [
            {
              name: t('dashboard.live.received'),
              points: shown.points.map((p) => [p[0], p[1]] as [number, number]),
              area: true,
            },
            {
              name: t('dashboard.live.sent'),
              points: shown.points.map((p) => [p[0], p[2]] as [number, number]),
              area: true,
            },
          ]
        : [],
    [shown],
  )
  return (
    <Card
      title={t('dashboard.live.title')}
      subtitle={t('dashboard.live.subtitle')}
      actions={
        ifs.length > 0 && (
          <Select
            label={t('dashboard.live.interface')}
            value={shown?.name ?? ''}
            onChange={(e) => setPicked(e.target.value)}
            options={ifs.map((i) => ({ value: i.name, label: i.name }))}
          />
        )
      }
    >
      {!live.loaded ? (
        <Empty text={t('common.loading')} />
      ) : live.error || !shown ? (
        <Empty text={t('dashboard.live.unavailable')} />
      ) : (
        <>
          <TimeSeriesChart
            series={series}
            valueFormatter={formatBits}
            ariaLabel={`${t('dashboard.live.title')}, ${shown.name}`}
            height={220}
            animation={false}
          />
          <p className="gc-note">{t('dashboard.live.note')}</p>
          <table className="gc-table" aria-label={t('dashboard.live.title')}>
            <thead>
              <tr>
                <th>{t('dashboard.live.interface')}</th>
                <th className="num">{t('dashboard.live.received')}</th>
                <th className="num">{t('dashboard.live.sent')}</th>
                <th className="num">{t('dashboard.live.packets')}</th>
              </tr>
            </thead>
            <tbody>
              {ifs.map((i) => (
                <tr key={i.name} aria-selected={i.name === shown.name}>
                  <td>
                    <Button variant="ghost" size="sm" onClick={() => setPicked(i.name)}>
                      {i.name}
                    </Button>
                  </td>
                  <td className="num mono">{formatBits(i.rx_bps)}</td>
                  <td className="num mono">{formatBits(i.tx_bps)}</td>
                  <td className="num mono">
                    {formatNumber(Math.round(i.rx_pps))} / {formatNumber(Math.round(i.tx_pps))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
    </Card>
  )
}

/** Clients using the network now (ADR-0064 §2): by default those on the appliance's own
 *  networks, filterable by zone and by name; a click opens the client. */
function ActiveClients() {
  const live = useLiveClients(true, 500)
  const navigate = useNavigate()
  const [zone, setZone] = useState('local')
  const [q, setQ] = useState('')
  const zones = [...new Set(live.clients.map((c) => c.zone).filter((z): z is string => !!z))].sort()
  const needle = q.trim().toLowerCase()
  const rows = live.clients.filter(
    (c) =>
      (zone === 'all' || (zone === 'local' ? !!c.zone : c.zone === zone)) &&
      (!needle || [c.ip, c.hostname, c.mac, c.user].some((v) => v?.toLowerCase().includes(needle))),
  )
  const down = rows.reduce((a, c) => a + c.down_bps, 0)
  const up = rows.reduce((a, c) => a + c.up_bps, 0)
  const conns = rows.reduce((a, c) => a + c.flows, 0)
  const cols: Column<LiveClientSeries>[] = [
    {
      id: 'host',
      header: t('dashboard.client'),
      accessor: (c) => c.hostname || c.ip,
      sortable: true,
      cell: (c) => (
        <Link to={`/clients/${encodeURIComponent(c.ip)}`}>
          {c.hostname ? `${c.hostname} (${c.ip})` : c.ip}
        </Link>
      ),
    },
    {
      id: 'user',
      header: t('clients.user'),
      accessor: (c) => c.user ?? '',
      sortable: true,
      cell: (c) => c.user || '—',
    },
    {
      id: 'zone',
      header: t('dashboard.zone'),
      accessor: (c) => c.zone ?? '',
      sortable: true,
      cell: (c) => c.zone || '—',
    },
    {
      id: 'down',
      header: t('clients.live.download'),
      accessor: (c) => c.down_bps,
      numeric: true,
      sortable: true,
      cell: (c) => formatBits(c.down_bps),
    },
    {
      id: 'up',
      header: t('clients.live.upload'),
      accessor: (c) => c.up_bps,
      numeric: true,
      sortable: true,
      cell: (c) => formatBits(c.up_bps),
    },
    {
      id: 'flows',
      header: t('clients.live.connections'),
      accessor: (c) => c.flows,
      numeric: true,
      sortable: true,
      cell: (c) => formatNumber(c.flows),
    },
  ]
  if (live.error) return null
  return (
    <Card
      title={t('dashboard.activeClientsNow', { n: formatNumber(rows.length) })}
      subtitle={t('dashboard.activeClientsSub', {
        down: formatBits(down),
        up: formatBits(up),
        conns: formatNumber(conns),
      })}
      style={{ marginTop: 'var(--space-4)' }}
      actions={
        <div className="gc-form__row">
          <Select
            label={t('dashboard.zone')}
            value={zone}
            onChange={(e) => setZone(e.target.value)}
            options={[
              { value: 'local', label: t('dashboard.localClients') },
              ...zones.map((z) => ({ value: z, label: z })),
              { value: 'all', label: t('dashboard.allClients') },
            ]}
          />
          <Input
            label={t('clients.search')}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder={t('clients.live.searchHint')}
          />
        </div>
      }
      flush
    >
      <DataTable
        columns={cols}
        rows={rows}
        rowKey={(c) => c.ip}
        caption={t('dashboard.activeClientsCaption')}
        loading={!live.loaded}
        emptyMessage={t('clients.live.none')}
        initialSort={{ column: 'down', dir: 'desc' }}
        onRowClick={(c) => navigate(`/clients/${encodeURIComponent(c.ip)}`)}
        maxHeight={480}
      />
    </Card>
  )
}

export function Dashboard() {
  const [window, setWindow] = useState('1h')
  const q = useDashboard(window)
  const d = q.data
  const live = useLiveRates()
  const canAnalytics = useAuth().can('analytics:read')
  const liveOK = live.loaded && !live.error && live.interfaces.length > 0
  // Everything the data plane receives, once: forwarded traffic plus traffic to the appliance.
  const liveTotal = live.interfaces.reduce((a, i) => a + i.rx_bps, 0)
  const label = t(`dashboard.window.${window}` as 'dashboard.window.1h')
  // Multi-WAN links (ADR-0073): a tile only where links are configured and readable.
  const wan = useQuery({
    queryKey: ['network', 'wan-links'],
    queryFn: () => api<WANLinksStatus>('/api/v1/network/wan-links'),
    refetchInterval: 5_000,
    retry: false,
  })
  const links = wan.data?.links ?? []
  const down = links.filter((l) => !l.up).map((l) => l.name)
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
          value={liveOK ? formatBits(liveTotal) : d ? formatBits(d.totals.current_bps) : '—'}
          meta={liveOK ? t('dashboard.live.now') : t('dashboard.fromFlows')}
          loading={!live.loaded && q.isLoading}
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
          label={t('dashboard.sessions')}
          value={
            d && d.totals.sessions_window !== undefined
              ? formatNumber(d.totals.sessions_window)
              : '—'
          }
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
        {links.length > 0 && (
          <StatTile
            label={t('dashboard.wanLinks')}
            value={t('dashboard.wanUp', { up: links.length - down.length, n: links.length })}
            meta={
              down.length
                ? t('dashboard.wanDown', { names: down.join(', ') })
                : t('dashboard.wanAllUp')
            }
          />
        )}
      </div>

      <LiveTraffic live={live} />
      {canAnalytics && <ActiveClients />}

      <Card
        title={t('dashboard.trafficByZone')}
        subtitle={label}
        style={{ marginTop: 'var(--space-4)' }}
      >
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

      <div className="gc-grid gc-grid--3" style={{ marginTop: 'var(--space-4)' }}>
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
        <Card title={t('dashboard.topCountries')} subtitle={label}>
          {d && (d.top_countries ?? []).length > 0 ? (
            <TopNBarChart
              items={(d.top_countries ?? []).map((c) => ({ ...c, label: countryName(c.label) }))}
              valueFormatter={formatBytes}
              ariaLabel={t('dashboard.topCountries')}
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
