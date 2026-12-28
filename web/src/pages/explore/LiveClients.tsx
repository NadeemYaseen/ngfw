import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { useLiveClients } from '../../api/live'
import type { LiveClientSeries } from '../../api/live'
import { TimeSeriesChart } from '../../design/charts'
import { Alert, Button, Card, DataTable, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { formatBits, formatNumber, t } from '../../i18n'

/** Clients › Live: each client's rates now, once a second (ADR-0064 §2). */
export function LiveClientsView() {
  const live = useLiveClients()
  const [q, setQ] = useState('')
  const [picked, setPicked] = useState('')
  const needle = q.trim().toLowerCase()
  const rows = needle
    ? live.clients.filter((c) =>
        [c.ip, c.hostname, c.mac, c.user, ...(c.ipv6 ?? [])].some((v) =>
          v?.toLowerCase().includes(needle),
        ),
      )
    : live.clients
  const shown = live.clients.find((c) => c.ip === picked) ?? rows[0]
  const totalDown = live.clients.reduce((s, c) => s + c.down_bps, 0)
  const totalUp = live.clients.reduce((s, c) => s + c.up_bps, 0)
  const columns: Column<LiveClientSeries>[] = [
    {
      id: 'ip',
      header: t('clients.address'),
      accessor: (c) => c.ip,
      sortable: true,
      cell: (c) => (
        <Button
          variant="ghost"
          size="sm"
          onClick={() => setPicked(c.ip)}
          aria-pressed={c.ip === shown?.ip}
          aria-label={t('clients.live.follow', { ip: c.ip })}
          title={
            c.ipv6?.length ? t('clients.live.alsoIPv6', { addrs: c.ipv6.join(', ') }) : undefined
          }
        >
          <span className="mono">{c.ip}</span>
          {c.ipv6?.length ? <span className="gc-muted"> +{c.ipv6.length}</span> : null}
        </Button>
      ),
    },
    {
      id: 'host',
      header: t('clients.host'),
      accessor: (c) => c.hostname ?? '',
      sortable: true,
      cell: (c) => (
        <Link
          to={`/clients/${encodeURIComponent(c.ip)}`}
          aria-label={t('clients.detailsOf', { ip: c.ip })}
        >
          {c.hostname || t('clients.details')}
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
      id: 'mac',
      header: 'MAC',
      accessor: (c) => c.mac ?? '',
      cell: (c) => <span className="mono">{c.mac}</span>,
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
  const series = useMemo(
    () =>
      shown
        ? [
            {
              name: t('clients.live.download'),
              points: shown.points.map((p) => [p[0], p[1]] as [number, number]),
              area: true,
            },
            {
              name: t('clients.live.upload'),
              points: shown.points.map((p) => [p[0], p[2]] as [number, number]),
              area: true,
            },
          ]
        : [],
    [shown],
  )
  return (
    <>
      <Card>
        <div className="gc-form__row">
          <Input
            label={t('clients.search')}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder={t('clients.live.searchHint')}
          />
        </div>
        <p className="gc-note">
          {t('clients.live.total', {
            n: formatNumber(live.clients.length),
            down: formatBits(totalDown),
            up: formatBits(totalUp),
          })}
        </p>
      </Card>
      {live.error && <Alert tone="info">{t('clients.live.unavailable')}</Alert>}
      {shown && (
        <Card
          title={t('clients.live.chartTitle', { name: shown.hostname || shown.ip })}
          subtitle={t('clients.live.chartSub')}
        >
          <TimeSeriesChart
            series={series}
            valueFormatter={formatBits}
            ariaLabel={t('clients.live.chartTitle', { name: shown.hostname || shown.ip })}
            height={200}
            animation={false}
          />
        </Card>
      )}
      <Card title={t('clients.live.title')} subtitle={t('clients.live.subtitle')} flush>
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(c) => c.ip}
          caption={t('clients.live.title')}
          loading={!live.loaded}
          emptyMessage={t('clients.live.none')}
          initialSort={{ column: 'down', dir: 'desc' }}
        />
      </Card>
    </>
  )
}
