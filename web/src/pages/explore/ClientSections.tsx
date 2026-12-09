import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { analytics, firewall } from '../../api/endpoints'
import { useBlocks, useUnblock } from '../../api/hooks'
import { useLiveClients } from '../../api/live'
import type { AnalyticsSession, Connection } from '../../api/types'
import { TimeSeriesChart } from '../../design/charts'
import { Alert, Badge, Button, Card, DataTable, Select } from '../../design/components'
import type { Column } from '../../design/components'
import { formatBits, formatBytes, formatMonth, formatNumber, t } from '../../i18n'
import { useCanEdit } from '../network/shared'
import { errorMessage } from '../system/util'
import { BlockDialog } from './Blocking'
import { formatDateTimeMs, protoName } from './common'

/** Periods of one client's history (the agent's LongWindows besides the explorer's). */
const CLIENT_WINDOWS = ['15m', '1h', '6h', '24h', '7d', '30d', '365d', 'all'].map((w) => ({
  value: w,
  label: t(`dashboard.window.${w}` as 'dashboard.window.1h'),
}))

export function ClientWindowSelect({
  value,
  onChange,
}: {
  value: string
  onChange: (v: string) => void
}) {
  return (
    <Select
      label={t('dashboard.window')}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      options={CLIENT_WINDOWS}
    />
  )
}

/** The client's block state and the Block / Unblock action (ADR-0067). */
export function ClientBlock({ ip }: { ip: string }) {
  const q = useBlocks(true)
  const unblock = useUnblock()
  const canEdit = useCanEdit()
  const [open, setOpen] = useState(false)
  const b = q.data?.addresses.find((a) => a.addr === ip)
  return (
    <div className="gc-form__row" style={{ alignItems: 'center' }}>
      {b && (
        <Badge tone="danger">
          {t('block.blockedBadge', {
            until: b.until ? formatDateTimeMs(Date.parse(b.until)) : t('block.untilUnblocked'),
          })}
        </Badge>
      )}
      {canEdit &&
        (b ? (
          <Button onClick={() => unblock.mutate(ip)} disabled={unblock.isPending}>
            {t('block.unblockThis')}
          </Button>
        ) : (
          <Button variant="danger" onClick={() => setOpen(true)}>
            {t('block.confirm')}
          </Button>
        ))}
      {open && <BlockDialog open addr={ip} onClose={() => setOpen(false)} />}
    </div>
  )
}

/** The client's rates now, each second, with the last 2 minutes (ADR-0064 §2). */
export function ClientLive({ ip }: { ip: string }) {
  const live = useLiveClients(true, 1, 1000, 120_000, ip)
  const c = live.clients[0]
  const series = useMemo(
    () =>
      c
        ? [
            {
              name: t('clients.live.download'),
              points: c.points.map((p) => [p[0], p[1]] as [number, number]),
              area: true,
            },
            {
              name: t('clients.live.upload'),
              points: c.points.map((p) => [p[0], p[2]] as [number, number]),
              area: true,
            },
          ]
        : [],
    [c],
  )
  return (
    <Card title={t('clientDetail.liveTitle')} subtitle={t('clientDetail.liveSub')}>
      {live.error ? (
        <p className="gc-empty">{t('clients.live.unavailable')}</p>
      ) : (
        <>
          <dl className="gc-kv">
            <dt>{t('clients.live.download')}</dt>
            <dd className="mono">{formatBits(c?.down_bps ?? 0)}</dd>
            <dt>{t('clients.live.upload')}</dt>
            <dd className="mono">{formatBits(c?.up_bps ?? 0)}</dd>
            <dt>{t('clients.live.connections')}</dt>
            <dd className="mono">{formatNumber(c?.flows ?? 0)}</dd>
            {c?.queue && (
              <>
                <dt>{t('policy.queues')}</dt>
                <dd>
                  <Link to="/policy/queues" className="mono">
                    {c.queue}
                  </Link>
                </dd>
              </>
            )}
          </dl>
          {c ? (
            <TimeSeriesChart
              series={series}
              valueFormatter={formatBits}
              ariaLabel={t('clientDetail.liveTitle')}
              height={180}
              animation={false}
            />
          ) : (
            live.loaded && <p className="gc-empty">{t('clientDetail.idleNow')}</p>
          )}
        </>
      )}
    </Card>
  )
}

/** Upload and download per month (from the hourly client table, two years). */
export function ClientMonthly({
  months,
}: {
  months: Array<{ ts: number; up: number; down: number }>
}) {
  const rows = [...months].reverse()
  return (
    <Card title={t('clientDetail.monthly')} flush>
      <DataTable
        columns={[
          {
            id: 'month',
            header: t('clientDetail.month'),
            accessor: (m) => m.ts,
            cell: (m) => formatMonth(m.ts),
          },
          {
            id: 'down',
            header: t('clientDetail.down'),
            accessor: (m) => m.down,
            numeric: true,
            cell: (m) => formatBytes(m.down),
          },
          {
            id: 'up',
            header: t('clientDetail.up'),
            accessor: (m) => m.up,
            numeric: true,
            cell: (m) => formatBytes(m.up),
          },
          {
            id: 'total',
            header: t('clientDetail.total'),
            accessor: (m) => m.up + m.down,
            numeric: true,
            cell: (m) => formatBytes(m.up + m.down),
          },
        ]}
        rows={rows}
        rowKey={(m) => String(m.ts)}
        caption={t('clientDetail.monthly')}
        emptyMessage={t('clientDetail.noMonthly')}
      />
    </Card>
  )
}

/** The client's open connections through NAT, with Close and Close all. */
export function ClientConnections({ ip }: { ip: string }) {
  const canEdit = useCanEdit()
  const qc = useQueryClient()
  const q = useQuery({
    queryKey: ['firewall', 'connections'],
    queryFn: firewall.connections,
    refetchInterval: 5000,
    retry: false,
  })
  const refresh = () => qc.invalidateQueries({ queryKey: ['firewall', 'connections'] })
  const close = useMutation({ mutationFn: firewall.close, onSettled: refresh })
  const closeAll = useMutation({ mutationFn: () => firewall.closeClient(ip), onSettled: refresh })
  const rows = (q.data?.connections ?? []).filter((c) => !c.static && c.inside.split(':')[0] === ip)
  const cols: Column<Connection>[] = [
    {
      id: 'proto',
      header: t('clientDetail.proto'),
      accessor: (c) => c.proto,
      cell: (c) => protoName(c.proto),
    },
    {
      id: 'inside',
      header: t('clientDetail.from'),
      accessor: (c) => c.inside,
      cell: (c) => <span className="mono">{c.inside}</span>,
    },
    {
      id: 'remote',
      header: t('table.destination'),
      accessor: (c) => c.remote,
      cell: (c) => <span className="mono">{c.remote}</span>,
    },
    {
      id: 'bytes',
      header: t('table.bytes'),
      accessor: (c) => c.bytes,
      numeric: true,
      sortable: true,
      cell: (c) => formatBytes(c.bytes),
    },
    {
      id: 'idle',
      header: t('clientDetail.idle'),
      accessor: (c) => c.idle_seconds,
      numeric: true,
      sortable: true,
      cell: (c) => `${formatNumber(c.idle_seconds)} s`,
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (c) =>
        canEdit && (
          <Button size="sm" onClick={() => close.mutate(c)} disabled={close.isPending}>
            {t('clientDetail.close')}
          </Button>
        ),
    },
  ]
  return (
    <Card
      title={t('clientDetail.connections', { n: formatNumber(rows.length) })}
      subtitle={t('clientDetail.connectionsSub')}
      actions={
        canEdit &&
        rows.length > 0 && (
          <Button variant="danger" onClick={() => closeAll.mutate()} disabled={closeAll.isPending}>
            {t('clientDetail.closeAll')}
          </Button>
        )
      }
      flush
    >
      {q.isError && <Alert tone="info">{errorMessage(q.error)}</Alert>}
      {(close.error ?? closeAll.error) && (
        <Alert tone="danger">{errorMessage(close.error ?? closeAll.error)}</Alert>
      )}
      {closeAll.data && (
        <Alert tone="success">
          {t('clientDetail.closedAll', { n: formatNumber(closeAll.data.closed) })}
        </Alert>
      )}
      <DataTable
        columns={cols}
        rows={rows}
        rowKey={(c) => `${c.proto}-${c.inside}-${c.remote}`}
        caption={t('clientDetail.connections', { n: formatNumber(rows.length) })}
        loading={q.isLoading}
        emptyMessage={t('clientDetail.noConnections')}
        initialSort={{ column: 'bytes', dir: 'desc' }}
      />
    </Card>
  )
}

/** The client's latest sessions in the period, with a link to all of them. */
export function ClientSessions({ ip, window }: { ip: string; window: string }) {
  const q = useQuery({
    queryKey: ['analytics', 'sessions', { ip, window, limit: 20 }],
    queryFn: () => analytics.sessions({ ip, window, limit: 20 }),
    retry: false,
  })
  const cols: Column<AnalyticsSession>[] = [
    {
      id: 'start',
      header: t('clients.start'),
      accessor: (s) => s.start,
      cell: (s) => formatDateTimeMs(s.start),
    },
    {
      id: 'dst',
      header: t('table.destination'),
      accessor: (s) => s.sni || s.dst,
      cell: (s) => (
        <span className="mono">
          {s.sni || s.dst}:{s.dst_port}
        </span>
      ),
    },
    { id: 'app', header: t('table.app'), accessor: (s) => s.app },
    {
      id: 'verdict',
      header: t('clients.verdict'),
      accessor: (s) => s.verdict,
      cell: (s) => <Badge tone={s.verdict === 'allow' ? 'success' : 'danger'}>{s.verdict}</Badge>,
    },
    {
      id: 'down',
      header: t('clientDetail.down'),
      accessor: (s) => s.bytes_rev,
      numeric: true,
      cell: (s) => formatBytes(s.bytes_rev),
    },
    {
      id: 'up',
      header: t('clientDetail.up'),
      accessor: (s) => s.bytes_fwd,
      numeric: true,
      cell: (s) => formatBytes(s.bytes_fwd),
    },
  ]
  return (
    <Card
      title={t('clientDetail.sessions')}
      actions={
        <Link to={`/clients?view=sessions&ip=${encodeURIComponent(ip)}&window=${window}`}>
          {t('clientDetail.allSessions')}
        </Link>
      }
      flush
    >
      {q.isError && <Alert tone="info">{errorMessage(q.error)}</Alert>}
      <DataTable
        columns={cols}
        rows={q.data?.sessions ?? []}
        rowKey={(s) => s.session_id}
        caption={t('clientDetail.sessions')}
        loading={q.isLoading}
        emptyMessage={t('clients.noSessions')}
      />
    </Card>
  )
}
