import { useQuery } from '@tanstack/react-query'
import { analytics } from '../../api/endpoints'
import type { NATTranslation } from '../../api/types'
import { Alert, Badge, Button, Card, DataTable, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from '../system/util'
import { endpoint, formatDateTimeMs, protoName, useFilters } from './common'

/** The most rows the API returns. */
const LIMIT = 1000

type Filters = ReturnType<typeof useFilters>

/** The NAT log (ADR-0039): which inside client held a public address and port at a time. */
export function NATLog({ filters: f }: { filters: Filters }) {
  const at = f.get('at')
  const atMs = at ? new Date(at).getTime() : NaN
  const query = {
    public: f.get('public') || undefined,
    public_port: f.get('public_port') || undefined,
    inside: f.get('inside') || undefined,
    at: Number.isFinite(atMs) ? atMs : undefined,
    limit: LIMIT,
  }
  const q = useQuery({
    queryKey: ['analytics', 'nat-log', query],
    queryFn: () => analytics.natLog(query),
    retry: false,
  })
  const rows = q.data?.translations ?? []
  const columns: Column<NATTranslation>[] = [
    {
      id: 'start',
      header: t('clients.natStart'),
      accessor: (r) => r.start,
      cell: (r) => <span className="mono">{formatDateTimeMs(r.start)}</span>,
      width: 170,
    },
    {
      id: 'end',
      header: t('clients.natEnd'),
      accessor: (r) => r.end,
      cell: (r) =>
        r.end ? (
          <span className="mono">{formatDateTimeMs(r.end)}</span>
        ) : (
          <Badge tone="info">{t('clients.natStillOpen')}</Badge>
        ),
      width: 170,
    },
    {
      id: 'last',
      header: t('clients.natLastPacket'),
      accessor: (r) => r.last_packet,
      cell: (r) =>
        r.last_packet ? <span className="mono">{formatDateTimeMs(r.last_packet)}</span> : '—',
      width: 170,
    },
    {
      id: 'public',
      header: t('clients.natPublicCol'),
      accessor: (r) => r.public,
      cell: (r) => (
        <span className="mono">
          {protoName(r.proto)} {endpoint(r.public, r.public_port)}
        </span>
      ),
    },
    {
      id: 'inside',
      header: t('clients.natInsideCol'),
      accessor: (r) => r.inside,
      cell: (r) => (
        <span>
          <span className="mono">{endpoint(r.inside, r.inside_port)}</span>
          {(r.client_host || r.client_mac) && (
            <span className="gc-note"> {r.client_host || r.client_mac}</span>
          )}
        </span>
      ),
    },
    {
      id: 'user',
      header: t('clients.natUserCol'),
      accessor: (r) => r.client_user,
      cell: (r) => (r.client_user ? <span className="mono">{r.client_user}</span> : '—'),
    },
    {
      id: 'dst',
      header: t('clients.natDestination'),
      accessor: (r) => r.dst,
      cell: (r) =>
        r.dst ? (
          <span>
            <span className="mono">{endpoint(r.dst, r.dst_port)}</span>
            {r.sni && <span className="gc-note"> {r.sni}</span>}
          </span>
        ) : (
          '—'
        ),
    },
  ]
  return (
    <>
      <Card>
        <p className="gc-note" style={{ marginTop: 0 }}>
          {t('clients.natLogHelp')}
        </p>
        <div className="gc-form__row">
          <Input
            label={t('clients.natPublic')}
            value={f.get('public')}
            onChange={(e) => f.set({ public: e.target.value.trim() })}
            placeholder="203.0.113.5"
          />
          <Input
            label={t('clients.natPublicPort')}
            inputMode="numeric"
            value={f.get('public_port')}
            onChange={(e) => f.set({ public_port: e.target.value.replace(/\D/g, '') })}
          />
          <Input
            label={t('clients.natAt')}
            type="datetime-local"
            step={1}
            value={at}
            onChange={(e) => f.set({ at: e.target.value })}
          />
          <Input
            label={t('clients.natInside')}
            value={f.get('inside')}
            onChange={(e) => f.set({ inside: e.target.value.trim() })}
          />
        </div>
      </Card>
      {q.isError && (
        <Alert tone="info" title={t('dashboard.unavailableTitle')}>
          {errorMessage(q.error)}
        </Alert>
      )}
      {q.data?.cgnat && (
        <Card title={t('clients.natCgnatTitle')}>
          <p className="gc-note" style={{ marginTop: 0 }}>
            {t('clients.natCgnatHelp')}
          </p>
          {q.data.cgnat.answers.map((a) => (
            <p key={`${a.mapping}-${a.from}`}>
              {t('clients.natCgnatAnswer', {
                subscriber: a.subscriber,
                address: a.address,
                first: a.first_port,
                last: a.last_port,
                from: formatDateTimeMs(a.from),
                to: formatDateTimeMs(a.to),
              })}{' '}
              <span className="gc-note">
                {a.rule ? `${a.rule}: ` : ''}
                {a.mapping}
              </span>
            </p>
          ))}
          {!q.data.cgnat.complete && (
            <Alert tone="warning" title={t('clients.natCgnatIncompleteTitle')}>
              {t('clients.natCgnatIncomplete')}
            </Alert>
          )}
        </Card>
      )}
      <Card
        title={t('clients.natLogTitle')}
        flush
        actions={
          rows.length > 0 ? (
            <Button size="sm" onClick={() => downloadCSV(rows)}>
              {t('clients.natExport')}
            </Button>
          ) : undefined
        }
      >
        {q.data && (
          <p className="gc-note" style={{ padding: '0 var(--space-4)' }}>
            {t('clients.natRange', {
              from: formatDateTimeMs(q.data.from),
              to: formatDateTimeMs(q.data.to),
            })}
          </p>
        )}
        {rows.length >= LIMIT && <Alert tone="warning">{t('clients.natCut', { n: LIMIT })}</Alert>}
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => `${r.start}-${r.inside}-${r.inside_port}-${r.public_port}`}
          caption={t('clients.natLogTitle')}
          loading={q.isLoading}
          emptyMessage={t('clients.natNone')}
        />
      </Card>
    </>
  )
}

function iso(ms: number): string {
  return ms ? new Date(ms).toISOString() : ''
}

/** Exports the result with UTC times, for answering a request in writing. */
function downloadCSV(rows: NATTranslation[]) {
  const head = [
    'created_utc',
    'removed_utc',
    'last_packet_utc',
    'protocol',
    'public_address',
    'public_port',
    'inside_address',
    'inside_port',
    'user',
    'client_host',
    'client_mac',
    'destination_address',
    'destination_port',
    'server_name',
  ]
  const esc = (v: string | number) => {
    // A cell that starts like a formula would be run by a spreadsheet: names come from devices.
    const s = /^[=+\-@\t\r]/.test(String(v)) ? `'${v}` : String(v)
    return /[",\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s
  }
  const lines = rows.map((r) =>
    [
      iso(r.start),
      iso(r.end),
      iso(r.last_packet),
      protoName(r.proto),
      r.public,
      r.public_port,
      r.inside,
      r.inside_port,
      r.client_user,
      r.client_host,
      r.client_mac,
      r.dst,
      r.dst ? r.dst_port : '',
      r.sni,
    ]
      .map(esc)
      .join(','),
  )
  const blob = new Blob([[head.join(','), ...lines].join('\n') + '\n'], { type: 'text/csv' })
  const a = document.createElement('a')
  a.href = URL.createObjectURL(blob)
  a.download = `nat-log-${new Date().toISOString().slice(0, 19).replace(/:/g, '')}.csv`
  a.click()
  URL.revokeObjectURL(a.href)
}
