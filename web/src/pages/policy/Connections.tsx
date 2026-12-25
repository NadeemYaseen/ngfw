import { useState } from 'react'
import { useCloseConnection, useConnections } from '../../api/hooks'
import type { Connection } from '../../api/types'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Badge, Button, Card, DataTable, Dialog, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { formatBytes, formatNumber, t } from '../../i18n'
import { errorMessage } from '../system/util'

const PROTO: Record<number, string> = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' }
const protoName = (p: number) => PROTO[p] ?? String(p)
const keyOf = (c: Connection) => c.session ?? `${c.proto}|${c.inside}|${c.remote}`
const ruleOf = (c: Connection) =>
  c.source !== 'firewall'
    ? ''
    : c.rule === 'default' || c.rule?.startsWith('intra:')
      ? t('conn.ruleDefault')
      : (c.rule_name ?? c.rule ?? '')
const counted = (c: Connection, v: string) => (c.source === 'firewall' ? '—' : v)

function matches(c: Connection, q: string): boolean {
  return [protoName(c.proto), c.inside, c.outside, c.remote, ruleOf(c), c.src_zone, c.dst_zone]
    .join(' ')
    .toLowerCase()
    .includes(q.toLowerCase())
}

/** Live connections from the data plane (FW-05, ADR-0030): through NAT and, with the session
 * firewall v2, the others with their zones and rule. */
export function Connections() {
  const { can } = useAuth()
  const canRead = can('analytics:read')
  const canClose = can('config:commit')
  const list = useConnections(canRead)
  const close = useCloseConnection()
  const [query, setQuery] = useState('')
  const [confirm, setConfirm] = useState<Connection | null>(null)

  if (!canRead) return <Alert tone="warning">{t('conn.noPermission')}</Alert>

  const all = list.data?.connections ?? []
  const rows = query ? all.filter((c) => matches(c, query)) : all

  const columns: Column<Connection>[] = [
    { id: 'proto', header: t('conn.proto'), accessor: (c) => protoName(c.proto), width: 64 },
    {
      id: 'inside',
      header: t('conn.inside'),
      accessor: (c) => c.inside,
      cell: (c) => <span className="mono">{c.inside}</span>,
    },
    {
      id: 'outside',
      header: t('conn.outside'),
      accessor: (c) => c.outside,
      cell: (c) => (
        <span className="mono">
          {c.source === 'firewall' ? '—' : c.outside}
          {c.static && (
            <>
              {' '}
              <Badge tone="info">{t('conn.portForward')}</Badge>
            </>
          )}
        </span>
      ),
    },
    {
      id: 'remote',
      header: t('conn.remote'),
      accessor: (c) => c.remote,
      cell: (c) => <span className="mono">{c.remote}</span>,
    },
    {
      id: 'rule',
      header: t('conn.rule'),
      accessor: ruleOf,
      cell: (c) =>
        c.source === 'firewall' && (
          <span>
            {ruleOf(c)}{' '}
            {c.src_zone && (
              <span className="gc-note">
                {t('conn.zones', { from: c.src_zone, to: c.dst_zone ?? '' })}
              </span>
            )}
          </span>
        ),
    },
    {
      id: 'packets',
      header: t('conn.packets'),
      numeric: true,
      accessor: (c) => c.packets,
      cell: (c) => counted(c, formatNumber(c.packets)),
    },
    {
      id: 'bytes',
      header: t('conn.bytes'),
      numeric: true,
      accessor: (c) => c.bytes,
      cell: (c) => counted(c, formatBytes(c.bytes)),
    },
    {
      id: 'idle',
      header: t('conn.idle'),
      numeric: true,
      accessor: (c) => c.idle_seconds,
      cell: (c) => counted(c, `${formatNumber(c.idle_seconds)} s`),
    },
    {
      id: 'ops',
      header: '',
      accessor: () => '',
      cell: (c) =>
        canClose && (
          <Button
            size="sm"
            variant="danger"
            disabled={close.isPending}
            onClick={() => setConfirm(c)}
            aria-label={t('conn.closeNamed', { conn: `${c.inside} → ${c.remote}` })}
          >
            {t('conn.close')}
          </Button>
        ),
    },
  ]

  return (
    <div className="gc-stack">
      {list.isError && <Alert tone="danger">{errorMessage(list.error)}</Alert>}
      {close.isError && <Alert tone="danger">{errorMessage(close.error)}</Alert>}
      <Card title={t('policy.connections')} subtitle={t('conn.subtitle')}>
        <div className="gc-toolbar">
          <Input
            label={t('conn.search')}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('conn.searchHint')}
          />
          {list.data && (
            <span className="gc-note">
              {query
                ? t('policy.filtered', { shown: rows.length, total: all.length })
                : t('conn.count', { n: all.length })}
            </span>
          )}
        </div>
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={keyOf}
          caption={t('policy.connections')}
          emptyMessage={
            list.isPending ? t('common.loading') : query ? t('conn.noMatch') : t('conn.none')
          }
        />
        {list.data?.note && <p className="gc-note">{list.data.note}</p>}
      </Card>
      <Dialog
        open={!!confirm}
        onClose={() => setConfirm(null)}
        title={t('conn.closeTitle')}
        closeLabel={t('common.close')}
        actions={
          <>
            <Button variant="ghost" onClick={() => setConfirm(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="danger"
              disabled={close.isPending}
              onClick={() => {
                if (confirm) close.mutate(confirm, { onSuccess: () => setConfirm(null) })
              }}
            >
              {t('conn.closeConfirm')}
            </Button>
          </>
        }
      >
        {confirm && (
          <p>
            {t(confirm.source === 'firewall' ? 'conn.closeBodyFirewall' : 'conn.closeBody', {
              proto: protoName(confirm.proto),
              inside: confirm.inside,
              remote: confirm.remote,
            })}
          </p>
        )}
      </Dialog>
    </div>
  )
}
