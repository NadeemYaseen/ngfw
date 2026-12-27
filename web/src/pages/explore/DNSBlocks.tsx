import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router'
import { analytics } from '../../api/endpoints'
import type { DNSBlock, DNSBlockCount } from '../../api/types'
import { Alert, Badge, Card, DataTable, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from '../system/util'
import { formatDateTimeMs } from './common'

const listLabel = (kind: string | undefined, name: string) =>
  kind === 'category' ? t('dnsBlocks.category', { name }) : name

/** What the appliance's resolver blocked (ENG-04, ADR-0153): the most blocked names, the
 *  clients and lists, and the latest blocks. With ip, only that client's. */
export function DNSBlocks({ window, ip }: { window: string; ip?: string }) {
  const [text, setText] = useState('')
  const q = useQuery({
    queryKey: ['analytics', 'dns-blocks', window, ip ?? '', text],
    queryFn: () => analytics.dnsBlocks(window, ip, text),
    retry: false,
  })
  const d = q.data
  const recentCols: Column<DNSBlock>[] = [
    {
      id: 'ts',
      header: t('dnsBlocks.time'),
      accessor: (b) => b.ts,
      cell: (b) => formatDateTimeMs(b.ts),
    },
    ...(ip
      ? []
      : [
          {
            id: 'client',
            header: t('dnsBlocks.client'),
            accessor: (b: DNSBlock) => b.client,
            cell: (b: DNSBlock) => (
              <Link className="mono" to={`/clients/${encodeURIComponent(b.client)}`}>
                {b.client}
              </Link>
            ),
          },
        ]),
    {
      id: 'name',
      header: t('dnsBlocks.name'),
      accessor: (b) => b.name,
      cell: (b) => (
        <span className="mono" title={t('dnsBlocks.rule', { rule: b.rule })}>
          {b.name} ({b.type})
        </span>
      ),
    },
    {
      id: 'list',
      header: t('dnsBlocks.list'),
      accessor: (b) => b.list,
      cell: (b) => <Badge>{listLabel(b.list_kind, b.list)}</Badge>,
    },
    { id: 'action', header: t('dnsBlocks.action'), accessor: (b) => b.action },
  ]
  const nameCols: Column<DNSBlockCount>[] = [
    {
      id: 'name',
      header: t('dnsBlocks.name'),
      accessor: (n) => n.key,
      cell: (n) => <span className="mono">{n.key}</span>,
    },
    { id: 'blocks', header: t('dnsBlocks.blocks'), accessor: (n) => n.blocks },
    ...(ip
      ? []
      : [
          {
            id: 'clients',
            header: t('dnsBlocks.clients'),
            accessor: (n: DNSBlockCount) => n.clients ?? 0,
          },
        ]),
  ]
  return (
    <Card
      title={t('dnsBlocks.title')}
      subtitle={t(ip ? 'dnsBlocks.subtitleClient' : 'dnsBlocks.subtitle', {
        n: d?.total ?? 0,
      })}
      flush
    >
      <div className="gc-toolbar">
        <Input
          label={t('dnsBlocks.search')}
          value={text}
          onChange={(e) => setText(e.target.value)}
          maxLength={128}
        />
        {(d?.lists ?? []).map((l) => (
          <Badge key={`${l.list_kind}/${l.key}`}>
            {listLabel(l.list_kind, l.key)}: {l.blocks}
          </Badge>
        ))}
      </div>
      {q.error && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      {d?.detail_window && <p className="gc-note">{t('dnsBlocks.detailWindow')}</p>}
      {!ip && (
        <DataTable
          columns={nameCols}
          rows={d?.names ?? []}
          rowKey={(n) => n.key}
          loading={q.isLoading}
          caption={t('dnsBlocks.topNames')}
          emptyMessage={t('dnsBlocks.none')}
        />
      )}
      <DataTable
        columns={recentCols}
        rows={d?.recent ?? []}
        rowKey={(b) => `${b.ts}-${b.client}-${b.name}-${b.type}`}
        loading={q.isLoading}
        caption={t('dnsBlocks.recent')}
        emptyMessage={t('dnsBlocks.none')}
      />
    </Card>
  )
}
