import { useQuery } from '@tanstack/react-query'
import { Alert, Badge, Card, DataTable, PageHeader } from '../../design/components'
import type { Column } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { Calculator } from '../Calculator'
import { errorText, useIPDR } from '../client'
import type { Capacity as Data, Pool, PortUse } from '../types'
import { useTime } from '../view'

/** A share with its meter; from 75 % it needs attention, which the badge says in words. */
function Percent({ v }: { v: number }) {
  return (
    <span>
      <span className="ipdr-meter" aria-hidden="true">
        <span style={{ width: `${Math.min(v, 100)}%` }} />
      </span>
      {formatNumber(v, { maximumFractionDigits: 1 })} %{' '}
      {v >= 75 && (
        <Badge tone={v >= 90 ? 'danger' : 'warning'}>
          {t(v >= 90 ? 'ipdr.capacity.full' : 'ipdr.capacity.high')}
        </Badge>
      )}
    </span>
  )
}

/** How full the NAT was: addresses, subscribers and pools. */
export function Capacity() {
  const api = useIPDR()
  const time = useTime()
  const q = useQuery({
    queryKey: ['ipdr', 'capacity'],
    queryFn: () => api.call<Data>('/capacity'),
  })
  const use = (label: string): Column<PortUse>[] => [
    { id: 'label', header: label, accessor: (r) => r.label },
    {
      id: 'pct',
      header: t('ipdr.capacity.used'),
      accessor: (r) => r.percent,
      cell: (r) => <Percent v={r.percent} />,
    },
    {
      id: 'ports',
      header: t('ipdr.sub.ports'),
      accessor: (r) => r.ports,
      cell: (r) => `${formatNumber(r.ports)} / ${formatNumber(r.of)} ${r.proto}`,
      numeric: true,
    },
    {
      id: 'at',
      header: t('ipdr.capacity.at'),
      accessor: (r) => r.at,
      cell: (r) => <span className="mono">{time(r.at)}</span>,
    },
    { id: 'device', header: t('ipdr.source'), accessor: (r) => r.device },
  ]
  const pools: Column<Pool>[] = [
    { id: 'label', header: t('ipdr.capacity.pool'), accessor: (r) => r.label },
    {
      id: 'kind',
      header: t('ipdr.capacity.kind'),
      accessor: (r) => t(`ipdr.capacity.kind.${r.kind}` as 'ipdr.capacity.kind.blocks'),
    },
    {
      id: 'pct',
      header: t('ipdr.capacity.used'),
      accessor: (r) => r.percent,
      cell: (r) => <Percent v={r.percent} />,
    },
    {
      id: 'used',
      header: t('ipdr.capacity.subscribers'),
      accessor: (r) => r.used,
      cell: (r) => `${formatNumber(r.used)} / ${formatNumber(r.of)}`,
      numeric: true,
    },
    {
      id: 'ports',
      header: t('ipdr.capacity.portsEach'),
      accessor: (r) => r.ports,
      cell: (r) => formatNumber(r.ports),
      numeric: true,
    },
    { id: 'device', header: t('ipdr.source'), accessor: (r) => r.device },
  ]
  const key = (r: { device: string; label: string; proto?: string }) =>
    `${r.device}/${r.label}/${r.proto ?? ''}`
  return (
    <div className="ipdr-stack">
      <PageHeader title={t('ipdr.nav.capacity')} subtitle={t('ipdr.capacity.subtitle')} />
      {q.isError && <Alert tone="danger">{errorText(q.error)}</Alert>}
      <Card title={t('ipdr.capacity.addresses')} subtitle={t('ipdr.capacity.addressesHelp')} flush>
        <DataTable
          caption={t('ipdr.capacity.addresses')}
          columns={use(t('ipdr.c.public'))}
          rows={q.data?.addresses ?? []}
          rowKey={key}
          loading={q.isLoading}
          emptyMessage={t('ipdr.capacity.none')}
        />
      </Card>
      <Card title={t('ipdr.capacity.bySubscriber')} flush>
        <DataTable
          caption={t('ipdr.capacity.bySubscriber')}
          columns={use(t('ipdr.l.user'))}
          rows={q.data?.subscribers ?? []}
          rowKey={key}
          loading={q.isLoading}
          emptyMessage={t('ipdr.capacity.none')}
        />
      </Card>
      <Card title={t('ipdr.capacity.pools')} flush>
        <DataTable
          caption={t('ipdr.capacity.pools')}
          columns={pools}
          rows={q.data?.pools ?? []}
          rowKey={key}
          loading={q.isLoading}
          emptyMessage={t('ipdr.capacity.noPools')}
        />
      </Card>
      <Calculator />
    </div>
  )
}
