import { useQuery } from '@tanstack/react-query'
import { system } from '../../api/endpoints'
import type { HardwareInfo } from '../../api/types'
import { Alert, Badge, Card, DataTable } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from './util'

type Device = NonNullable<HardwareInfo['inventory']['devices']>[number]

/** Compact "0-3,8,10-11" rendering of a core list. */
function cores(list?: number[] | null): string {
  if (!list || list.length === 0) return '—'
  const sorted = [...list].sort((a, b) => a - b)
  const out: string[] = []
  let start = sorted[0]
  let prev = sorted[0]
  for (const c of sorted.slice(1).concat([Number.NaN])) {
    if (c === prev + 1) {
      prev = c
      continue
    }
    out.push(start === prev ? String(start) : `${start}-${prev}`)
    start = c
    prev = c
  }
  return out.join(',')
}

const deviceColumns: Column<Device>[] = [
  {
    id: 'pci',
    header: 'PCI',
    accessor: (d) => d.pci,
    cell: (d) => <span className="mono">{d.pci}</span>,
    sortable: true,
  },
  {
    id: 'if',
    header: t('dataplane.interface'),
    accessor: (d) => d.if_name,
    cell: (d) => <span className="mono">{d.if_name || '—'}</span>,
  },
  { id: 'driver', header: t('hardware.driver'), accessor: (d) => d.driver },
  {
    id: 'vendor',
    header: t('hardware.vendor'),
    accessor: (d) => `${d.vendor}:${d.device_id}`,
    cell: (d) => (
      <span className="mono">
        {d.vendor}:{d.device_id}
      </span>
    ),
  },
  { id: 'numa', header: 'NUMA', accessor: (d) => d.numa_node, numeric: true },
  { id: 'q', header: t('hardware.queues'), accessor: (d) => d.max_queues, numeric: true },
]

export function Hardware() {
  const q = useQuery({ queryKey: ['system', 'hardware'], queryFn: system.hardware })
  const hw = q.data
  const plan = hw?.plan
  return (
    <div className="gc-stack">
      {q.isError && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      {hw && (
        <div className="gc-grid gc-grid--2">
          <Card title={t('hardware.title')} subtitle={t('hardware.subtitle')}>
            <dl className="gc-kv">
              <dt>{t('hardware.tier')}</dt>
              <dd>
                <Badge tone="info">{hw.tier}</Badge>{' '}
                {hw.override
                  ? t('hardware.overridden', { override: hw.override, auto: hw.auto_tier })
                  : t('hardware.detected')}
              </dd>
              <dt>{t('hardware.cpus')}</dt>
              <dd>{hw.inventory.cpus?.length ?? 0}</dd>
              <dt>{t('hardware.memory')}</dt>
              <dd>{Math.round(hw.inventory.memory_mb / 1024)} GiB</dd>
              <dt>{t('hardware.virtual')}</dt>
              <dd>{hw.inventory.virtual ? t('hardware.yes') : t('hardware.no')}</dd>
            </dl>
          </Card>
          <Card title={t('hardware.plan')} subtitle={t('hardware.planSub')}>
            {hw.plan_error && <Alert tone="danger">{hw.plan_error}</Alert>}
            {plan && (
              <dl className="gc-kv">
                <dt>{t('hardware.mainCore')}</dt>
                <dd className="mono">{plan.main_core}</dd>
                <dt>{t('hardware.vppWorkers')}</dt>
                <dd className="mono">{cores(plan.vpp_workers)}</dd>
                <dt>{t('hardware.serviceCores')}</dt>
                <dd className="mono">{cores(plan.service_cores)}</dd>
                <dt>{t('hardware.suricataWorkers')}</dt>
                {plan.suricata_shared ? (
                  <dd>{t('hardware.suricataShared')}</dd>
                ) : (
                  <dd className="mono">{cores(plan.suricata_workers)}</dd>
                )}
                <dt>{t('hardware.isolated')}</dt>
                <dd>{plan.isolate ? t('hardware.yes') : t('hardware.no')}</dd>
                <dt>{t('hardware.numaNode')}</dt>
                <dd className="mono">{plan.numa_node}</dd>
                <dt>{t('hardware.hugepages')}</dt>
                <dd>
                  {plan.hugepage_mb} MiB ({plan.hugepage_size_kb >= 1048576 ? '1 GiB' : '2 MiB'}{' '}
                  pages)
                </dd>
                <dt>{t('hardware.localClickhouse')}</dt>
                <dd>{plan.run_clickhouse ? t('hardware.yes') : t('hardware.no')}</dd>
              </dl>
            )}
            {(plan?.warnings ?? []).map((w) => (
              <Alert key={w} tone="warning">
                {w}
              </Alert>
            ))}
          </Card>
        </div>
      )}
      <Card title={t('hardware.nics')}>
        <DataTable
          columns={deviceColumns}
          rows={hw?.inventory.devices ?? []}
          rowKey={(d) => d.pci}
          caption={t('hardware.nics')}
          loading={q.isLoading}
          emptyMessage={t('hardware.noNics')}
        />
      </Card>
    </div>
  )
}
