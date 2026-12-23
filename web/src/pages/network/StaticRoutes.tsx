import { useState } from 'react'
import { compact, ptr } from '../../api/appconfig'
import type { StaticRoute } from '../../api/appconfig'
import { useWorkingConfig } from '../../api/hooks'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  DataTable,
  Dialog,
  Input,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { problemsUnder, RowProblems, useCanEdit, useSave } from './shared'
import { Vrfs } from './Vrfs'

interface Row {
  index: number
  route: StaticRoute
}

export function StaticRoutes() {
  const working = useWorkingConfig()
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<Row | 'new' | null>(null)
  const net = working.data?.config.network ?? {}
  const problems = working.data?.problems ?? []
  const rows: Row[] = (net.static_routes ?? []).map((route, index) => ({ index, route }))
  const del = useSave()
  const ifaces = [
    ...(net.interfaces ?? []),
    ...(net.vlans ?? []),
    ...(net.bonds ?? []),
    ...(net.bridges ?? []),
  ].map((i) => i.name)

  const columns: Column<Row>[] = [
    {
      id: 'prefix',
      header: t('routes.prefix'),
      accessor: (r) => r.route.prefix,
      sortable: true,
      cell: (r) => <span className="mono">{r.route.prefix}</span>,
    },
    {
      id: 'via',
      header: t('routes.via'),
      accessor: (r) => r.route.next_hop ?? r.route.interface ?? '',
      cell: (r) =>
        r.route.blackhole ? (
          <Badge tone="danger">blackhole</Badge>
        ) : (
          <span className="mono">
            {[r.route.next_hop, r.route.interface].filter(Boolean).join(' dev ')}
          </span>
        ),
    },
    { id: 'vrf', header: 'VRF', accessor: (r) => r.route.vrf ?? '' },
    {
      id: 'metric',
      header: t('routes.metric'),
      accessor: (r) => r.route.metric ?? 1,
      numeric: true,
    },
    { id: 'desc', header: t('network.description'), accessor: (r) => r.route.description ?? '' },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems problems={problemsUnder(problems, ptr('network', 'static_routes', r.index))} />
      ),
    },
    {
      id: 'actions',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) =>
        canEdit && (
          <span className="gc-toolbar" style={{ marginBottom: 0 }}>
            <Button
              size="sm"
              onClick={() => setEditing(r)}
              aria-label={t('network.editNamed', { name: r.route.prefix })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              aria-label={t('network.deleteNamed', { name: r.route.prefix })}
              onClick={() =>
                del.save([
                  {
                    op: 'test',
                    path: ptr('network', 'static_routes', r.index, 'prefix'),
                    value: r.route.prefix,
                  },
                  { op: 'remove', path: ptr('network', 'static_routes', r.index) },
                ])
              }
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]

  return (
    <div className="gc-stack">
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      <Card
        title={t('network.routes')}
        subtitle={t('routes.subtitle')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('routes.add')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => String(r.index)}
          caption={t('network.routes')}
          loading={working.isLoading}
          emptyMessage={t('routes.none')}
        />
      </Card>
      <Vrfs net={net} problems={problems} />
      {editing && (
        <RouteDialog
          row={editing === 'new' ? null : editing}
          ifaces={ifaces}
          vrfs={(net.vrfs ?? []).map((v) => v.name)}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

function RouteDialog({
  row,
  ifaces,
  vrfs,
  onClose,
}: {
  row: Row | null
  ifaces: string[]
  vrfs: string[]
  onClose: () => void
}) {
  const r = row?.route
  const [prefix, setPrefix] = useState(r?.prefix ?? '')
  const [nextHop, setNextHop] = useState(r?.next_hop ?? '')
  const [iface, setIface] = useState(r?.interface ?? '')
  const [blackhole, setBlackhole] = useState(!!r?.blackhole)
  const [vrf, setVrf] = useState(r?.vrf ?? '')
  const [metric, setMetric] = useState(r?.metric ? String(r.metric) : '')
  const [description, setDescription] = useState(r?.description ?? '')
  const { save, busy, error } = useSave(onClose)
  const metricNum = metric === '' ? undefined : Number(metric)
  const metricBad =
    metricNum !== undefined && (!Number.isInteger(metricNum) || metricNum < 0 || metricNum > 255)
  const targetMissing = !blackhole && !nextHop.trim() && !iface

  const submit = () => {
    const route: StaticRoute = compact({
      prefix: prefix.trim(),
      next_hop: blackhole ? undefined : nextHop.trim() || undefined,
      interface: blackhole ? undefined : iface || undefined,
      blackhole: blackhole || undefined,
      vrf: vrf || undefined,
      metric: metricNum,
      description: description.trim() || undefined,
    })
    if (row) {
      save([
        {
          op: 'test',
          path: ptr('network', 'static_routes', row.index, 'prefix'),
          value: row.route.prefix,
        },
        { op: 'replace', path: ptr('network', 'static_routes', row.index), value: route },
      ])
    } else {
      save([{ op: 'add', path: '/network/static_routes/-', value: route }])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.route.prefix }) : t('routes.add')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || !prefix.trim() || metricBad || targetMissing}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <Input
          label={t('routes.prefix')}
          value={prefix}
          onChange={(e) => setPrefix(e.target.value)}
          placeholder="10.30.0.0/16"
        />
        <Checkbox
          label={t('routes.blackhole')}
          checked={blackhole}
          onChange={(e) => setBlackhole(e.target.checked)}
        />
        {!blackhole && (
          <div className="gc-form__row">
            <Input
              label={t('routes.nextHop')}
              value={nextHop}
              onChange={(e) => setNextHop(e.target.value)}
              placeholder="10.20.10.254"
            />
            <Select
              label={t('routes.interface')}
              value={iface}
              onChange={(e) => setIface(e.target.value)}
              options={[
                { value: '', label: t('routes.anyInterface') },
                ...ifaces.map((i) => ({ value: i, label: i })),
              ]}
            />
          </div>
        )}
        {targetMissing && <p className="gc-note">{t('routes.needTarget')}</p>}
        <div className="gc-form__row">
          <Select
            label="VRF"
            value={vrf}
            onChange={(e) => setVrf(e.target.value)}
            options={[
              { value: '', label: t('network.defaultVrf') },
              ...vrfs.map((v) => ({ value: v, label: v })),
            ]}
          />
          <Input
            label={t('routes.metric')}
            inputMode="numeric"
            value={metric}
            onChange={(e) => setMetric(e.target.value)}
            placeholder="1"
            error={metricBad ? t('routes.metricRange') : undefined}
          />
        </div>
        <Input
          label={t('network.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          maxLength={128}
        />
      </div>
    </Dialog>
  )
}
