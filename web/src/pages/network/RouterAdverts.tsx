import { useState } from 'react'
import { compact, ptr, splitList } from '../../api/appconfig'
import type { RouterAdvert } from '../../api/appconfig'
import { useWorkingConfig } from '../../api/hooks'
import {
  Alert,
  Button,
  Card,
  DataTable,
  Dialog,
  Input,
  Select,
  Textarea,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { problemsUnder, RowProblems, useCanEdit, useSave } from './shared'

interface Row {
  index: number
  ra: RouterAdvert
}

const isV6 = (a: string) => a.includes(':')

/** IPv6 router advertisements per LAN interface (DP-06, ADR-0074). */
export function RouterAdvertsCard() {
  const working = useWorkingConfig()
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<Row | 'new' | null>(null)
  const net = working.data?.config.network ?? {}
  const problems = working.data?.problems ?? []
  const list = net.router_advertisements ?? []
  const rows: Row[] = list.map((ra, index) => ({ index, ra }))
  const del = useSave()
  const taken = new Set(list.map((r) => r.interface))
  const v6 = [
    ...(net.interfaces ?? []),
    ...(net.vlans ?? []),
    ...(net.bonds ?? []),
    ...(net.bridges ?? []),
  ].filter(
    (i) =>
      !i.management &&
      (i.ipv6_delegated || (i.addresses ?? []).some((a) => isV6(a) && !a.startsWith('fe80'))),
  )

  const remove = (r: Row) =>
    del.save([
      {
        op: 'test',
        path: ptr('network', 'router_advertisements', r.index, 'interface'),
        value: r.ra.interface,
      },
      rows.length === 1
        ? { op: 'remove', path: '/network/router_advertisements' }
        : { op: 'remove', path: ptr('network', 'router_advertisements', r.index) },
    ])

  const columns: Column<Row>[] = [
    {
      id: 'iface',
      header: t('routes.interface'),
      accessor: (r) => r.ra.interface,
      sortable: true,
      cell: (r) => <span className="mono">{r.ra.interface}</span>,
    },
    { id: 'mode', header: t('ra.mode'), accessor: (r) => t(`ra.mode.${r.ra.mode ?? 'slaac'}`) },
    {
      id: 'prefixes',
      header: t('ra.prefixes'),
      accessor: (r) => (r.ra.prefixes ?? []).join(', '),
      cell: (r) => <span className="mono">{(r.ra.prefixes ?? []).join(', ') || t('ra.auto')}</span>,
    },
    {
      id: 'dns',
      header: t('ra.dns'),
      accessor: (r) => (r.ra.dns ?? []).join(', '),
      cell: (r) => <span className="mono">{(r.ra.dns ?? []).join(', ') || t('dhcp.auto')}</span>,
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems
          problems={problemsUnder(problems, ptr('network', 'router_advertisements', r.index))}
        />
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
              aria-label={t('network.editNamed', { name: r.ra.interface })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              onClick={() => remove(r)}
              aria-label={t('network.deleteNamed', { name: r.ra.interface })}
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]

  const free = v6.map((i) => i.name).filter((n) => !taken.has(n))
  return (
    <Card
      title={t('ra.title')}
      subtitle={t('ra.subtitle')}
      actions={
        canEdit && (
          <Button
            size="sm"
            variant="primary"
            onClick={() => setEditing('new')}
            disabled={free.length === 0}
          >
            {t('ra.add')}
          </Button>
        )
      }
    >
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r) => r.ra.interface}
        caption={t('ra.title')}
        loading={working.isLoading}
        emptyMessage={t('ra.none')}
      />
      {canEdit && free.length === 0 && rows.length === 0 && (
        <p className="gc-note">{t('ra.noIPv6')}</p>
      )}
      {editing && (
        <RADialog
          row={editing === 'new' ? null : editing}
          ifaces={editing === 'new' ? free : [editing.ra.interface, ...free]}
          exists={list.length > 0}
          onClose={() => setEditing(null)}
        />
      )}
    </Card>
  )
}

function RADialog({
  row,
  ifaces,
  exists,
  onClose,
}: {
  row: Row | null
  ifaces: string[]
  exists: boolean
  onClose: () => void
}) {
  const r = row?.ra
  const [iface, setIface] = useState(r?.interface ?? ifaces[0] ?? '')
  const [mode, setMode] = useState<string>(r?.mode ?? 'slaac')
  const [prefixes, setPrefixes] = useState((r?.prefixes ?? []).join('\n'))
  const [dns, setDns] = useState((r?.dns ?? []).join(', '))
  const [domains, setDomains] = useState((r?.search_domains ?? []).join(', '))
  const [priority, setPriority] = useState<string>(r?.priority ?? 'medium')
  const [interval, setRaInterval] = useState(r?.interval ?? '')
  const { save, busy, error } = useSave(onClose)
  const intervalBad = interval !== '' && !/^(\d+(\.\d+)?(ms|s|m|h))+$/.test(interval)

  const submit = () => {
    const next: RouterAdvert = compact({
      interface: iface,
      mode: mode === 'slaac' ? undefined : (mode as RouterAdvert['mode']),
      prefixes: splitList(prefixes),
      dns: splitList(dns),
      search_domains: splitList(domains),
      priority: priority === 'medium' ? undefined : (priority as RouterAdvert['priority']),
      interval: interval || undefined,
    })
    if (row) {
      save([
        {
          op: 'test',
          path: ptr('network', 'router_advertisements', row.index, 'interface'),
          value: row.ra.interface,
        },
        { op: 'replace', path: ptr('network', 'router_advertisements', row.index), value: next },
      ])
    } else if (exists) {
      save([{ op: 'add', path: '/network/router_advertisements/-', value: next }])
    } else {
      save([{ op: 'add', path: '/network/router_advertisements', value: [next] }])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.ra.interface }) : t('ra.add')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || !iface || intervalBad}>
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <div className="gc-form__row">
          <Select
            label={t('routes.interface')}
            value={iface}
            onChange={(e) => setIface(e.target.value)}
            options={ifaces.map((i) => ({ value: i, label: i }))}
          />
          <Select
            label={t('ra.mode')}
            value={mode}
            onChange={(e) => setMode(e.target.value)}
            options={(['slaac', 'router-only', 'dhcpv6', 'assisted'] as const).map((m) => ({
              value: m,
              label: t(`ra.mode.${m}`),
            }))}
            hint={t('ra.modeHint')}
          />
        </div>
        <Textarea
          label={t('ra.prefixes')}
          hint={t('ra.prefixesHint')}
          value={prefixes}
          onChange={(e) => setPrefixes(e.target.value)}
          rows={2}
        />
        <div className="gc-form__row">
          <Input
            label={t('ra.dns')}
            hint={t('ra.dnsHint')}
            value={dns}
            onChange={(e) => setDns(e.target.value)}
          />
          <Input
            label={t('ra.domains')}
            value={domains}
            onChange={(e) => setDomains(e.target.value)}
          />
        </div>
        <div className="gc-form__row">
          <Select
            label={t('ra.priority')}
            value={priority}
            onChange={(e) => setPriority(e.target.value)}
            options={(['low', 'medium', 'high'] as const).map((p) => ({
              value: p,
              label: t(`ra.priority.${p}`),
            }))}
          />
          <Input
            label={t('ra.interval')}
            hint={t('ra.intervalHint')}
            value={interval}
            onChange={(e) => setRaInterval(e.target.value)}
            placeholder="10m"
            error={intervalBad ? t('dhcp.leaseBad') : undefined}
          />
        </div>
      </div>
    </Dialog>
  )
}
