import { useState } from 'react'
import { compact, ptr, splitList } from '../../api/appconfig'
import type { DHCPReservation, DHCPSubnet } from '../../api/appconfig'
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
  subnet: DHCPSubnet
}

/** Reservations are edited as lines "mac address [hostname]". */
function reservationsToText(list?: DHCPReservation[]): string {
  return (list ?? [])
    .map((r) => [r.mac, r.address, r.hostname].filter(Boolean).join(' '))
    .join('\n')
}

function textToReservations(text: string): DHCPReservation[] {
  return text
    .split('\n')
    .map((l) => l.trim().split(/\s+/))
    .filter((p) => p.length >= 2 && p[0] !== '')
    .map(([mac, address, hostname]) => compact({ mac, address, hostname }))
}

export function Dhcp() {
  const working = useWorkingConfig()
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<Row | 'new' | null>(null)
  const net = working.data?.config.network ?? {}
  const problems = working.data?.problems ?? []
  const server = net.dhcp?.server
  const rows: Row[] = (server?.subnets ?? []).map((subnet, index) => ({ index, subnet }))
  const del = useSave()
  const ifaces = [
    ...(net.interfaces ?? []),
    ...(net.vlans ?? []),
    ...(net.bonds ?? []),
    ...(net.bridges ?? []),
  ]
    .filter((i) => (i.addresses ?? []).length > 0)
    .map((i) => i.name)

  const remove = (r: Row) => {
    const last = rows.length === 1
    del.save(
      last
        ? [
            {
              op: 'test',
              path: ptr('network', 'dhcp', 'server', 'subnets', r.index, 'subnet'),
              value: r.subnet.subnet,
            },
            { op: 'remove', path: '/network/dhcp/server' },
          ]
        : [
            {
              op: 'test',
              path: ptr('network', 'dhcp', 'server', 'subnets', r.index, 'subnet'),
              value: r.subnet.subnet,
            },
            { op: 'remove', path: ptr('network', 'dhcp', 'server', 'subnets', r.index) },
          ],
    )
  }

  const columns: Column<Row>[] = [
    {
      id: 'iface',
      header: t('routes.interface'),
      accessor: (r) => r.subnet.interface,
      sortable: true,
      cell: (r) => <span className="mono">{r.subnet.interface}</span>,
    },
    {
      id: 'subnet',
      header: t('dhcp.subnet'),
      accessor: (r) => r.subnet.subnet,
      cell: (r) => <span className="mono">{r.subnet.subnet}</span>,
    },
    {
      id: 'pools',
      header: t('dhcp.pools'),
      accessor: (r) => r.subnet.pools.join(', '),
      cell: (r) => <span className="mono">{r.subnet.pools.join(', ')}</span>,
    },
    {
      id: 'gw',
      header: t('dhcp.gateway'),
      accessor: (r) => r.subnet.gateway ?? '',
      cell: (r) => <span className="mono">{r.subnet.gateway ?? t('dhcp.auto')}</span>,
    },
    { id: 'lease', header: t('dhcp.lease'), accessor: (r) => r.subnet.lease_time ?? '12h' },
    {
      id: 'res',
      header: t('dhcp.reservations'),
      accessor: (r) => r.subnet.reservations?.length ?? 0,
      numeric: true,
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems
          problems={problemsUnder(problems, ptr('network', 'dhcp', 'server', 'subnets', r.index))}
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
              aria-label={t('network.editNamed', { name: r.subnet.subnet })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              onClick={() => remove(r)}
              aria-label={t('network.deleteNamed', { name: r.subnet.subnet })}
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
        title={t('dhcp.title')}
        subtitle={t('dhcp.subtitle')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('dhcp.add')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => String(r.index)}
          caption={t('dhcp.title')}
          loading={working.isLoading}
          emptyMessage={t('dhcp.none')}
        />
      </Card>
      {net.dhcp?.relay && (
        <Card title={t('dhcp.relay')}>
          <p className="mono">
            {net.dhcp.relay.interfaces.join(', ')} → {net.dhcp.relay.servers.join(', ')}
          </p>
          <p className="gc-note">{t('dhcp.relayNote')}</p>
        </Card>
      )}
      {editing && (
        <SubnetDialog
          row={editing === 'new' ? null : editing}
          ifaces={ifaces}
          hasServer={!!server}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

function SubnetDialog({
  row,
  ifaces,
  hasServer,
  onClose,
}: {
  row: Row | null
  ifaces: string[]
  hasServer: boolean
  onClose: () => void
}) {
  const s = row?.subnet
  const [iface, setIface] = useState(s?.interface ?? ifaces[0] ?? '')
  const [subnet, setSubnet] = useState(s?.subnet ?? '')
  const [pools, setPools] = useState((s?.pools ?? []).join('\n'))
  const [gateway, setGateway] = useState(s?.gateway ?? '')
  const [dns, setDns] = useState((s?.dns ?? []).join(', '))
  const [domain, setDomain] = useState(s?.domain ?? '')
  const [lease, setLease] = useState(s?.lease_time ?? '')
  const [reservations, setReservations] = useState(reservationsToText(s?.reservations))
  const { save, busy, error } = useSave(onClose)
  const leaseBad = lease !== '' && !/^(\d+(\.\d+)?(ns|us|µs|ms|s|m|h))+$/.test(lease)
  const poolList = splitList(pools)

  const submit = () => {
    const next: DHCPSubnet = compact({
      interface: iface,
      subnet: subnet.trim(),
      pools: poolList,
      gateway: gateway.trim() || undefined,
      dns: splitList(dns),
      domain: domain.trim() || undefined,
      lease_time: lease || undefined,
      reservations: textToReservations(reservations),
    })
    if (row) {
      save([
        {
          op: 'test',
          path: ptr('network', 'dhcp', 'server', 'subnets', row.index, 'subnet'),
          value: row.subnet.subnet,
        },
        {
          op: 'replace',
          path: ptr('network', 'dhcp', 'server', 'subnets', row.index),
          value: next,
        },
      ])
    } else if (hasServer) {
      save([{ op: 'add', path: '/network/dhcp/server/subnets/-', value: next }])
    } else {
      save([{ op: 'add', path: '/network/dhcp/server', value: { subnets: [next] } }])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.subnet.subnet }) : t('dhcp.add')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || !iface || !subnet.trim() || poolList.length === 0 || leaseBad}
          >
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
          <Input
            label={t('dhcp.subnet')}
            value={subnet}
            onChange={(e) => setSubnet(e.target.value)}
            placeholder="10.20.10.0/24"
          />
        </div>
        <Textarea
          label={t('dhcp.pools')}
          hint={t('dhcp.poolsHint')}
          value={pools}
          onChange={(e) => setPools(e.target.value)}
          rows={2}
        />
        <div className="gc-form__row">
          <Input
            label={t('dhcp.gateway')}
            value={gateway}
            onChange={(e) => setGateway(e.target.value)}
            hint={t('dhcp.gatewayHint')}
          />
          <Input
            label={t('dhcp.dns')}
            value={dns}
            onChange={(e) => setDns(e.target.value)}
            hint={t('dhcp.dnsHint')}
          />
        </div>
        <div className="gc-form__row">
          <Input
            label={t('dhcp.domain')}
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
          />
          <Input
            label={t('dhcp.lease')}
            value={lease}
            onChange={(e) => setLease(e.target.value)}
            placeholder="12h"
            error={leaseBad ? t('dhcp.leaseBad') : undefined}
          />
        </div>
        <Textarea
          label={t('dhcp.reservations')}
          hint={t('dhcp.reservationsHint')}
          value={reservations}
          onChange={(e) => setReservations(e.target.value)}
          rows={3}
        />
      </div>
    </Dialog>
  )
}
