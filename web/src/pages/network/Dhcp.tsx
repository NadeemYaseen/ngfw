import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../../api/client'
import { compact, ptr, splitList } from '../../api/appconfig'
import type { DHCPReservation, DHCPSubnet } from '../../api/appconfig'
import { useWorkingConfig } from '../../api/hooks'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Dialog,
  Input,
  Select,
  Textarea,
} from '../../design/components'
import type { Column } from '../../design/components'
import { formatDateTime } from '../system/util'
import { t } from '../../i18n'
import { RouterAdvertsCard } from './RouterAdverts'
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
      {rows.length > 0 && <LeasesCard subnets={rows} />}
      <RouterAdvertsCard />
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

interface Lease {
  ip: string
  mac: string
  hostname?: string
  interface?: string
  zone?: string
  expires: string
}

/** IPv4 address to a number, for "is it in this subnet". */
function ip4(a: string): number | null {
  const p = a.split('.').map(Number)
  if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null
  return ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0
}

function inSubnet(ip: string, cidr: string): boolean {
  const [net, bits] = cidr.split('/')
  const a = ip4(ip)
  const n = ip4(net)
  const b = Number(bits)
  if (a === null || n === null || !Number.isInteger(b)) return false
  const mask = b === 0 ? 0 : (0xffffffff << (32 - b)) >>> 0
  return (a & mask) >>> 0 === (n & mask) >>> 0
}

/** Active leases of the DHCP server, each of which can be made a fixed reservation. */
function LeasesCard({ subnets }: { subnets: Row[] }) {
  const canEdit = useCanEdit()
  const save = useSave()
  const q = useQuery({
    queryKey: ['dhcp', 'leases'],
    queryFn: () => api<{ running: boolean; leases: Lease[] }>('/api/v1/dhcp/leases'),
    refetchInterval: 30_000,
    retry: false,
  })
  const reservedMACs = new Set(
    subnets.flatMap((r) => (r.subnet.reservations ?? []).map((x) => x.mac.toLowerCase())),
  )
  const reserve = (l: Lease) => {
    const row = subnets.find((r) => inSubnet(l.ip, r.subnet.subnet))
    if (!row) return
    const res: DHCPReservation = compact({
      mac: l.mac,
      address: l.ip,
      hostname: l.hostname || undefined,
    })
    const path = ptr('network', 'dhcp', 'server', 'subnets', row.index, 'reservations')
    save.save([
      row.subnet.reservations
        ? { op: 'add', path: `${path}/-`, value: res }
        : { op: 'add', path, value: [res] },
    ])
  }
  const columns: Column<Lease>[] = [
    {
      id: 'ip',
      header: t('dhcp.address'),
      accessor: (l) => ip4(l.ip) ?? 0,
      sortable: true,
      cell: (l) => <span className="mono">{l.ip}</span>,
    },
    {
      id: 'mac',
      header: 'MAC',
      accessor: (l) => l.mac,
      cell: (l) => <span className="mono">{l.mac}</span>,
    },
    { id: 'host', header: t('dhcp.hostname'), accessor: (l) => l.hostname ?? '', sortable: true },
    { id: 'if', header: t('dataplane.interface'), accessor: (l) => l.interface ?? '' },
    {
      id: 'expires',
      header: t('dhcp.expires'),
      accessor: (l) => l.expires,
      sortable: true,
      cell: (l) => formatDateTime(l.expires),
    },
    {
      id: 'actions',
      header: t('table.action'),
      accessor: () => '',
      cell: (l) =>
        reservedMACs.has(l.mac.toLowerCase()) ? (
          <Badge tone="info">{t('dhcp.reserved')}</Badge>
        ) : (
          canEdit &&
          subnets.some((r) => inSubnet(l.ip, r.subnet.subnet)) && (
            <Button
              size="sm"
              onClick={() => reserve(l)}
              disabled={save.busy}
              aria-label={t('dhcp.reserveNamed', { ip: l.ip })}
            >
              {t('dhcp.reserve')}
            </Button>
          )
        ),
    },
  ]
  return (
    <Card title={t('dhcp.leases')} subtitle={t('dhcp.leasesSub')}>
      {save.error && <Alert tone="danger">{save.error}</Alert>}
      {q.data && !q.data.running ? (
        <p className="gc-note">{t('dhcp.notRunning')}</p>
      ) : (
        <DataTable
          columns={columns}
          rows={q.data?.leases ?? []}
          rowKey={(l) => l.ip}
          caption={t('dhcp.leases')}
          loading={q.isLoading}
          emptyMessage={t('dhcp.noLeases')}
        />
      )}
    </Card>
  )
}
