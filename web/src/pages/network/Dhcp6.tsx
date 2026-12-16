import { useState } from 'react'
import { compact, ptr, splitList } from '../../api/appconfig'
import type { DHCP6Reservation, DHCPSubnet6 } from '../../api/appconfig'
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
import { network6, str6, v6 } from './vpnutil'

export interface Row6 {
  index: number
  subnet: DHCPSubnet6
}

/** Reservations are edited as lines "duid address [hostname]". */
function reservationsToText(list?: DHCP6Reservation[]): string {
  return (list ?? [])
    .map((r) => [r.duid, r.address, r.hostname].filter(Boolean).join(' '))
    .join('\n')
}

function textToReservations(text: string): DHCP6Reservation[] {
  return text
    .split('\n')
    .map((l) => l.trim().split(/\s+/))
    .filter((p) => p.length >= 2 && p[0] !== '')
    .map(([duid, address, hostname]) => compact({ duid, address, hostname }))
}

/** The interfaces' global IPv6 prefixes, for the subnet field's default. */
function prefixesOf(addresses: string[] = []): string[] {
  return addresses
    .filter((a) => a.includes(':') && !a.toLowerCase().startsWith('fe80'))
    .map((a) => network6(a))
    .filter((p): p is string => p !== null)
}

/** The DHCPv6 server (DP-06, ADR-0078): subnets per interface, with the RA mode beside them. */
export function Dhcp6Card() {
  const working = useWorkingConfig()
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<Row6 | 'new' | null>(null)
  const net = working.data?.config.network ?? {}
  const problems = working.data?.problems ?? []
  const server = net.dhcp?.server6
  const rows: Row6[] = (server?.subnets ?? []).map((subnet, index) => ({ index, subnet }))
  const del = useSave()
  const prefixes: Record<string, string[]> = {}
  for (const i of [
    ...(net.interfaces ?? []),
    ...(net.vlans ?? []),
    ...(net.bonds ?? []),
    ...(net.bridges ?? []),
  ]) {
    const p = prefixesOf(i.addresses)
    if (!i.management && p.length > 0) prefixes[i.name] = p
  }
  const raMode = (iface: string) =>
    (net.router_advertisements ?? []).find((r) => r.interface === iface)?.mode
  const managed = (iface: string) => ['dhcpv6', 'assisted'].includes(raMode(iface) ?? '')

  const remove = (r: Row6) =>
    del.save([
      {
        op: 'test',
        path: ptr('network', 'dhcp', 'server6', 'subnets', r.index, 'subnet'),
        value: r.subnet.subnet,
      },
      rows.length === 1
        ? { op: 'remove', path: '/network/dhcp/server6' }
        : { op: 'remove', path: ptr('network', 'dhcp', 'server6', 'subnets', r.index) },
    ])

  const columns: Column<Row6>[] = [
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
      id: 'ra',
      header: t('dhcp6.raMode'),
      accessor: (r) => raMode(r.subnet.interface) ?? '',
      cell: (r) => {
        const m = raMode(r.subnet.interface)
        return m ||
          (net.router_advertisements ?? []).some((x) => x.interface === r.subnet.interface)
          ? t(`ra.mode.${m ?? 'slaac'}`)
          : '—'
      },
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
          problems={problemsUnder(problems, ptr('network', 'dhcp', 'server6', 'subnets', r.index))}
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

  const unmanaged = rows.filter((r) => !managed(r.subnet.interface)).map((r) => r.subnet.interface)
  return (
    <Card
      title={t('dhcp6.title')}
      subtitle={t('dhcp6.subtitle')}
      actions={
        canEdit &&
        Object.keys(prefixes).length > 0 && (
          <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
            {t('dhcp6.add')}
          </Button>
        )
      }
    >
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      {unmanaged.length > 0 && (
        <p className="gc-note">{t('dhcp6.noRA', { iface: unmanaged.join(', ') })}</p>
      )}
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r) => String(r.index)}
        caption={t('dhcp6.title')}
        loading={working.isLoading}
        emptyMessage={t('dhcp6.none')}
      />
      {editing && (
        <Subnet6Dialog
          row={editing === 'new' ? null : editing}
          prefixes={prefixes}
          taken={rows.map((r) => r.subnet.interface)}
          hasServer={!!server}
          onClose={() => setEditing(null)}
        />
      )}
    </Card>
  )
}

/** A pool of 4096 addresses at ::1000 in the prefix, clear of the router's low addresses. */
function defaultPool(prefix: string): string {
  const [p, b] = prefix.split('/')
  const n = v6(p)
  if (n === null || !(Number(b) <= 116)) return ''
  return `${str6(n + 0x1000n)}-${str6(n + 0x1fffn)}`
}

function Subnet6Dialog({
  row,
  prefixes,
  taken,
  hasServer,
  onClose,
}: {
  row: Row6 | null
  prefixes: Record<string, string[]>
  taken: string[]
  hasServer: boolean
  onClose: () => void
}) {
  const s = row?.subnet
  const ifaces = Object.keys(prefixes).filter((i) => i === s?.interface || !taken.includes(i))
  const first = s?.interface ?? ifaces[0] ?? ''
  const [iface, setIface] = useState(first)
  const [subnet, setSubnet] = useState(s?.subnet ?? prefixes[first]?.[0] ?? '')
  const [pools, setPools] = useState(
    (s?.pools ?? [defaultPool(prefixes[first]?.[0] ?? '')].filter(Boolean)).join('\n'),
  )
  const [dns, setDns] = useState((s?.dns ?? []).join(', '))
  const [domains, setDomains] = useState((s?.search_domains ?? []).join(', '))
  const [lease, setLease] = useState(s?.lease_time ?? '')
  const [reservations, setReservations] = useState(reservationsToText(s?.reservations))
  const { save, busy, error } = useSave(onClose)
  const leaseBad = lease !== '' && !/^(\d+(\.\d+)?(ns|us|µs|ms|s|m|h))+$/.test(lease)
  const poolList = splitList(pools)

  const pick = (i: string) => {
    setIface(i)
    if (!row) {
      const p = prefixes[i]?.[0] ?? ''
      setSubnet(p)
      setPools(defaultPool(p))
    }
  }

  const submit = () => {
    const next: DHCPSubnet6 = compact({
      interface: iface,
      subnet: subnet.trim(),
      pools: poolList,
      dns: splitList(dns),
      search_domains: splitList(domains),
      lease_time: lease || undefined,
      reservations: textToReservations(reservations),
    })
    if (row) {
      save([
        {
          op: 'test',
          path: ptr('network', 'dhcp', 'server6', 'subnets', row.index, 'subnet'),
          value: row.subnet.subnet,
        },
        {
          op: 'replace',
          path: ptr('network', 'dhcp', 'server6', 'subnets', row.index),
          value: next,
        },
      ])
    } else if (hasServer) {
      save([{ op: 'add', path: '/network/dhcp/server6/subnets/-', value: next }])
    } else {
      save([{ op: 'add', path: '/network/dhcp/server6', value: { subnets: [next] } }])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.subnet.subnet }) : t('dhcp6.add')}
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
            onChange={(e) => pick(e.target.value)}
            options={ifaces.map((i) => ({ value: i, label: i }))}
          />
          <Input
            label={t('dhcp.subnet')}
            value={subnet}
            onChange={(e) => setSubnet(e.target.value)}
            hint={t('dhcp6.subnetHint')}
          />
        </div>
        <Textarea
          label={t('dhcp.pools')}
          hint={t('dhcp6.poolsHint')}
          value={pools}
          onChange={(e) => setPools(e.target.value)}
          rows={2}
        />
        <div className="gc-form__row">
          <Input
            label={t('dhcp.dns')}
            value={dns}
            onChange={(e) => setDns(e.target.value)}
            hint={t('dhcp6.dnsHint')}
          />
          <Input
            label={t('dhcp6.domains')}
            value={domains}
            onChange={(e) => setDomains(e.target.value)}
          />
        </div>
        <Input
          label={t('dhcp.lease')}
          value={lease}
          onChange={(e) => setLease(e.target.value)}
          placeholder="12h"
          error={leaseBad ? t('dhcp.leaseBad') : undefined}
        />
        <Textarea
          label={t('dhcp.reservations')}
          hint={t('dhcp6.reservationsHint')}
          value={reservations}
          onChange={(e) => setReservations(e.target.value)}
          rows={3}
        />
      </div>
    </Dialog>
  )
}
