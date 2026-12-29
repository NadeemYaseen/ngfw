import { useQuery } from '@tanstack/react-query'
import { useMemo, useState } from 'react'
import { api } from '../../api/client'
import { compact, ptr, splitList } from '../../api/appconfig'
import type { Bond, Bridge, IPConfig, Network, VLAN } from '../../api/appconfig'
import { useWorkingConfig } from '../../api/hooks'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  CheckList,
  DataTable,
  Dialog,
  Input,
  Select,
  Textarea,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { PPPoECard } from './Pppoe'
import { PPPoEServerCard } from './PppoeServer'
import { LldpCard } from './Lldp'
import { MultiWanCard } from './MultiWan'
import { ShapingCard } from './Shaping'
import { problemsUnder, RowProblems, useCanEdit, useSave } from './shared'

type Kind = 'interfaces' | 'vlans' | 'bonds' | 'bridges'

interface Row {
  kind: Kind
  index: number
  name: string
  item: IPConfig & {
    name: string
    parent?: string
    id?: number
    members?: string[]
    mode?: string
    filtering?: boolean
  }
}

const KIND_LABEL: Record<Kind, string> = {
  interfaces: t('network.kind.interface'),
  vlans: t('network.kind.vlan'),
  bonds: t('network.kind.bond'),
  bridges: t('network.kind.bridge'),
}

function rowsOf(net: Network): Row[] {
  const out: Row[] = []
  const add = (kind: Kind, list?: Array<Row['item']>) =>
    list?.forEach((item, index) => out.push({ kind, index, name: item.name, item }))
  add('interfaces', net.interfaces)
  add('bonds', net.bonds)
  add('vlans', net.vlans)
  add('bridges', net.bridges)
  return out
}

/**
 * Interfaces that may join a new bond: data-plane interfaces that are in no bond or bridge yet.
 * A member carries no address of its own (the bond has them); validation says so if it does.
 */
function bondCandidates(net: Network): string[] {
  const taken = new Set([
    ...(net.bonds ?? []).flatMap((b) => b.members),
    ...(net.bridges ?? []).flatMap((b) => b.members),
  ])
  return (net.interfaces ?? [])
    .filter((i) => !i.management && !taken.has(i.name))
    .map((i) => i.name)
}

/** Interfaces, VLANs and bonds that may join a new bridge: in no bond or bridge yet. */
function bridgeCandidates(net: Network): string[] {
  const taken = new Set([
    ...(net.bonds ?? []).flatMap((b) => b.members),
    ...(net.bridges ?? []).flatMap((b) => b.members),
  ])
  return [
    ...(net.interfaces ?? []).filter((i) => !i.management).map((i) => i.name),
    ...(net.vlans ?? []).map((v) => v.name),
    ...(net.bonds ?? []).map((b) => b.name),
  ].filter((n) => !taken.has(n))
}

/** GET /api/v1/network/bonds: live state of the bonds' ports (DP-05). */
interface BondState {
  name: string
  mode: string
  active_members: number
  members: Array<{
    port: string
    link_up: boolean
    in_use: boolean
    partner?: string
    no_lacp_partner?: boolean
  }>
}

/** One badge per port of a bond: carrying traffic, link down, or no LACP partner. */
function BondPorts({ state }: { state?: BondState }) {
  if (!state) return null
  const lacp = state.mode === 'lacp'
  return (
    <span className="gc-toolbar" style={{ marginBottom: 0 }}>
      {state.members.map((m) => {
        const [tone, label] = !m.link_up
          ? (['danger', t('bond.linkDown')] as const)
          : lacp && m.no_lacp_partner
            ? (['warning', t('bond.noPartner')] as const)
            : lacp && !m.in_use
              ? (['warning', t('bond.standby')] as const)
              : (['success', lacp ? t('bond.inUse') : t('bond.linkUp')] as const)
        return (
          <Badge key={m.port} tone={tone}>
            <span title={m.partner ? t('bond.partner', { id: m.partner }) : undefined}>
              {m.port}: {label}
            </span>
          </Badge>
        )
      })}
    </span>
  )
}

/** Link speed for a badge: 1000 → "1 Gbit/s". */
function speed(mbps: number): string {
  return mbps >= 1000 ? `${mbps / 1000} Gbit/s` : `${mbps} Mbit/s`
}

/** Names that may carry VLANs: physical interfaces and bonds. */
function vlanParents(net: Network): string[] {
  return [...(net.interfaces ?? []).map((i) => i.name), ...(net.bonds ?? []).map((b) => b.name)]
}

export function Interfaces() {
  const working = useWorkingConfig()
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<Row | null>(null)
  const [adding, setAdding] = useState(false)
  const [addingBond, setAddingBond] = useState(false)
  const [addingBridge, setAddingBridge] = useState(false)
  const net = working.data?.config.network ?? {}
  const problems = working.data?.problems ?? []
  const rows = useMemo(() => rowsOf(net), [net])
  const linksLive = useQuery({
    queryKey: ['network', 'links'],
    queryFn: () =>
      api<{
        links: Array<{ name: string; admin_up: boolean; link_up: boolean; speed_mbps?: number }>
      }>('/api/v1/network/links'),
    refetchInterval: 10_000,
    retry: false,
  })
  const linkOf = (name: string) => linksLive.data?.links.find((l) => l.name === name)
  const bondsLive = useQuery({
    queryKey: ['network', 'bonds'],
    queryFn: () => api<{ bonds: BondState[] }>('/api/v1/network/bonds'),
    enabled: (net.bonds ?? []).length > 0,
    refetchInterval: 10_000,
    retry: false,
  })
  const del = useSave()

  const remove = (r: Row) =>
    del.save([
      { op: 'test', path: ptr('network', r.kind, r.index, 'name'), value: r.name },
      { op: 'remove', path: ptr('network', r.kind, r.index) },
    ])

  const columns: Column<Row>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.name,
      sortable: true,
      cell: (r) => <span className="mono">{r.name}</span>,
    },
    { id: 'kind', header: t('network.kind'), accessor: (r) => KIND_LABEL[r.kind], sortable: true },
    {
      id: 'addresses',
      header: t('network.addresses'),
      accessor: (r) => (r.item.addresses ?? []).join(', '),
      cell: (r) => (
        <>
          {r.item.dhcp_client ? (
            <Badge>DHCP</Badge>
          ) : (
            <span className="mono">
              {(r.item.addresses ?? []).join(', ') ||
                (r.item.ipv6_client || r.item.ipv6_delegated ? '' : '—')}
            </span>
          )}{' '}
          {r.item.ipv6_client && (
            <Badge>
              {r.item.ipv6_client.prefix_delegation
                ? t('network.v6.badgePD')
                : t('network.v6.badgeClient')}
            </Badge>
          )}
          {r.item.ipv6_delegated && (
            <Badge>
              {t('network.v6.badgeDelegated', {
                from: r.item.ipv6_delegated.from,
                id: (r.item.ipv6_delegated.subnet_id ?? 0).toString(16),
              })}
            </Badge>
          )}
        </>
      ),
    },
    { id: 'vrf', header: 'VRF', accessor: (r) => r.item.vrf ?? '' },
    { id: 'mtu', header: 'MTU', accessor: (r) => r.item.mtu ?? 1500, numeric: true },
    {
      id: 'detail',
      header: t('network.detail'),
      accessor: () => '',
      cell: (r) =>
        r.kind === 'vlans' ? (
          `${r.item.parent}.${r.item.id}`
        ) : r.kind === 'bonds' && bondsLive.data ? (
          <>
            {r.item.mode} <BondPorts state={bondsLive.data.bonds.find((b) => b.name === r.name)} />
          </>
        ) : r.item.members ? (
          `${r.item.mode ?? ''} ${r.item.members.join(', ')}`.trim()
        ) : (
          ''
        ),
    },
    {
      id: 'state',
      header: t('users.status'),
      accessor: (r) => (r.item.disabled ? 'down' : 'up'),
      cell: (r) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          {r.item.disabled ? (
            <Badge>{t('network.down')}</Badge>
          ) : linkOf(r.name) && !linkOf(r.name)!.link_up ? (
            <Badge tone="danger">{t('network.noLink')}</Badge>
          ) : (
            <Badge tone="success">
              {t('network.up')}
              {linkOf(r.name)?.speed_mbps ? ` · ${speed(linkOf(r.name)!.speed_mbps!)}` : ''}
            </Badge>
          )}
          {r.item.management && <Badge tone="info">{t('network.mgmt')}</Badge>}
          <RowProblems problems={problemsUnder(problems, ptr('network', r.kind, r.index))} />
        </span>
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
              aria-label={t('network.editNamed', { name: r.name })}
            >
              {t('network.edit')}
            </Button>
            {r.kind !== 'interfaces' && (
              <Button
                size="sm"
                variant="danger"
                onClick={() => remove(r)}
                aria-label={t('network.deleteNamed', { name: r.name })}
              >
                {t('common.delete')}
              </Button>
            )}
          </span>
        ),
    },
  ]

  return (
    <div className="gc-stack">
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      <Card
        title={t('network.interfaces')}
        subtitle={t('network.interfacesSub')}
        actions={
          canEdit && (
            <span className="gc-toolbar" style={{ marginBottom: 0 }}>
              <Button size="sm" onClick={() => setAddingBond(true)}>
                {t('network.addBond')}
              </Button>
              <Button size="sm" onClick={() => setAddingBridge(true)}>
                {t('network.addBridge')}
              </Button>
              <Button size="sm" variant="primary" onClick={() => setAdding(true)}>
                {t('network.addVlan')}
              </Button>
            </span>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => `${r.kind}/${r.index}`}
          caption={t('network.interfaces')}
          loading={working.isLoading}
          emptyMessage={t('network.noInterfaces')}
        />
      </Card>
      <PPPoECard
        net={net}
        problems={problems}
        canEdit={canEdit}
        existing={[...rows.map((r) => r.name), ...(net.pppoe ?? []).map((p) => p.name)]}
      />
      {working.data && (
        <PPPoEServerCard
          cfg={working.data.config}
          net={net}
          problems={problems}
          canEdit={canEdit}
          existing={[...rows.map((r) => r.name), ...(net.pppoe ?? []).map((p) => p.name)].filter(
            (n) => n !== net.pppoe_server?.name,
          )}
        />
      )}
      <MultiWanCard net={net} problems={problems} canEdit={canEdit} />
      <ShapingCard net={net} problems={problems} canEdit={canEdit} />
      <LldpCard net={net} problems={problems} canEdit={canEdit} />
      {editing && (
        <EditInterface
          row={editing}
          vrfs={(net.vrfs ?? []).map((v) => v.name)}
          pdSources={rows
            .filter((r) => r.item.ipv6_client?.prefix_delegation && r.name !== editing.name)
            .map((r) => r.name)}
          onClose={() => setEditing(null)}
        />
      )}
      {addingBridge && (
        <AddBridge
          candidates={bridgeCandidates(net)}
          existing={rows.map((r) => r.name)}
          onClose={() => setAddingBridge(false)}
        />
      )}
      {addingBond && (
        <AddBond
          candidates={bondCandidates(net)}
          existing={rows.map((r) => r.name)}
          onClose={() => setAddingBond(false)}
        />
      )}
      {adding && (
        <AddVlan
          parents={vlanParents(net)}
          existing={rows.map((r) => r.name)}
          onClose={() => setAdding(false)}
        />
      )}
    </div>
  )
}

type V6Mode = '' | 'client' | 'delegated'

function EditInterface({
  row,
  vrfs,
  pdSources,
  onClose,
}: {
  row: Row
  vrfs: string[]
  pdSources: string[]
  onClose: () => void
}) {
  const it = row.item
  const [v6, setV6] = useState<V6Mode>(
    it.ipv6_client ? 'client' : it.ipv6_delegated ? 'delegated' : '',
  )
  const [v6Addr, setV6Addr] = useState(it.ipv6_client ? !!it.ipv6_client.dhcpv6_address : true)
  const [v6PD, setV6PD] = useState(it.ipv6_client ? !!it.ipv6_client.prefix_delegation : true)
  const [v6From, setV6From] = useState(it.ipv6_delegated?.from ?? pdSources[0] ?? '')
  const [v6Subnet, setV6Subnet] = useState((it.ipv6_delegated?.subnet_id ?? 1).toString(16))
  const subnetNum = /^[0-9a-fA-F]{1,4}$/.test(v6Subnet) ? parseInt(v6Subnet, 16) : NaN
  const subnetBad = v6 === 'delegated' && Number.isNaN(subnetNum)
  // The ISP client runs on the default VRF's ports; bridges only take a delegated prefix.
  const v6Modes: { value: V6Mode; label: string }[] = [
    { value: '', label: t('network.v6.none') },
    ...(row.kind !== 'bridges'
      ? [{ value: 'client' as V6Mode, label: t('network.v6.client') }]
      : []),
    { value: 'delegated', label: t('network.v6.delegated') },
  ]
  const [description, setDescription] = useState(it.description ?? '')
  const [addresses, setAddresses] = useState((it.addresses ?? []).join('\n'))
  const [mtu, setMtu] = useState(it.mtu ? String(it.mtu) : '')
  const [vrf, setVrf] = useState(it.vrf ?? '')
  const [disabled, setDisabled] = useState(!!it.disabled)
  const [dhcp, setDhcp] = useState(!!it.dhcp_client)
  const [filtering, setFiltering] = useState(!!it.filtering)
  const { save, busy, error } = useSave(onClose)
  const mtuNum = mtu === '' ? undefined : Number(mtu)
  const mtuBad = mtuNum !== undefined && (!Number.isInteger(mtuNum) || mtuNum < 68 || mtuNum > 9216)

  const submit = () => {
    const next = compact({
      ...it,
      description: description.trim() || undefined,
      addresses: dhcp ? undefined : splitList(addresses),
      mtu: mtuNum,
      vrf: vrf || undefined,
      disabled: disabled || undefined,
      dhcp_client: dhcp || undefined,
      filtering: row.kind === 'bridges' ? filtering || undefined : it.filtering,
      ipv6_client:
        v6 === 'client'
          ? compact({ dhcpv6_address: v6Addr || undefined, prefix_delegation: v6PD || undefined })
          : undefined,
      ipv6_delegated: v6 === 'delegated' ? { from: v6From, subnet_id: subnetNum } : undefined,
    })
    save([
      { op: 'test', path: ptr('network', row.kind, row.index, 'name'), value: row.name },
      { op: 'replace', path: ptr('network', row.kind, row.index), value: next },
    ])
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={t('network.editNamed', { name: row.name })}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || mtuBad || subnetBad || (v6 === 'delegated' && !v6From)}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {it.management && <Alert tone="warning">{t('network.mgmtWarning')}</Alert>}
        <Input
          label={t('network.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          maxLength={128}
        />
        <Checkbox
          label={t('network.dhcpClient')}
          checked={dhcp}
          onChange={(e) => setDhcp(e.target.checked)}
        />
        {row.kind === 'bridges' && (
          <Checkbox
            label={t('network.bridgeFiltering')}
            hint={t('network.bridgeFilteringHint')}
            checked={filtering}
            onChange={(e) => setFiltering(e.target.checked)}
          />
        )}
        {!dhcp && (
          <Textarea
            label={t('network.addresses')}
            hint={t('network.addressesHint')}
            value={addresses}
            onChange={(e) => setAddresses(e.target.value)}
            rows={3}
          />
        )}
        <div className="gc-form__row">
          <Input
            label="MTU"
            inputMode="numeric"
            value={mtu}
            onChange={(e) => setMtu(e.target.value)}
            placeholder="1500"
            error={mtuBad ? t('network.mtuRange') : undefined}
          />
          <Select
            label="VRF"
            value={vrf}
            onChange={(e) => setVrf(e.target.value)}
            options={[
              { value: '', label: t('network.defaultVrf') },
              ...vrfs.map((v) => ({ value: v, label: v })),
            ]}
          />
        </div>
        {!it.management && (
          <fieldset className="gc-fieldset">
            <legend>IPv6</legend>
            <Select
              label={t('network.v6.mode')}
              value={v6}
              onChange={(e) => setV6(e.target.value as V6Mode)}
              options={v6Modes}
              hint={v6 === 'client' && vrf ? t('network.v6.vrf') : undefined}
            />
            {v6 === 'client' && (
              <>
                <p className="gc-muted">{t('network.v6.clientHint')}</p>
                <Checkbox
                  label={t('network.v6.address')}
                  checked={v6Addr}
                  onChange={(e) => setV6Addr(e.target.checked)}
                />
                <Checkbox
                  label={t('network.v6.pd')}
                  checked={v6PD}
                  onChange={(e) => setV6PD(e.target.checked)}
                />
              </>
            )}
            {v6 === 'delegated' &&
              (pdSources.length === 0 && !it.ipv6_delegated ? (
                <Alert tone="info">{t('network.v6.noSource')}</Alert>
              ) : (
                <>
                  <div className="gc-form__row">
                    <Select
                      label={t('network.v6.from')}
                      value={v6From}
                      onChange={(e) => setV6From(e.target.value)}
                      options={[
                        ...new Set([
                          ...pdSources,
                          ...(it.ipv6_delegated ? [it.ipv6_delegated.from] : []),
                        ]),
                      ].map((n) => ({
                        value: n,
                        label: n,
                      }))}
                    />
                    <Input
                      label={t('network.v6.subnet')}
                      value={v6Subnet}
                      onChange={(e) => setV6Subnet(e.target.value.trim())}
                      className="mono"
                      error={subnetBad ? t('network.v6.subnetBad') : undefined}
                    />
                  </div>
                  <p className="gc-muted">
                    {t('network.v6.delegatedHint', {
                      example: `<prefix>:${Number.isNaN(subnetNum) ? '…' : subnetNum.toString(16)}::1/64`,
                    })}
                  </p>
                </>
              ))}
          </fieldset>
        )}
        <Checkbox
          label={t('network.adminDown')}
          checked={disabled}
          onChange={(e) => setDisabled(e.target.checked)}
        />
      </div>
    </Dialog>
  )
}

function AddVlan({
  parents,
  existing,
  onClose,
}: {
  parents: string[]
  existing: string[]
  onClose: () => void
}) {
  const [parent, setParent] = useState(parents[0] ?? '')
  const [id, setId] = useState('')
  const [addresses, setAddresses] = useState('')
  const [description, setDescription] = useState('')
  const { save, busy, error } = useSave(onClose)
  const idNum = Number(id)
  const idBad = id !== '' && (!Number.isInteger(idNum) || idNum < 1 || idNum > 4094)
  const name = parent && id && !idBad ? `${parent}.${idNum}` : ''
  const dup = name !== '' && existing.includes(name)

  const submit = () => {
    const vlan: VLAN = compact({
      name,
      parent,
      id: idNum,
      addresses: splitList(addresses),
      description: description.trim() || undefined,
    })
    save([{ op: 'add', path: '/network/vlans/-', value: vlan }])
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={t('network.addVlan')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || !name || dup}>
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <div className="gc-form__row">
          <Select
            label={t('network.parent')}
            value={parent}
            onChange={(e) => setParent(e.target.value)}
            options={parents.map((p) => ({ value: p, label: p }))}
          />
          <Input
            label={t('network.vlanId')}
            inputMode="numeric"
            value={id}
            onChange={(e) => setId(e.target.value)}
            error={
              idBad ? t('network.vlanRange') : dup ? t('network.duplicate', { name }) : undefined
            }
          />
        </div>
        <Textarea
          label={t('network.addresses')}
          hint={t('network.addressesHint')}
          value={addresses}
          onChange={(e) => setAddresses(e.target.value)}
          rows={2}
        />
        <Input
          label={t('network.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          maxLength={128}
        />
        {name && <p className="gc-note">{t('network.vlanName', { name })}</p>}
      </div>
    </Dialog>
  )
}

const BOND_MODES: Array<Bond['mode']> = ['lacp', 'active-backup', 'xor']

function AddBond({
  candidates,
  existing,
  onClose,
}: {
  candidates: string[]
  existing: string[]
  onClose: () => void
}) {
  const firstFree = (() => {
    for (let n = 0; ; n++) if (!existing.includes(`bond${n}`)) return `bond${n}`
  })()
  const [name, setName] = useState(firstFree)
  const [mode, setMode] = useState<Bond['mode']>('lacp')
  const [fast, setFast] = useState(false)
  const [members, setMembers] = useState<string[]>([])
  const [addresses, setAddresses] = useState('')
  const [mtu, setMtu] = useState('')
  const { save, busy, error } = useSave(onClose)
  const nameBad = !/^[a-zA-Z][a-zA-Z0-9_-]{0,14}$/.test(name)
  const dup = existing.includes(name)
  const mtuNum = mtu === '' ? undefined : Number(mtu)
  const mtuBad = mtuNum !== undefined && (!Number.isInteger(mtuNum) || mtuNum < 68 || mtuNum > 9216)

  const submit = () => {
    const bond: Bond = compact({
      name,
      mode,
      members,
      lacp_fast: mode === 'lacp' && fast ? true : undefined,
      addresses: splitList(addresses),
      mtu: mtuNum,
    })
    save([{ op: 'add', path: '/network/bonds/-', value: bond }])
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={t('network.addBond')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || nameBad || dup || mtuBad || members.length === 0}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <div className="gc-form__row">
          <Input
            label={t('network.name')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            error={
              nameBad
                ? t('network.bondNameBad')
                : dup
                  ? t('network.duplicate', { name })
                  : undefined
            }
          />
          <Select
            label={t('network.bondMode')}
            value={mode}
            onChange={(e) => setMode(e.target.value as Bond['mode'])}
            options={BOND_MODES.map((m) => ({ value: m, label: t(`network.bondMode.${m}`) }))}
          />
        </div>
        {candidates.length === 0 ? (
          <Alert tone="info">{t('network.bondNoCandidates')}</Alert>
        ) : (
          <CheckList
            label={t('network.bondMembers')}
            options={candidates.map((m) => ({ value: m }))}
            value={members}
            onChange={setMembers}
            hint={t('network.bondMembersHint')}
          />
        )}
        {mode === 'lacp' && (
          <Checkbox
            label={t('network.lacpFast')}
            hint={t('network.lacpFastHint')}
            checked={fast}
            onChange={(e) => setFast(e.target.checked)}
          />
        )}
        <Textarea
          label={t('network.addresses')}
          hint={t('network.addressesHint')}
          value={addresses}
          onChange={(e) => setAddresses(e.target.value)}
          rows={2}
        />
        <Input
          label="MTU"
          inputMode="numeric"
          value={mtu}
          placeholder="1500"
          onChange={(e) => setMtu(e.target.value)}
          error={mtuBad ? t('network.mtuRange') : undefined}
        />
      </div>
    </Dialog>
  )
}

function AddBridge({
  candidates,
  existing,
  onClose,
}: {
  candidates: string[]
  existing: string[]
  onClose: () => void
}) {
  const firstFree = (() => {
    for (let n = 0; ; n++) if (!existing.includes(`br${n}`)) return `br${n}`
  })()
  const [name, setName] = useState(firstFree)
  const [members, setMembers] = useState<string[]>([])
  const [addresses, setAddresses] = useState('')
  const { save, busy, error } = useSave(onClose)
  const nameBad = !/^[a-zA-Z][a-zA-Z0-9_-]{0,14}$/.test(name)
  const dup = existing.includes(name)

  const submit = () => {
    const bridge: Bridge = compact({ name, members, addresses: splitList(addresses) })
    save([{ op: 'add', path: '/network/bridges/-', value: bridge }])
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={t('network.addBridge')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || nameBad || dup || members.length === 0}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <Input
          label={t('network.name')}
          value={name}
          onChange={(e) => setName(e.target.value)}
          error={
            nameBad ? t('network.bondNameBad') : dup ? t('network.duplicate', { name }) : undefined
          }
        />
        {candidates.length === 0 ? (
          <Alert tone="info">{t('network.bridgeNoCandidates')}</Alert>
        ) : (
          <CheckList
            label={t('network.bridgeMembers')}
            options={candidates.map((m) => ({ value: m }))}
            value={members}
            onChange={setMembers}
            hint={t('network.bridgeMembersHint')}
          />
        )}
        <Textarea
          label={t('network.addresses')}
          hint={t('network.addressesHint')}
          value={addresses}
          onChange={(e) => setAddresses(e.target.value)}
          rows={2}
        />
      </div>
    </Dialog>
  )
}
