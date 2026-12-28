import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../../api/client'
import { compact, ptr } from '../../api/appconfig'
import type { Network, WANLink } from '../../api/appconfig'
import type { Problem } from '../../api/types'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Dialog,
  Input,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { problemsUnder, RowProblems, useSave } from './shared'

/** GET /api/v1/network/wan-links (ADR-0073). */
export interface WANLinksStatus {
  links: Array<{
    name: string
    interface: string
    address?: string
    gateway?: string
    weight: number
    tier: number
    up: boolean
    since?: string
    probing: boolean
    reason?: string
    targets?: string[]
    loss_percent: number
    latency_ms: number
    policy_routes?: string[]
    pinned: boolean
    /** ADR-0171; absent without IPv6 multi-WAN on the link */
    ipv6?: {
      carries: boolean
      reason?: string
      prefix: string
      translated: boolean
      address?: string
      gateway?: string
    }
  }>
}

interface Row {
  index: number
  l: WANLink
}

const NAME = /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/
const IPV4 = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/

/** An IPv6 address (shape only; the appliance validates it). */
function isIPv6(s: string): boolean {
  return /^[0-9a-fA-F:]+$/.test(s) && s.includes(':') && (s.match(/::/g) ?? []).length <= 1
}

/** An IPv6 prefix of /16 to /64 for NPTv6 (shape only). */
function isWANPrefix6(s: string): boolean {
  const [addr, len, ...rest] = s.split('/')
  const n = Number(len)
  return rest.length === 0 && isIPv6(addr) && Number.isInteger(n) && n >= 16 && n <= 64
}

/** Interfaces that can be a link: routed, in the main VRF, not management, not a member. */
function candidates(net: Network): string[] {
  const taken = new Set([
    ...(net.bonds ?? []).flatMap((b) => b.members),
    ...(net.bridges ?? []).flatMap((b) => b.members),
  ])
  return [
    ...(net.interfaces ?? []).filter((i) => !i.management && !i.vrf),
    ...(net.vlans ?? []).filter((v) => !v.management && !v.vrf),
    ...(net.bonds ?? []).filter((b) => !b.vrf),
    ...(net.bridges ?? []).filter((b) => !b.vrf),
    ...(net.pppoe ?? []),
  ]
    .map((i) => i.name)
    .filter((n) => !taken.has(n))
}

/** Multi-WAN links with their health (DP-18, ADR-0073). */
export function MultiWanCard({
  net,
  problems,
  canEdit,
}: {
  net: Network
  problems: Problem[]
  canEdit: boolean
}) {
  const [editing, setEditing] = useState<Row | 'new' | null>(null)
  const list = net.multi_wan?.links ?? []
  const rows: Row[] = list.map((l, index) => ({ index, l }))
  const live = useQuery({
    queryKey: ['network', 'wan-links'],
    queryFn: () => api<WANLinksStatus>('/api/v1/network/wan-links'),
    enabled: list.length > 0,
    refetchInterval: 5_000,
    retry: false,
  })
  const del = useSave()
  const remove = (r: Row) =>
    del.save([
      { op: 'test', path: ptr('network', 'multi_wan', 'links', r.index, 'name'), value: r.l.name },
      { op: 'remove', path: ptr('network', 'multi_wan', 'links', r.index) },
    ])
  const state = (name: string) => live.data?.links.find((x) => x.name === name)

  const columns: Column<Row>[] = [
    {
      id: 'name',
      header: t('wan.name'),
      accessor: (r) => r.l.name,
      cell: (r) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          <span className="mono">{r.l.name}</span>
          <RowProblems
            problems={problemsUnder(problems, ptr('network', 'multi_wan', 'links', r.index))}
          />
        </span>
      ),
    },
    { id: 'interface', header: t('wan.interface'), accessor: (r) => r.l.interface },
    {
      id: 'gateway',
      header: t('wan.gateway'),
      accessor: (r) => r.l.gateway ?? '',
      cell: (r) => (
        <span className="mono">
          {r.l.gateway ?? state(r.l.name)?.gateway ?? t('wan.gatewayAuto')}
        </span>
      ),
    },
    {
      id: 'ipv6',
      header: t('wan.ipv6'),
      accessor: (r) => r.l.ipv6_prefix ?? '',
      cell: (r) => {
        if (!r.l.ipv6_prefix) return <span className="gc-muted">—</span>
        const s = state(r.l.name)?.ipv6
        return (
          <span title={s?.reason}>
            {r.l.ipv6_prefix}{' '}
            {s && !s.carries ? (
              <Badge tone="warning">{t('wan.ipv6Not')}</Badge>
            ) : s?.translated ? (
              <Badge>{t('wan.ipv6Translated')}</Badge>
            ) : null}
          </span>
        )
      },
    },
    { id: 'weight', header: t('wan.weight'), accessor: (r) => r.l.weight ?? 1 },
    { id: 'tier', header: t('wan.tier'), accessor: (r) => r.l.tier ?? 1 },
    {
      id: 'state',
      header: t('wan.state'),
      accessor: (r) => (state(r.l.name)?.up ? 1 : 0),
      cell: (r) => {
        if (r.l.disabled) return <Badge>{t('wan.disabled')}</Badge>
        const s = state(r.l.name)
        if (!s) return '—'
        const since = s.since
          ? t('wan.since', { time: new Date(s.since).toLocaleString() })
          : undefined
        if (!s.up)
          return (
            <span title={[s.reason, since].filter(Boolean).join(' · ')}>
              <Badge tone="danger">{t('wan.down')}</Badge>
            </span>
          )
        if (!s.probing)
          return (
            <span title={s.reason}>
              <Badge tone="warning">{t('wan.notProbed')}</Badge>
            </span>
          )
        return (
          <span title={since}>
            <Badge tone="success">{t('wan.up')}</Badge>
          </span>
        )
      },
    },
    {
      id: 'quality',
      header: t('wan.quality'),
      accessor: (r) => state(r.l.name)?.loss_percent ?? -1,
      cell: (r) => {
        const s = state(r.l.name)
        if (!s || s.loss_percent < 0) return '—'
        return (
          <span className="mono">
            {s.loss_percent}% / {s.latency_ms < 0 ? '—' : `${s.latency_ms} ms`}
          </span>
        )
      },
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
              aria-label={t('network.editNamed', { name: r.l.name })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              onClick={() => remove(r)}
              aria-label={t('network.deleteNamed', { name: r.l.name })}
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]

  const used = new Set(list.map((l) => l.interface))
  const free = candidates(net).filter((n) => !used.has(n))
  const unpinned = live.data?.links.some((l) => !l.pinned)
  return (
    <Card
      title={t('wan.title')}
      subtitle={t('wan.subtitle')}
      actions={
        canEdit &&
        free.length > 0 &&
        list.length < 8 && (
          <Button size="sm" onClick={() => setEditing('new')}>
            {t('wan.add')}
          </Button>
        )
      }
    >
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      {unpinned && <Alert tone="warning">{t('wan.fallback')}</Alert>}
      {list.length > 0 && (
        <LANPrefix6 current={net.multi_wan?.ipv6_prefix ?? ''} canEdit={canEdit} />
      )}
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r) => String(r.index)}
        caption={t('wan.title')}
        emptyMessage={t('wan.none')}
      />
      {editing && (
        <EditLink
          row={editing === 'new' ? null : editing}
          interfaces={editing === 'new' ? free : [editing.l.interface, ...free]}
          names={list.map((l) => l.name)}
          first={list.length === 0}
          hasList={net.multi_wan !== undefined}
          onClose={() => setEditing(null)}
        />
      )}
    </Card>
  )
}

/** network.multi_wan.ipv6_prefix: the prefix the LANs are numbered from (ADR-0171). */
function LANPrefix6({ current, canEdit }: { current: string; canEdit: boolean }) {
  const [value, setValue] = useState(current)
  const { save, busy, error } = useSave()
  const bad = value !== '' && !isWANPrefix6(value)
  const path = '/network/multi_wan/ipv6_prefix'
  const submit = () =>
    save(
      value === ''
        ? [{ op: 'remove', path }]
        : [{ op: current === '' ? 'add' : 'replace', path, value }],
    )
  return (
    <div className="gc-form">
      {error && <Alert tone="danger">{error}</Alert>}
      <div className="gc-form__row">
        <Input
          label={t('wan.lanPrefix6')}
          value={value}
          placeholder={t('wan.lanPrefix6None')}
          hint={t('wan.lanPrefix6Hint')}
          disabled={!canEdit}
          onChange={(e) => setValue(e.target.value.trim())}
          error={bad ? t('wan.prefix6Bad') : undefined}
        />
        {canEdit && value !== current && (
          <Button size="sm" onClick={submit} disabled={busy || bad}>
            {t('network.saveToCandidate')}
          </Button>
        )}
      </div>
    </div>
  )
}

function EditLink({
  row,
  interfaces,
  names,
  first,
  hasList,
  onClose,
}: {
  row: Row | null
  interfaces: string[]
  names: string[]
  /** no links yet: the add creates the list */
  first: boolean
  /** network.multi_wan exists */
  hasList: boolean
  onClose: () => void
}) {
  const l = row?.l
  const [name, setName] = useState(l?.name ?? '')
  const [iface, setIface] = useState(l?.interface ?? interfaces[0] ?? '')
  const [gateway, setGateway] = useState(l?.gateway ?? '')
  const [weight, setWeight] = useState(l?.weight ? String(l.weight) : '')
  const [tier, setTier] = useState(l?.tier ? String(l.tier) : '')
  const [targets, setTargets] = useState((l?.monitor?.targets ?? []).join(' '))
  const [prefix6, setPrefix6] = useState(l?.ipv6_prefix ?? '')
  const [gateway6, setGateway6] = useState(l?.ipv6_gateway ?? '')
  const { save, busy, error } = useSave(onClose)

  const nameBad = !NAME.test(name)
  const nameTaken = names.some((n, i) => n === name && i !== row?.index)
  const gwBad = gateway !== '' && !IPV4.test(gateway)
  const prefix6Bad = prefix6 !== '' && !isWANPrefix6(prefix6)
  const gw6Bad = gateway6 !== '' && !isIPv6(gateway6)
  const between = (v: string, lo: number, hi: number) => {
    if (v === '') return false
    const n = Number(v)
    return !Number.isInteger(n) || n < lo || n > hi
  }
  const targetList = targets.split(/[\s,]+/).filter(Boolean)
  const targetsBad = targetList.length > 4 || targetList.some((a) => !IPV4.test(a))
  const invalid =
    nameBad ||
    nameTaken ||
    !iface ||
    gwBad ||
    prefix6Bad ||
    gw6Bad ||
    between(weight, 1, 100) ||
    between(tier, 1, 4) ||
    targetsBad

  const submit = () => {
    const monitor = { ...(l?.monitor ?? {}), targets: targetList.length ? targetList : undefined }
    const value: WANLink = compact({
      ...l,
      name,
      interface: iface,
      gateway: gateway || undefined,
      ipv6_prefix: prefix6 || undefined,
      ipv6_gateway: gateway6 || undefined,
      weight: weight ? Number(weight) : undefined,
      tier: tier ? Number(tier) : undefined,
      monitor: Object.values(monitor).some((v) => v !== undefined) ? compact(monitor) : undefined,
    })
    save(
      row
        ? [
            {
              op: 'test',
              path: ptr('network', 'multi_wan', 'links', row.index, 'name'),
              value: row.l.name,
            },
            { op: 'replace', path: ptr('network', 'multi_wan', 'links', row.index), value },
          ]
        : !hasList
          ? [{ op: 'add', path: '/network/multi_wan', value: { links: [value] } }]
          : first
            ? [{ op: 'add', path: '/network/multi_wan/links', value: [value] }]
            : [{ op: 'add', path: '/network/multi_wan/links/-', value }],
    )
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.l.name }) : t('wan.add')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || invalid}>
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <div className="gc-form__row">
          <Input
            label={t('wan.name')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            error={name && nameBad ? t('wan.nameBad') : nameTaken ? t('wan.nameTaken') : undefined}
          />
          <Select
            label={t('wan.interface')}
            value={iface}
            onChange={(e) => setIface(e.target.value)}
            options={interfaces.map((n) => ({ value: n, label: n }))}
          />
        </div>
        <Input
          label={t('wan.gateway')}
          value={gateway}
          placeholder={t('wan.gatewayAuto')}
          hint={t('wan.gatewayHint')}
          onChange={(e) => setGateway(e.target.value.trim())}
          error={gwBad ? t('wan.gatewayBad') : undefined}
        />
        <div className="gc-form__row">
          <Input
            label={t('wan.prefix6')}
            value={prefix6}
            placeholder={t('wan.prefix6None')}
            hint={t('wan.prefix6Hint')}
            onChange={(e) => setPrefix6(e.target.value.trim())}
            error={prefix6Bad ? t('wan.prefix6Bad') : undefined}
          />
          <Input
            label={t('wan.gateway6')}
            value={gateway6}
            placeholder={t('wan.gateway6Auto')}
            hint={t('wan.gateway6Hint')}
            onChange={(e) => setGateway6(e.target.value.trim())}
            error={gw6Bad ? t('wan.gateway6Bad') : undefined}
          />
        </div>
        <div className="gc-form__row">
          <Input
            label={t('wan.weight')}
            inputMode="numeric"
            value={weight}
            placeholder="1"
            hint={t('wan.weightHint')}
            onChange={(e) => setWeight(e.target.value.replace(/\D/g, ''))}
            error={between(weight, 1, 100) ? t('wan.weightBad') : undefined}
          />
          <Input
            label={t('wan.tier')}
            inputMode="numeric"
            value={tier}
            placeholder="1"
            hint={t('wan.tierHint')}
            onChange={(e) => setTier(e.target.value.replace(/\D/g, ''))}
            error={between(tier, 1, 4) ? t('wan.tierBad') : undefined}
          />
        </div>
        <Input
          label={t('wan.targets')}
          value={targets}
          hint={t('wan.targetsHint')}
          onChange={(e) => setTargets(e.target.value)}
          error={targetsBad ? t('wan.targetsBad') : undefined}
        />
        <p className="gc-note">{t('wan.note')}</p>
      </div>
    </Dialog>
  )
}
