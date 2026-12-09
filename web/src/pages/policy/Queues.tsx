import { useState } from 'react'
import { Link } from 'react-router'
import { compact, ptr, splitList } from '../../api/appconfig'
import { useBandwidth } from '../../api/hooks'
import { useLiveClients } from '../../api/live'
import type { Policy, Queue } from '../../api/policy'
import type { BandwidthClass, LiveClient } from '../../api/types'
import { useAuth } from '../../auth/AuthProvider'
import {
  Alert,
  Badge,
  Button,
  Card,
  CheckList,
  Checkbox,
  DataTable,
  Dialog,
  Input,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { formatBits, formatNumber, t } from '../../i18n'
import { problemsUnder, RowProblems, useCanEdit, useSave } from '../network/shared'
import { NAME_RE, usePolicy } from './common'

type Per = NonNullable<Queue['per']>
const PERS: Per[] = ['client', 'user', 'shared']

function kbps(v?: number): string {
  if (!v) return t('policy.unlimited')
  return v >= 1000 && v % 1000 === 0
    ? t('policy.mbps', { n: formatNumber(v / 1000) })
    : t('policy.kbps', { n: formatNumber(v) })
}

/** "Every client in lan, guest" / "admins, printers; users alice" */
function covers(q: Queue): string {
  const parts: string[] = []
  if (q.addresses?.includes('any')) {
    parts.push(t('queues.everyClientIn', { zones: (q.zones ?? []).join(', ') }))
  } else if (q.addresses?.length) {
    parts.push(q.addresses.join(', '))
  }
  if (q.users?.length) parts.push(t('queues.usersList', { users: q.users.join(', ') }))
  return parts.join('; ')
}

/** Policy › Queues: bandwidth limits per client, network or user (policy.queues; ADR-0066). */
export function Queues() {
  const ctx = usePolicy()
  const canEdit = useCanEdit()
  const canRead = useAuth().can('analytics:read')
  const live = useLiveClients(canRead, 1000, 2000, 0)
  const bw = useBandwidth(canRead)
  const [editing, setEditing] = useState<{ index: number; q: Queue } | 'new' | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const del = useSave()
  if (!ctx) return null
  const { policy, problems } = ctx
  const list = policy.queues ?? []
  const byQueue = new Map<string, LiveClient[]>()
  for (const c of live.clients) {
    if (!c.queue) continue
    byQueue.set(c.queue, [...(byQueue.get(c.queue) ?? []), c])
  }
  const classOf = new Map<string, BandwidthClass>()
  for (const c of bw.data?.classes ?? []) if (c.queue) classOf.set(c.queue, c)
  const rows = list.map((q, index) => ({ index, q, clients: byQueue.get(q.name) ?? [] }))
  type Row = (typeof rows)[number]
  const sum = (cs: LiveClient[], k: 'down_bps' | 'up_bps') => cs.reduce((n, c) => n + c[k], 0)

  const columns: Column<Row>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.q.name,
      sortable: true,
      cell: (r) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          <span className="mono">{r.q.name}</span>
          {!r.q.enabled && <Badge tone="neutral">{t('queues.disabled')}</Badge>}
          <RowProblems problems={problemsUnder(problems, ptr('policy', 'queues', r.index))} />
        </span>
      ),
    },
    { id: 'covers', header: t('queues.covers'), accessor: (r) => covers(r.q) },
    { id: 'down', header: t('policy.download'), accessor: (r) => kbps(r.q.download_kbps) },
    { id: 'up', header: t('policy.upload'), accessor: (r) => kbps(r.q.upload_kbps) },
    {
      id: 'per',
      header: t('policy.bandwidthPer'),
      accessor: (r) => t(`queues.per.${r.q.per ?? 'client'}`),
    },
    ...(canRead
      ? [
          {
            id: 'now',
            header: t('queues.now'),
            numeric: true,
            accessor: (r: Row) => r.clients.length,
            cell: (r: Row) =>
              r.clients.length === 0
                ? '–'
                : t('queues.nowValue', {
                    n: r.clients.length,
                    down: formatBits(sum(r.clients, 'down_bps')),
                    up: formatBits(sum(r.clients, 'up_bps')),
                  }),
          },
          {
            id: 'dropped',
            header: t('policy.bandwidthNow'),
            accessor: (r: Row) => {
              const c = classOf.get(r.q.name)
              return c
                ? t('queues.droppedValue', {
                    down: formatNumber(c.dropped_packets[1]),
                    up: formatNumber(c.dropped_packets[0]),
                  })
                : '–'
            },
          },
        ]
      : []),
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          {canRead && (
            <Button
              size="sm"
              variant="ghost"
              aria-expanded={open === r.q.name}
              onClick={() => setOpen(open === r.q.name ? null : r.q.name)}
            >
              {t('queues.showClients')}
            </Button>
          )}
          {canEdit && (
            <>
              <Button
                size="sm"
                onClick={() => setEditing({ index: r.index, q: r.q })}
                aria-label={t('network.editNamed', { name: r.q.name })}
              >
                {t('network.edit')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                aria-label={t('network.deleteNamed', { name: r.q.name })}
                onClick={() =>
                  del.save([
                    { op: 'test', path: ptr('policy', 'queues', r.index, 'name'), value: r.q.name },
                    { op: 'remove', path: ptr('policy', 'queues', r.index) },
                  ])
                }
              >
                {t('common.delete')}
              </Button>
            </>
          )}
        </span>
      ),
    },
  ]
  const shown = open ? rows.find((r) => r.q.name === open) : undefined

  return (
    <div className="gc-stack">
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      {bw.data && !bw.data.available && (
        <Alert tone="warning">{t('policy.bandwidthUnavailable')}</Alert>
      )}
      <Card
        title={t('queues.title')}
        subtitle={t('queues.subtitle')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('queues.add')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.q.name}
          caption={t('queues.title')}
          emptyMessage={t('queues.none')}
        />
        <p className="gc-muted">{t('queues.note')}</p>
      </Card>
      {shown && <QueueClients name={shown.q.name} clients={shown.clients} />}
      {editing && (
        <QueueDialog
          policy={policy}
          current={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

/** The clients in a queue now, with their rates. */
function QueueClients({ name, clients }: { name: string; clients: LiveClient[] }) {
  const columns: Column<LiveClient>[] = [
    {
      id: 'ip',
      header: t('clients.address'),
      accessor: (c) => c.ip,
      sortable: true,
      cell: (c) => (
        <Link to={`/clients/${encodeURIComponent(c.ip)}`} className="mono">
          {c.ip}
        </Link>
      ),
    },
    { id: 'host', header: t('clients.host'), accessor: (c) => c.hostname ?? '' },
    { id: 'user', header: t('policy.usersTab'), accessor: (c) => c.user ?? '' },
    {
      id: 'down',
      header: t('clients.live.download'),
      accessor: (c) => c.down_bps,
      numeric: true,
      sortable: true,
      cell: (c) => formatBits(c.down_bps),
    },
    {
      id: 'up',
      header: t('clients.live.upload'),
      accessor: (c) => c.up_bps,
      numeric: true,
      sortable: true,
      cell: (c) => formatBits(c.up_bps),
    },
    {
      id: 'flows',
      header: t('clients.live.connections'),
      accessor: (c) => c.flows,
      numeric: true,
    },
  ]
  return (
    <Card title={t('queues.clientsOf', { name })} subtitle={t('queues.clientsSub')}>
      <DataTable
        columns={columns}
        rows={clients}
        rowKey={(c) => c.ip}
        caption={t('queues.clientsOf', { name })}
        emptyMessage={t('queues.noClients')}
        initialSort={{ column: 'down', dir: 'desc' }}
        maxHeight={480}
      />
    </Card>
  )
}

/** Rates are entered in Mbit/s (decimals allowed) and stored in kbit/s. */
function toKbps(v: string): number | null {
  if (v.trim() === '') return 0
  const n = Number(v)
  if (!Number.isFinite(n) || n < 0 || n > 400_000) return null
  return Math.round(n * 1000)
}

function QueueDialog({
  policy,
  current,
  onClose,
}: {
  policy: Policy
  current: { index: number; q: Queue } | null
  onClose: () => void
}) {
  const q = current?.q
  const mbps = (v?: number) => (v ? String(v / 1000) : '')
  const [name, setName] = useState(q?.name ?? '')
  const [description, setDescription] = useState(q?.description ?? '')
  const [enabled, setEnabled] = useState(q?.enabled ?? true)
  const [kind, setKind] = useState<'zones' | 'objects'>(
    !q || q.addresses?.includes('any') ? 'zones' : 'objects',
  )
  const [zones, setZones] = useState<string[]>(q?.zones ?? [])
  const [addresses, setAddresses] = useState<string[]>(
    (q?.addresses ?? []).filter((a) => a !== 'any'),
  )
  const [users, setUsers] = useState((q?.users ?? []).join(', '))
  const [down, setDown] = useState(mbps(q?.download_kbps))
  const [up, setUp] = useState(mbps(q?.upload_kbps))
  const [per, setPer] = useState<Per>(q?.per ?? 'client')
  const { save, busy, error } = useSave(onClose)
  const names = (policy.queues ?? []).map((x) => x.name)
  const dup = !current && names.includes(name)
  const d = toKbps(down)
  const u = toKbps(up)
  const userList = splitList(users)
  const target = kind === 'zones' ? zones.length > 0 : addresses.length > 0 || userList.length > 0
  const ok = NAME_RE.test(name) && !dup && d !== null && u !== null && (d > 0 || u > 0) && target
  // Queues take client addresses: prefixes, ranges, and groups (the agent checks members).
  const objects = (policy.address_objects ?? [])
    .filter((o) => o.type === 'prefix' || o.type === 'range' || o.type === 'group')
    .map((o) => ({ value: o.name }))

  const submit = () => {
    const obj: Queue = compact({
      name,
      description: description.trim() || undefined,
      enabled,
      addresses: kind === 'zones' ? ['any'] : addresses.length ? addresses : undefined,
      zones: kind === 'zones' ? zones : undefined,
      users: kind === 'objects' && userList.length ? userList : undefined,
      download_kbps: d || undefined,
      upload_kbps: u || undefined,
      per: per === 'client' ? undefined : per,
    })
    if (current) {
      save([
        { op: 'test', path: ptr('policy', 'queues', current.index, 'name'), value: current.q.name },
        { op: 'replace', path: ptr('policy', 'queues', current.index), value: obj },
      ])
    } else {
      save([
        policy.queues
          ? { op: 'add', path: '/policy/queues/-', value: obj }
          : { op: 'add', path: '/policy/queues', value: [obj] },
      ])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? t('network.editNamed', { name: current.q.name }) : t('queues.add')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || !ok}>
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
          disabled={!!current}
          error={!current && name && (!NAME_RE.test(name) || dup) ? t('policy.nameBad') : undefined}
        />
        <Checkbox
          label={t('policy.enabled')}
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
        <Select
          label={t('queues.target')}
          value={kind}
          onChange={(e) => setKind(e.target.value as 'zones' | 'objects')}
          options={[
            { value: 'zones', label: t('queues.targetZones') },
            { value: 'objects', label: t('queues.targetObjects') },
          ]}
        />
        {kind === 'zones' ? (
          <CheckList
            label={t('queues.zones')}
            hint={t('queues.zonesHint')}
            options={policy.zones.map((z) => ({ value: z.name }))}
            value={zones}
            onChange={setZones}
          />
        ) : (
          <>
            <CheckList
              label={t('queues.addresses')}
              hint={t('queues.addressesHint')}
              options={objects}
              value={addresses}
              onChange={setAddresses}
            />
            <Input
              label={t('policy.users')}
              hint={t('queues.usersHint')}
              value={users}
              onChange={(e) => setUsers(e.target.value)}
            />
          </>
        )}
        <div className="gc-form__row">
          <Input
            label={t('policy.downloadMbps')}
            inputMode="decimal"
            value={down}
            placeholder={t('policy.unlimited')}
            onChange={(e) => setDown(e.target.value)}
            error={d === null ? t('policy.rateBad') : undefined}
          />
          <Input
            label={t('policy.uploadMbps')}
            inputMode="decimal"
            value={up}
            placeholder={t('policy.unlimited')}
            onChange={(e) => setUp(e.target.value)}
            error={u === null ? t('policy.rateBad') : undefined}
          />
        </div>
        <Select
          label={t('policy.bandwidthPer')}
          value={per}
          onChange={(e) => setPer(e.target.value as Per)}
          hint={t(`queues.perHint.${per}`)}
          options={PERS.map((p) => ({ value: p, label: t(`queues.per.${p}`) }))}
        />
        <Input
          label={t('network.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
        />
      </div>
    </Dialog>
  )
}
