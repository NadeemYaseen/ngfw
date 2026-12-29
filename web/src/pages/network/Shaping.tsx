import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../../api/client'
import { compact, ptr } from '../../api/appconfig'
import type { Network, Shaper } from '../../api/appconfig'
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

/** GET /api/v1/network/shapers (ADR-0059). */
export interface ShapersStatus {
  available: boolean
  shapers: Array<{
    interface: string
    direction: 'upload' | 'download'
    rate_kbps: number
    overhead_bytes: number
    thread: number
    limit_bytes: number
    classes: Array<{
      class: 'voice' | 'video' | 'best_effort' | 'bulk'
      sent_packets: number
      sent_bytes: number
      codel_drops: number
      overflow_drops: number
      ecn_marks?: number
      backlog_packets: number
      backlog_bytes: number
      max_delay_us: number
    }>
  }>
}

interface Row {
  index: number
  s: Shaper
}

const MIN_KBPS = 64
const MAX_KBPS = 400_000_000

function formatKbps(kbps: number): string {
  if (kbps >= 1_000_000 && kbps % 1000 === 0) return `${kbps / 1_000_000} Gbit/s`
  if (kbps >= 1000) return `${Math.round(kbps / 100) / 10} Mbit/s`
  return `${kbps} kbit/s`
}

/** Routed interfaces that can be shaped: not management, not a bond or bridge member. */
function shapeable(net: Network): string[] {
  const taken = new Set([
    ...(net.bonds ?? []).flatMap((b) => b.members),
    ...(net.bridges ?? []).flatMap((b) => b.members),
  ])
  return [
    ...(net.interfaces ?? []).filter((i) => !i.management),
    ...(net.vlans ?? []).filter((v) => !v.management),
    ...(net.bonds ?? []),
    ...(net.bridges ?? []),
    ...(net.pppoe ?? []),
  ]
    .map((i) => i.name)
    .filter((n) => !taken.has(n))
}

/** Shaping below the line rate with priority classes (DP-12, ADR-0059). */
export function ShapingCard({
  net,
  problems,
  canEdit,
}: {
  net: Network
  problems: Problem[]
  canEdit: boolean
}) {
  const [editing, setEditing] = useState<Row | 'new' | null>(null)
  const list = net.shapers ?? []
  const rows: Row[] = list.map((s, index) => ({ index, s }))
  const live = useQuery({
    queryKey: ['network', 'shapers'],
    queryFn: () => api<ShapersStatus>('/api/v1/network/shapers'),
    enabled: list.length > 0,
    refetchInterval: 5_000,
    retry: false,
  })
  const del = useSave()
  const remove = (r: Row) =>
    del.save([
      { op: 'test', path: ptr('network', 'shapers', r.index, 'interface'), value: r.s.interface },
      { op: 'remove', path: ptr('network', 'shapers', r.index) },
    ])
  const delay = (name: string, dir: 'upload' | 'download') => {
    const s = live.data?.shapers.find((x) => x.interface === name && x.direction === dir)
    if (!s) return '—'
    const ms = Math.max(...s.classes.map((c) => c.max_delay_us)) / 1000
    return `${ms.toFixed(1)} ms`
  }

  const columns: Column<Row>[] = [
    {
      id: 'interface',
      header: t('shaper.interface'),
      accessor: (r) => r.s.interface,
      cell: (r) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          <span className="mono">{r.s.interface}</span>
          <RowProblems problems={problemsUnder(problems, ptr('network', 'shapers', r.index))} />
        </span>
      ),
    },
    {
      id: 'upload',
      header: t('shaper.upload'),
      accessor: (r) => r.s.upload_kbps ?? 0,
      cell: (r) => (r.s.upload_kbps ? formatKbps(r.s.upload_kbps) : t('shaper.notShaped')),
    },
    {
      id: 'download',
      header: t('shaper.download'),
      accessor: (r) => r.s.download_kbps ?? 0,
      cell: (r) => (r.s.download_kbps ? formatKbps(r.s.download_kbps) : t('shaper.notShaped')),
    },
    {
      id: 'delay',
      header: t('shaper.delay'),
      accessor: (r) => r.s.interface,
      cell: (r) => (
        <span className="mono">
          {r.s.upload_kbps ? delay(r.s.interface, 'upload') : '—'} /{' '}
          {r.s.download_kbps ? delay(r.s.interface, 'download') : '—'}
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
              aria-label={t('network.editNamed', { name: r.s.interface })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              onClick={() => remove(r)}
              aria-label={t('network.deleteNamed', { name: r.s.interface })}
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]

  const candidates = shapeable(net).filter((n) => !list.some((s) => s.interface === n))
  return (
    <Card
      title={t('shaper.title')}
      subtitle={t('shaper.subtitle')}
      actions={
        canEdit &&
        candidates.length > 0 && (
          <Button size="sm" onClick={() => setEditing('new')}>
            {t('shaper.add')}
          </Button>
        )
      }
    >
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      {live.data && !live.data.available && <Alert tone="warning">{t('shaper.unavailable')}</Alert>}
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r) => String(r.index)}
        caption={t('shaper.title')}
        emptyMessage={t('shaper.none')}
      />
      {live.data?.shapers.length ? <ClassTable status={live.data} /> : null}
      {editing && (
        <EditShaper
          row={editing === 'new' ? null : editing}
          candidates={editing === 'new' ? candidates : [editing.s.interface]}
          pppoe={(net.pppoe ?? []).map((p) => p.name)}
          first={list.length === 0}
          onClose={() => setEditing(null)}
        />
      )}
    </Card>
  )
}

/** Per shaped direction and class: sent, dropped, queue delay. */
function ClassTable({ status }: { status: ShapersStatus }) {
  type C = {
    key: string
    iface: string
    dir: string
    cls: ShapersStatus['shapers'][0]['classes'][0]
  }
  const rows: C[] = status.shapers.flatMap((s) =>
    s.classes.map((c) => ({
      key: `${s.interface}/${s.direction}/${c.class}`,
      iface: s.interface,
      dir: s.direction,
      cls: c,
    })),
  )
  const columns: Column<C>[] = [
    {
      id: 'where',
      header: t('shaper.interface'),
      accessor: (r) => `${r.iface} ${r.dir}`,
      cell: (r) => (
        <span className="mono">
          {r.iface} {t(r.dir === 'upload' ? 'shaper.upload' : 'shaper.download')}
        </span>
      ),
    },
    {
      id: 'class',
      header: t('shaper.class'),
      accessor: (r) => r.cls.class,
      cell: (r) => <Badge>{t(`shaper.class.${r.cls.class}`)}</Badge>,
    },
    { id: 'sent', header: t('shaper.sent'), accessor: (r) => r.cls.sent_packets },
    {
      id: 'drops',
      header: t('shaper.drops'),
      accessor: (r) => r.cls.codel_drops + r.cls.overflow_drops,
    },
    { id: 'ecn', header: t('shaper.ecnMarks'), accessor: (r) => r.cls.ecn_marks ?? 0 },
    {
      id: 'delay',
      header: t('shaper.delay'),
      accessor: (r) => r.cls.max_delay_us,
      cell: (r) => <span className="mono">{(r.cls.max_delay_us / 1000).toFixed(1)} ms</span>,
    },
  ]
  return (
    <DataTable
      columns={columns}
      rows={rows.filter((r) => r.cls.sent_packets > 0)}
      rowKey={(r) => r.key}
      caption={t('shaper.classes')}
      emptyMessage={t('shaper.noTraffic')}
    />
  )
}

function EditShaper({
  row,
  candidates,
  pppoe,
  first,
  onClose,
}: {
  row: Row | null
  candidates: string[]
  pppoe: string[]
  /** no network.shapers list yet: the add creates it */
  first: boolean
  onClose: () => void
}) {
  const s = row?.s
  const [iface, setIface] = useState(s?.interface ?? candidates[0] ?? '')
  const [up, setUp] = useState(s?.upload_kbps ? String(s.upload_kbps) : '')
  const [down, setDown] = useState(s?.download_kbps ? String(s.download_kbps) : '')
  const [overhead, setOverhead] = useState(
    s?.overhead_bytes !== undefined ? String(s.overhead_bytes) : '',
  )
  const { save, busy, error } = useSave(onClose)

  const rateBad = (v: string) => {
    if (v === '') return false
    const n = Number(v)
    return !Number.isInteger(n) || n < MIN_KBPS || n > MAX_KBPS
  }
  const ohNum = Number(overhead)
  const ohBad = overhead !== '' && (!Number.isInteger(ohNum) || ohNum < 0 || ohNum > 256)
  const invalid = !iface || rateBad(up) || rateBad(down) || ohBad || (up === '' && down === '')
  const defaultOverhead = pppoe.includes(iface) ? 46 : 38

  const submit = () => {
    const value: Shaper = compact({
      interface: iface,
      upload_kbps: up ? Number(up) : undefined,
      download_kbps: down ? Number(down) : undefined,
      overhead_bytes: overhead === '' ? undefined : ohNum,
    })
    save(
      row
        ? [
            {
              op: 'test',
              path: ptr('network', 'shapers', row.index, 'interface'),
              value: row.s.interface,
            },
            { op: 'replace', path: ptr('network', 'shapers', row.index), value },
          ]
        : first
          ? [{ op: 'add', path: '/network/shapers', value: [value] }]
          : [{ op: 'add', path: '/network/shapers/-', value }],
    )
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.s.interface }) : t('shaper.add')}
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
        <Select
          label={t('shaper.interface')}
          value={iface}
          onChange={(e) => setIface(e.target.value)}
          disabled={!!row}
          options={candidates.map((n) => ({ value: n, label: n }))}
        />
        <div className="gc-form__row">
          <Input
            label={t('shaper.uploadKbps')}
            inputMode="numeric"
            value={up}
            placeholder={t('shaper.notShaped')}
            onChange={(e) => setUp(e.target.value.replace(/\D/g, ''))}
            error={rateBad(up) ? t('shaper.rateBad') : undefined}
          />
          <Input
            label={t('shaper.downloadKbps')}
            inputMode="numeric"
            value={down}
            placeholder={t('shaper.notShaped')}
            onChange={(e) => setDown(e.target.value.replace(/\D/g, ''))}
            error={rateBad(down) ? t('shaper.rateBad') : undefined}
          />
        </div>
        <Input
          label={t('shaper.overhead')}
          inputMode="numeric"
          value={overhead}
          placeholder={String(defaultOverhead)}
          hint={t('shaper.overheadHint')}
          onChange={(e) => setOverhead(e.target.value.replace(/\D/g, ''))}
          error={ohBad ? t('shaper.overheadBad') : undefined}
        />
        <p className="gc-note">{t('shaper.note')}</p>
      </div>
    </Dialog>
  )
}
