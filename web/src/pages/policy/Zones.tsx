import { useState } from 'react'
import { compact, ptr } from '../../api/appconfig'
import type { PatchOp } from '../../api/appconfig'
import type { Action, Zone } from '../../api/policy'
import {
  Alert,
  Button,
  Card,
  CheckList,
  DataTable,
  Dialog,
  Input,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { problemsUnder, RowProblems, useCanEdit, useSave } from '../network/shared'
import { ACTIONS, ActionBadge, dataInterfaces, Names, usePolicy } from './common'

interface Row {
  index: number
  zone: Zone
}

export function Zones() {
  const data = usePolicy()
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<Row | 'new' | null>(null)
  const del = useSave()
  if (!data) return null
  const { policy, config, problems } = data
  const rows: Row[] = policy.zones.map((zone, index) => ({ index, zone }))
  const all = dataInterfaces(config)
  const assigned = new Set(policy.zones.flatMap((z) => z.interfaces ?? []))
  const unassigned = all.filter((i) => !assigned.has(i))

  const columns: Column<Row>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.zone.name,
      sortable: true,
      cell: (r) => <span className="mono">{r.zone.name}</span>,
    },
    {
      id: 'ifs',
      header: t('network.interfaces'),
      accessor: (r) => (r.zone.interfaces ?? []).join(','),
      cell: (r) => <Names list={r.zone.interfaces} />,
    },
    {
      id: 'intra',
      header: t('policy.intraZone'),
      accessor: (r) => r.zone.intra_zone_action ?? 'allow',
      cell: (r) => <ActionBadge action={r.zone.intra_zone_action ?? 'allow'} />,
    },
    { id: 'desc', header: t('network.description'), accessor: (r) => r.zone.description ?? '' },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems problems={problemsUnder(problems, ptr('policy', 'zones', r.index))} />
      ),
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) =>
        canEdit && (
          <span className="gc-toolbar" style={{ marginBottom: 0 }}>
            <Button
              size="sm"
              onClick={() => setEditing(r)}
              aria-label={t('network.editNamed', { name: r.zone.name })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              disabled={rows.length === 1}
              aria-label={t('network.deleteNamed', { name: r.zone.name })}
              onClick={() =>
                del.save([
                  { op: 'test', path: ptr('policy', 'zones', r.index, 'name'), value: r.zone.name },
                  { op: 'remove', path: ptr('policy', 'zones', r.index) },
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
      {unassigned.length > 0 && (
        <Alert tone="warning">{t('policy.unassigned', { list: unassigned.join(', ') })}</Alert>
      )}
      <Card
        title={t('policy.zones')}
        subtitle={t('policy.zonesSub')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('policy.addZone')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.zone.name}
          caption={t('policy.zones')}
        />
      </Card>
      {editing && (
        <ZoneDialog
          row={editing === 'new' ? null : editing}
          interfaces={all}
          zones={policy.zones}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

function ZoneDialog({
  row,
  interfaces,
  zones,
  onClose,
}: {
  row: Row | null
  interfaces: string[]
  zones: Zone[]
  onClose: () => void
}) {
  const taken = new Map(
    zones.flatMap((zz) => (zz.interfaces ?? []).map((i) => [i, zz.name] as const)),
  )
  const names = zones.map((zz) => zz.name)
  const z = row?.zone
  const [name, setName] = useState(z?.name ?? '')
  const [members, setMembers] = useState<string[]>(z?.interfaces ?? [])
  const [intra, setIntra] = useState<Action>(z?.intra_zone_action ?? 'allow')
  const [description, setDescription] = useState(z?.description ?? '')
  const { save, busy, error } = useSave(onClose)
  const nameBad = !/^[a-zA-Z0-9_-]{1,32}$/.test(name)
  const dup = !row && names.includes(name)
  const options = interfaces.map((i) => {
    const owner = taken.get(i)
    return { value: i, label: owner && owner !== z?.name ? `${i} (${owner})` : i }
  })
  const moving = members.filter((m) => {
    const owner = taken.get(m)
    return owner && owner !== z?.name
  })

  const submit = () => {
    const zone: Zone = compact({
      name,
      interfaces: members,
      intra_zone_action: intra === 'allow' ? undefined : intra,
      description: description.trim() || undefined,
    })
    // An interface belongs to exactly one zone: take moved interfaces out of their old zones in
    // the same patch so the candidate never holds them twice.
    const ops: PatchOp[] = []
    zones.forEach((other, j) => {
      if (row && j === row.index) return
      const kept = (other.interfaces ?? []).filter((i) => !members.includes(i))
      if (kept.length !== (other.interfaces ?? []).length) {
        ops.push({ op: 'test', path: ptr('policy', 'zones', j, 'name'), value: other.name })
        ops.push({ op: 'replace', path: ptr('policy', 'zones', j, 'interfaces'), value: kept })
      }
    })
    if (row) {
      ops.push({
        op: 'test',
        path: ptr('policy', 'zones', row.index, 'name'),
        value: row.zone.name,
      })
      ops.push({ op: 'replace', path: ptr('policy', 'zones', row.index), value: zone })
    } else {
      ops.push({ op: 'add', path: '/policy/zones/-', value: zone })
    }
    save(ops)
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.zone.name }) : t('policy.addZone')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || nameBad || dup}>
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
          disabled={!!row}
          hint={row ? t('policy.renameHint') : undefined}
          error={!row && name && (nameBad || dup) ? t('policy.nameBad') : undefined}
        />
        <CheckList
          label={t('network.interfaces')}
          options={options}
          value={members}
          onChange={setMembers}
        />
        {moving.length > 0 && (
          <Alert tone="warning">{t('policy.movingInterfaces', { list: moving.join(', ') })}</Alert>
        )}
        <Select
          label={t('policy.intraZone')}
          value={intra}
          onChange={(e) => setIntra(e.target.value as Action)}
          options={ACTIONS}
        />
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
