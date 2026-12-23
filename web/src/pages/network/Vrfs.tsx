import { useState } from 'react'
import { compact, ptr } from '../../api/appconfig'
import type { Network as NetworkConfig, VRF } from '../../api/appconfig'
import { Alert, Button, Card, DataTable, Dialog, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import type { Problem } from '../../api/types'
import { problemsUnder, RowProblems, useCanEdit, useSave } from './shared'

interface Row {
  index: number
  vrf: VRF
  users: string[]
}

const NAME = /^[a-zA-Z][a-zA-Z0-9_-]{0,31}$/

/** What uses a VRF: interfaces (of every kind) and static routes. A used VRF cannot be deleted. */
export function vrfUsers(net: NetworkConfig, name: string): string[] {
  const ifaces = [
    ...(net.interfaces ?? []),
    ...(net.vlans ?? []),
    ...(net.bonds ?? []),
    ...(net.bridges ?? []),
  ]
    .filter((i) => i.vrf === name)
    .map((i) => i.name)
  const routes = (net.static_routes ?? []).filter((r) => r.vrf === name).map((r) => r.prefix)
  return [...ifaces, ...routes]
}

/** VRFs (routing instances, ADR-0074) with their table ids (UI-03). */
export function Vrfs({ net, problems }: { net: NetworkConfig; problems: Problem[] }) {
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<Row | 'new' | null>(null)
  const del = useSave()
  const rows: Row[] = (net.vrfs ?? []).map((vrf, index) => ({
    index,
    vrf,
    users: vrfUsers(net, vrf.name),
  }))

  const columns: Column<Row>[] = [
    {
      id: 'name',
      header: t('vrf.name'),
      accessor: (r) => r.vrf.name,
      sortable: true,
      cell: (r) => <span className="mono">{r.vrf.name}</span>,
    },
    { id: 'table', header: t('vrf.table'), accessor: (r) => r.vrf.table_id, numeric: true },
    { id: 'used', header: t('vrf.usedBy'), accessor: (r) => r.users.join(', ') || '—' },
    { id: 'desc', header: t('network.description'), accessor: (r) => r.vrf.description ?? '' },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems problems={problemsUnder(problems, ptr('network', 'vrfs', r.index))} />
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
              aria-label={t('network.editNamed', { name: r.vrf.name })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              disabled={r.users.length > 0}
              title={r.users.length > 0 ? t('vrf.inUse', { users: r.users.join(', ') }) : undefined}
              aria-label={t('network.deleteNamed', { name: r.vrf.name })}
              onClick={() =>
                del.save([
                  { op: 'test', path: ptr('network', 'vrfs', r.index, 'name'), value: r.vrf.name },
                  { op: 'remove', path: ptr('network', 'vrfs', r.index) },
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
    <>
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      <Card
        title={t('vrf.title')}
        subtitle={t('vrf.subtitle')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('vrf.add')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.vrf.name}
          caption={t('vrf.title')}
          emptyMessage={t('vrf.none')}
        />
      </Card>
      {editing && (
        <VrfDialog
          row={editing === 'new' ? null : editing}
          taken={rows.filter((r) => r !== editing).map((r) => r.vrf)}
          onClose={() => setEditing(null)}
        />
      )}
    </>
  )
}

function VrfDialog({
  row,
  taken,
  onClose,
}: {
  row: Row | null
  taken: VRF[]
  onClose: () => void
}) {
  const v = row?.vrf
  const [name, setName] = useState(v?.name ?? '')
  // A new VRF gets the next free table id.
  const [table, setTable] = useState(
    v ? String(v.table_id) : String(Math.max(0, ...taken.map((x) => x.table_id)) + 1),
  )
  const [description, setDescription] = useState(v?.description ?? '')
  const { save, busy, error } = useSave(onClose)
  const tableNum = Number(table)
  const nameErr =
    name && !NAME.test(name)
      ? t('vrf.nameFormat')
      : taken.some((x) => x.name === name)
        ? t('vrf.nameTaken')
        : undefined
  const tableErr =
    table && (!Number.isInteger(tableNum) || tableNum < 1 || tableNum > 4294967295)
      ? t('vrf.tableRange')
      : taken.some((x) => x.table_id === tableNum)
        ? t('vrf.tableTaken')
        : undefined

  const submit = () => {
    const vrf: VRF = compact({
      name,
      table_id: tableNum,
      description: description.trim() || undefined,
    })
    if (row) {
      save([
        { op: 'test', path: ptr('network', 'vrfs', row.index, 'name'), value: row.vrf.name },
        { op: 'replace', path: ptr('network', 'vrfs', row.index), value: vrf },
      ])
    } else {
      save([{ op: 'add', path: '/network/vrfs/-', value: vrf }])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.vrf.name }) : t('vrf.add')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || !name || !table || !!nameErr || !!tableErr}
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
            label={t('vrf.name')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            // Interfaces and routes refer to a VRF by name: renaming would orphan them.
            disabled={!!row}
            placeholder="guest"
            error={nameErr}
          />
          <Input
            label={t('vrf.table')}
            inputMode="numeric"
            value={table}
            onChange={(e) => setTable(e.target.value)}
            error={tableErr}
          />
        </div>
        {row && <p className="gc-note">{t('vrf.nameFixed')}</p>}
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
