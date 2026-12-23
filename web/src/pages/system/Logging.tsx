import { useState } from 'react'
import { compact, ptr } from '../../api/appconfig'
import type { PatchOp, SyslogTarget } from '../../api/appconfig'
import { useWorkingConfig } from '../../api/hooks'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  DataTable,
  Dialog,
  Input,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { problemsUnder, RowProblems, useCanEdit, useSave } from '../network/shared'
import { syslogAddressError } from './loggingutil'

interface Row {
  index: number
  target: SyslogTarget
}

const DEFAULT_PORT = { udp: 514, tcp: 514, tls: 6514 } as const

/** System › Remote logging: syslog/SIEM destinations for the appliance's events (UI-03). */
export function Logging() {
  const working = useWorkingConfig()
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<Row | 'new' | null>(null)
  const del = useSave()
  const logging = working.data?.config.system.logging
  const problems = working.data?.problems ?? []
  const rows: Row[] = (logging?.remote ?? []).map((target, index) => ({ index, target }))

  const columns: Column<Row>[] = [
    {
      id: 'address',
      header: t('logging.address'),
      accessor: (r) => r.target.address,
      cell: (r) => <span className="mono">{r.target.address}</span>,
    },
    {
      id: 'protocol',
      header: t('logging.protocol'),
      accessor: (r) => r.target.protocol ?? 'udp',
      cell: (r) => (r.target.protocol ?? 'udp').toUpperCase(),
    },
    {
      id: 'format',
      header: t('logging.format'),
      accessor: (r) => r.target.format ?? 'rfc5424',
      cell: (r) => t(`logging.format.${r.target.format ?? 'rfc5424'}`),
    },
    {
      id: 'nat',
      header: t('logging.natEvents'),
      accessor: (r) => (r.target.nat_events ? 1 : 0),
      cell: (r) => (r.target.nat_events ? <Badge tone="info">{t('logging.natOn')}</Badge> : '—'),
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems
          problems={problemsUnder(problems, ptr('system', 'logging', 'remote', r.index))}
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
              aria-label={t('network.editNamed', { name: r.target.address })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              aria-label={t('network.deleteNamed', { name: r.target.address })}
              onClick={() =>
                del.save([
                  {
                    op: 'test',
                    path: ptr('system', 'logging', 'remote', r.index, 'address'),
                    value: r.target.address,
                  },
                  { op: 'remove', path: ptr('system', 'logging', 'remote', r.index) },
                ])
              }
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]

  // Adding creates system.logging and its list when the document has neither.
  const addOps = (target: SyslogTarget): PatchOp[] =>
    !logging
      ? [{ op: 'add', path: '/system/logging', value: { remote: [target] } }]
      : !logging.remote
        ? [{ op: 'add', path: '/system/logging/remote', value: [target] }]
        : [{ op: 'add', path: '/system/logging/remote/-', value: target }]

  return (
    <div className="gc-stack">
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      <Card
        title={t('logging.title')}
        subtitle={t('logging.subtitle')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('logging.add')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => String(r.index)}
          caption={t('logging.title')}
          loading={working.isLoading}
          emptyMessage={t('logging.none')}
        />
        <p className="gc-note">{t('logging.note')}</p>
      </Card>
      {editing && (
        <TargetDialog
          row={editing === 'new' ? null : editing}
          addOps={addOps}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

function TargetDialog({
  row,
  addOps,
  onClose,
}: {
  row: Row | null
  addOps: (t: SyslogTarget) => PatchOp[]
  onClose: () => void
}) {
  const tg = row?.target
  const [address, setAddress] = useState(tg?.address ?? '')
  const [protocol, setProtocol] = useState<NonNullable<SyslogTarget['protocol']>>(
    tg?.protocol ?? 'udp',
  )
  const [format, setFormat] = useState<NonNullable<SyslogTarget['format']>>(tg?.format ?? 'rfc5424')
  const [nat, setNat] = useState(!!tg?.nat_events)
  const { save, busy, error } = useSave(onClose)
  const addrErr = address ? syslogAddressError(address) : undefined

  const submit = () => {
    const target: SyslogTarget = compact({
      address: address.trim(),
      protocol: protocol === 'udp' ? undefined : protocol,
      format: format === 'rfc5424' ? undefined : format,
      nat_events: nat || undefined,
    })
    if (row) {
      save([
        {
          op: 'test',
          path: ptr('system', 'logging', 'remote', row.index, 'address'),
          value: row.target.address,
        },
        { op: 'replace', path: ptr('system', 'logging', 'remote', row.index), value: target },
      ])
    } else {
      save(addOps(target))
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.target.address }) : t('logging.add')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || !address || !!addrErr}>
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <Input
          label={t('logging.address')}
          hint={t('logging.addressHint', { port: DEFAULT_PORT[protocol] })}
          value={address}
          onChange={(e) => setAddress(e.target.value)}
          placeholder={`siem.example.net:${DEFAULT_PORT[protocol]}`}
          error={addrErr}
        />
        <div className="gc-form__row">
          <Select
            label={t('logging.protocol')}
            value={protocol}
            onChange={(e) => setProtocol(e.target.value as typeof protocol)}
            options={[
              { value: 'udp', label: 'UDP' },
              { value: 'tcp', label: 'TCP' },
              { value: 'tls', label: t('logging.tls') },
            ]}
          />
          <Select
            label={t('logging.format')}
            value={format}
            onChange={(e) => setFormat(e.target.value as typeof format)}
            options={(['rfc5424', 'cef', 'json'] as const).map((f) => ({
              value: f,
              label: t(`logging.format.${f}`),
            }))}
          />
        </div>
        <Checkbox
          label={t('logging.natEventsLong')}
          checked={nat}
          onChange={(e) => setNat(e.target.checked)}
        />
      </div>
    </Dialog>
  )
}
