import { useState } from 'react'
import { useBlock, useBlocks, useUnblock, useUnblockUser } from '../../api/hooks'
import type { BlockedAddress, BlockedUser } from '../../api/types'
import { Alert, Button, Card, DataTable, Dialog, Input, Select } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { useCanEdit } from '../network/shared'
import { errorMessage } from '../system/util'
import { formatDateTimeMs } from './common'

/** How long a block lasts, in minutes; 0: until unblocked. */
const DURATIONS = [
  { value: '60', label: t('block.for1h') },
  { value: '1440', label: t('block.for1d') },
  { value: '10080', label: t('block.for7d') },
  { value: '43200', label: t('block.for30d') },
  { value: '0', label: t('block.forever') },
]

/** Blocks one client address or user (ADR-0067): every packet dropped, whatever the policy. */
export function BlockDialog({
  open,
  onClose,
  addr,
  user,
}: {
  open: boolean
  onClose: () => void
  /** Fixed target; without one, the dialog asks for an address or a user. */
  addr?: string
  user?: string
}) {
  const fixed = !!(addr || user)
  const [kind, setKind] = useState<'addr' | 'user'>(user ? 'user' : 'addr')
  const [target, setTarget] = useState('')
  const [minutes, setMinutes] = useState('0')
  const [reason, setReason] = useState('')
  const block = useBlock()
  const value = fixed ? (addr ?? user ?? '') : target.trim()
  const k = fixed ? (addr ? 'addr' : 'user') : kind
  // IPv4 or IPv6 (ADR-0098); the agent checks it exactly.
  const badAddr =
    k === 'addr' &&
    value !== '' &&
    !/^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]*)$/.test(value)
  return (
    <Dialog
      open={open}
      onClose={onClose}
      title={fixed ? t('block.titleNamed', { name: value }) : t('block.title')}
      actions={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button
            variant="danger"
            disabled={!value || badAddr || block.isPending}
            onClick={() =>
              block.mutate(
                {
                  [k]: value,
                  minutes: Number(minutes) || undefined,
                  reason: reason.trim() || undefined,
                },
                { onSuccess: onClose },
              )
            }
          >
            {t('block.confirm')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {block.isError && <Alert tone="danger">{errorMessage(block.error)}</Alert>}
        <p>{k === 'user' ? t('block.explainUser') : t('block.explainAddr')}</p>
        {!fixed && (
          <div className="gc-form__row">
            <Select
              label={t('block.kind')}
              value={kind}
              onChange={(e) => setKind(e.target.value as 'addr' | 'user')}
              options={[
                { value: 'addr', label: t('block.kindAddr') },
                { value: 'user', label: t('block.kindUser') },
              ]}
            />
            <Input
              label={kind === 'addr' ? t('block.kindAddr') : t('block.kindUser')}
              value={target}
              onChange={(e) => setTarget(e.target.value)}
              placeholder={kind === 'addr' ? '192.168.1.25' : 'alice'}
              error={badAddr ? t('block.badAddr') : undefined}
            />
          </div>
        )}
        <div className="gc-form__row">
          <Select
            label={t('block.duration')}
            value={minutes}
            onChange={(e) => setMinutes(e.target.value)}
            options={DURATIONS}
          />
          <Input
            label={t('block.reason')}
            value={reason}
            maxLength={200}
            onChange={(e) => setReason(e.target.value)}
          />
        </div>
      </div>
    </Dialog>
  )
}

function until(u?: string) {
  return u ? formatDateTimeMs(Date.parse(u)) : t('block.untilUnblocked')
}

/** Clients › Blocked: clients and users blocked by hand, with Block and Unblock. */
export function BlockedClients() {
  const q = useBlocks(true)
  const unblock = useUnblock()
  const unblockUser = useUnblockUser()
  const canEdit = useCanEdit()
  const [open, setOpen] = useState(false)
  const addrs = (q.data?.addresses ?? []).filter((a) => a.manual)
  const users = q.data?.users ?? []
  const err = unblock.error ?? unblockUser.error
  const addrCols: Column<BlockedAddress>[] = [
    {
      id: 'addr',
      header: t('clients.address'),
      accessor: (a) => a.addr,
      cell: (a) => <span className="mono">{a.addr}</span>,
    },
    {
      id: 'since',
      header: t('block.since'),
      accessor: (a) => a.since,
      cell: (a) => formatDateTimeMs(Date.parse(a.since)),
    },
    {
      id: 'until',
      header: t('threats.until'),
      accessor: (a) => a.until ?? '',
      cell: (a) => until(a.until),
    },
    { id: 'reason', header: t('block.reason'), accessor: (a) => a.reason ?? '' },
    { id: 'by', header: t('block.by'), accessor: (a) => a.by ?? '' },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (a) =>
        canEdit && (
          <Button
            size="sm"
            onClick={() => unblock.mutate(a.addr)}
            disabled={unblock.isPending}
            aria-label={t('threats.unblockNamed', { addr: a.addr })}
          >
            {t('threats.unblock')}
          </Button>
        ),
    },
  ]
  const userCols: Column<BlockedUser>[] = [
    { id: 'user', header: t('clients.user'), accessor: (u) => u.user },
    {
      id: 'addrs',
      header: t('block.loggedInAt'),
      accessor: (u) => u.addresses.join(', '),
      cell: (u) => <span className="mono">{u.addresses.join(', ') || '—'}</span>,
    },
    {
      id: 'until',
      header: t('threats.until'),
      accessor: (u) => u.until ?? '',
      cell: (u) => until(u.until),
    },
    { id: 'reason', header: t('block.reason'), accessor: (u) => u.reason ?? '' },
    { id: 'by', header: t('block.by'), accessor: (u) => u.by ?? '' },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (u) =>
        canEdit && (
          <Button
            size="sm"
            onClick={() => unblockUser.mutate(u.user)}
            disabled={unblockUser.isPending}
            aria-label={t('threats.unblockNamed', { addr: u.user })}
          >
            {t('threats.unblock')}
          </Button>
        ),
    },
  ]
  return (
    <>
      <Card
        title={t('block.listTitle')}
        subtitle={t('block.listSub')}
        actions={
          canEdit && (
            <Button variant="danger" onClick={() => setOpen(true)}>
              {t('block.title')}
            </Button>
          )
        }
      >
        {q.isError && <Alert tone="info">{errorMessage(q.error)}</Alert>}
        {err && <Alert tone="danger">{errorMessage(err)}</Alert>}
        <DataTable
          columns={addrCols}
          rows={addrs}
          rowKey={(a) => a.addr}
          caption={t('block.addresses')}
          loading={q.isLoading}
          emptyMessage={t('block.noAddresses')}
        />
        <DataTable
          columns={userCols}
          rows={users}
          rowKey={(u) => u.user}
          caption={t('block.users')}
          loading={q.isLoading}
          emptyMessage={t('block.noUsers')}
        />
      </Card>
      {open && <BlockDialog open onClose={() => setOpen(false)} />}
    </>
  )
}
