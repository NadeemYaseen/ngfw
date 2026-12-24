import { useState } from 'react'
import { useAccess, useApproveDevice, useEndPortalSession, useRevokeDevice } from '../../api/hooks'
import type { AccessDevice, PortalSession } from '../../api/types'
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
import type { MessageKey } from '../../i18n'
import { useCanEdit } from '../network/shared'
import { errorMessage } from '../system/util'
import { formatDateTimeMs } from './common'

const STATUS: Record<
  AccessDevice['status'],
  { key: MessageKey; tone: 'warning' | 'success' | 'info' | 'neutral' }
> = {
  pending: { key: 'access.pending', tone: 'warning' },
  approved: { key: 'access.approved', tone: 'success' },
  logged_in: { key: 'access.loggedIn', tone: 'info' },
  exempt: { key: 'access.exempt', tone: 'neutral' },
}

/** How long an approval lasts, in hours; 0: until revoked. */
const LIFETIMES = [
  { value: '0', label: t('access.forever') },
  { value: '24', label: t('block.for1d') },
  { value: '168', label: t('block.for7d') },
  { value: '720', label: t('block.for30d') },
]

function ApproveDialog({ mac, onClose }: { mac: string; onClose: () => void }) {
  const [name, setName] = useState('')
  const [hours, setHours] = useState('0')
  const approve = useApproveDevice()
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('access.approveNamed', { mac })}
      actions={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button
            variant="primary"
            disabled={approve.isPending}
            onClick={() =>
              approve.mutate(
                { mac, name: name.trim() || undefined, hours: Number(hours) || undefined },
                { onSuccess: onClose },
              )
            }
          >
            {t('access.approve')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {approve.isError && <Alert tone="danger">{errorMessage(approve.error)}</Alert>}
        <p>{t('access.approveExplain')}</p>
        <div className="gc-form__row">
          <Input
            label={t('access.deviceName')}
            value={name}
            maxLength={64}
            onChange={(e) => setName(e.target.value)}
            placeholder={t('access.deviceNameHint')}
          />
          <Select
            label={t('access.lifetime')}
            value={hours}
            onChange={(e) => setHours(e.target.value)}
            options={LIFETIMES}
          />
        </div>
      </div>
    </Dialog>
  )
}

function until(u?: string) {
  return u ? formatDateTimeMs(Date.parse(u)) : t('access.untilRevoked')
}

/** Clients › Network access: devices waiting for approval, approved ones, portal logins. */
export function NetworkAccess() {
  const q = useAccess()
  const revoke = useRevokeDevice()
  const end = useEndPortalSession()
  const canEdit = useCanEdit()
  const [approving, setApproving] = useState('')
  const [show, setShow] = useState<'all' | 'pending'>('all')
  const devices = (q.data?.devices ?? []).filter((d) => show === 'all' || d.status === 'pending')
  const pending = (q.data?.devices ?? []).filter((d) => d.status === 'pending').length
  const err = revoke.error ?? end.error
  const cols: Column<AccessDevice>[] = [
    {
      id: 'mac',
      header: t('access.mac'),
      accessor: (d) => d.mac,
      sortable: true,
      cell: (d) => <span className="mono">{d.mac}</span>,
    },
    {
      id: 'name',
      header: t('access.deviceName'),
      accessor: (d) => d.approval?.name ?? d.session?.user ?? '',
    },
    {
      id: 'addrs',
      header: t('clients.address'),
      accessor: (d) => d.addrs.join(', '),
      cell: (d) => <span className="mono">{d.addrs.join(', ') || '—'}</span>,
    },
    {
      id: 'status',
      header: t('access.status'),
      accessor: (d) => d.status,
      sortable: true,
      cell: (d) => <Badge tone={STATUS[d.status].tone}>{t(STATUS[d.status].key)}</Badge>,
    },
    {
      id: 'detail',
      header: t('access.detail'),
      accessor: () => '',
      cell: (d) =>
        d.session
          ? t('access.sessionDetail', { user: d.session.user, until: until(d.session.expires) })
          : d.approval
            ? t('access.approvalDetail', { by: d.approval.by, until: until(d.approval.expires) })
            : '',
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (d) =>
        canEdit &&
        (d.status === 'pending' ? (
          <Button
            size="sm"
            variant="primary"
            onClick={() => setApproving(d.mac)}
            aria-label={t('access.approveNamed', { mac: d.mac })}
          >
            {t('access.approve')}
          </Button>
        ) : d.status === 'exempt' ? null : (
          <Button
            size="sm"
            onClick={() => revoke.mutate(d.mac)}
            disabled={revoke.isPending}
            aria-label={t('access.revokeNamed', { mac: d.mac })}
          >
            {t('access.revoke')}
          </Button>
        )),
    },
  ]
  const sessionCols: Column<PortalSession>[] = [
    { id: 'user', header: t('clients.user'), accessor: (s) => s.user, sortable: true },
    {
      id: 'addr',
      header: t('clients.address'),
      accessor: (s) => s.addr,
      cell: (s) => <span className="mono">{s.addr}</span>,
    },
    {
      id: 'mac',
      header: t('access.mac'),
      accessor: (s) => s.mac ?? '',
      cell: (s) => <span className="mono">{s.mac ?? '—'}</span>,
    },
    {
      id: 'method',
      header: t('access.method'),
      accessor: (s) => s.method,
      cell: (s) => (s.method === 'radius' ? 'RADIUS' : t('access.directory')),
    },
    {
      id: 'since',
      header: t('block.since'),
      accessor: (s) => s.since,
      cell: (s) => formatDateTimeMs(Date.parse(s.since)),
    },
    {
      id: 'expires',
      header: t('threats.until'),
      accessor: (s) => s.expires,
      cell: (s) => formatDateTimeMs(Date.parse(s.expires)),
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (s) =>
        canEdit && (
          <Button
            size="sm"
            onClick={() => end.mutate(s.id)}
            disabled={end.isPending}
            aria-label={t('access.signOutNamed', { user: s.user })}
          >
            {t('access.signOut')}
          </Button>
        ),
    },
  ]
  if (q.data && !q.data.enabled) {
    return (
      <Card title={t('access.title')}>
        <Alert tone="info">{t('access.disabled')}</Alert>
      </Card>
    )
  }
  return (
    <>
      <Card
        title={t('access.title')}
        subtitle={t('access.subtitle', { n: pending })}
        actions={
          <Select
            label={t('access.show')}
            value={show}
            onChange={(e) => setShow(e.target.value as 'all' | 'pending')}
            options={[
              { value: 'all', label: t('access.showAll') },
              { value: 'pending', label: t('access.showPending') },
            ]}
          />
        }
      >
        {q.isError && <Alert tone="info">{errorMessage(q.error)}</Alert>}
        {err && <Alert tone="danger">{errorMessage(err)}</Alert>}
        <DataTable
          columns={cols}
          rows={devices}
          rowKey={(d) => d.mac}
          caption={t('access.devices')}
          loading={q.isLoading}
          emptyMessage={t('access.noDevices')}
        />
      </Card>
      <Card title={t('access.sessions')} subtitle={t('access.sessionsSub')}>
        <DataTable
          columns={sessionCols}
          rows={q.data?.sessions ?? []}
          rowKey={(s) => s.id}
          caption={t('access.sessions')}
          loading={q.isLoading}
          emptyMessage={t('access.noSessions')}
        />
      </Card>
      {approving && <ApproveDialog mac={approving} onClose={() => setApproving('')} />}
    </>
  )
}
