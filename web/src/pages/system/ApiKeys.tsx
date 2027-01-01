import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { auth } from '../../api/endpoints'
import { keys, useApiKeys } from '../../api/hooks'
import type { APIKey, Role } from '../../api/types'
import { useAuth } from '../../auth/AuthProvider'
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
import { errorMessage, formatDateTime } from './util'

const TTL_OPTIONS = [
  { value: '', label: t('apiKeys.never') },
  { value: '720h', label: t('apiKeys.days', { n: 30 }) },
  { value: '2160h', label: t('apiKeys.days', { n: 90 }) },
  { value: '8760h', label: t('apiKeys.days', { n: 365 }) },
]

export function ApiKeys() {
  const qc = useQueryClient()
  const { session } = useAuth()
  const list = useApiKeys()
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [role, setRole] = useState<Role>('auditor')
  const [description, setDescription] = useState('')
  const [ttl, setTtl] = useState('')
  const [created, setCreated] = useState<{ key: APIKey; token: string } | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: keys.apiKeys })
  const create = useMutation({
    mutationFn: () =>
      auth.createApiKey({
        name: name.trim(),
        role,
        description: description || undefined,
        ttl: ttl || undefined,
      }),
    onSuccess: (r) => {
      setCreated(r)
      setOpen(false)
      setName('')
      setDescription('')
      void refresh()
    },
    onError: (e) => setNotice(errorMessage(e)),
  })
  const del = useMutation({
    mutationFn: auth.deleteApiKey,
    onSuccess: () => void refresh(),
    onError: (e) => setNotice(errorMessage(e)),
  })

  const roles: Role[] = ['ipdr', 'auditor', 'operator', 'admin']
  const allowedRoles = roles.filter(
    (r) => roles.indexOf(r) <= roles.indexOf(session?.role ?? 'auditor'),
  )

  const columns: Column<APIKey>[] = [
    { id: 'name', header: t('apiKeys.name'), accessor: (k) => k.name, sortable: true },
    {
      id: 'id',
      header: 'ID',
      accessor: (k) => k.id,
      cell: (k) => <span className="mono">{k.id}</span>,
    },
    {
      id: 'role',
      header: t('users.role'),
      accessor: (k) => k.role,
      cell: (k) => <Badge tone="info">{k.role}</Badge>,
    },
    { id: 'desc', header: t('apiKeys.description'), accessor: (k) => k.description ?? '' },
    { id: 'by', header: t('apiKeys.createdBy'), accessor: (k) => k.created_by },
    {
      id: 'created',
      header: t('apiKeys.created'),
      accessor: (k) => k.created_at,
      cell: (k) => formatDateTime(k.created_at),
      sortable: true,
    },
    {
      id: 'expires',
      header: t('users.expires'),
      accessor: (k) => k.expires_at ?? '',
      cell: (k) => (k.expires_at ? formatDateTime(k.expires_at) : t('apiKeys.never')),
    },
    {
      id: 'used',
      header: t('apiKeys.lastUsed'),
      accessor: (k) => k.last_used ?? '',
      cell: (k) => (k.last_used ? formatDateTime(k.last_used) : '—'),
    },
    {
      id: 'actions',
      header: t('table.action'),
      accessor: () => '',
      cell: (k) => (
        <Button size="sm" variant="danger" onClick={() => del.mutate(k.id)}>
          {t('apiKeys.revoke')}
        </Button>
      ),
    },
  ]

  return (
    <div className="gc-stack">
      {notice && <Alert tone="danger">{notice}</Alert>}
      {created && (
        <Alert
          tone="success"
          title={t('apiKeys.createdTitle', { name: created.key.name })}
          actions={
            <Button size="sm" variant="ghost" onClick={() => setCreated(null)}>
              {t('common.dismiss')}
            </Button>
          }
        >
          <p>{t('apiKeys.createdBody')}</p>
          <code className="gc-token" aria-label={t('apiKeys.token')}>
            {created.token}
          </code>
        </Alert>
      )}
      <Card
        title={t('apiKeys.title')}
        subtitle={t('apiKeys.subtitle')}
        actions={
          <Button variant="primary" size="sm" onClick={() => setOpen(true)}>
            {t('apiKeys.create')}
          </Button>
        }
      >
        {list.isError && <Alert tone="danger">{errorMessage(list.error)}</Alert>}
        <DataTable
          columns={columns}
          rows={list.data?.keys ?? []}
          rowKey={(k) => k.id}
          caption={t('apiKeys.title')}
          loading={list.isLoading}
          emptyMessage={t('apiKeys.none')}
        />
      </Card>
      <Dialog
        open={open}
        onClose={() => setOpen(false)}
        title={t('apiKeys.create')}
        closeLabel={t('common.close')}
        actions={
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              onClick={() => create.mutate()}
              disabled={!name.trim() || create.isPending}
            >
              {t('apiKeys.create')}
            </Button>
          </>
        }
      >
        <div className="gc-form">
          <Input
            label={t('apiKeys.name')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={64}
            autoFocus
          />
          <Select
            label={t('users.role')}
            value={role}
            onChange={(e) => setRole(e.target.value as Role)}
            options={allowedRoles.map((r) => ({ value: r, label: r }))}
            hint={t('apiKeys.roleHint')}
          />
          <Select
            label={t('apiKeys.ttl')}
            value={ttl}
            onChange={(e) => setTtl(e.target.value)}
            options={TTL_OPTIONS}
          />
          <Input
            label={t('apiKeys.description')}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            maxLength={256}
          />
        </div>
      </Dialog>
    </div>
  )
}
