import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  DataTable,
  Dialog,
  Input,
  PageHeader,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { can } from '../access'
import { api } from '../api'
import type { Tenant, TenantInput } from '../api'
import { useCentralAuth } from '../auth'

/** Valid tenant names, as the API checks them. */
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 ._-]{0,63}$/

/**
 * The provider's tenants (CEN-09, ADR-0136): create, rename, disable, delete, and switch the
 * session to one. Only provider principals reach this page; the API refuses everyone else.
 */
export function Tenants() {
  const qc = useQueryClient()
  const { me, switchTenant, refresh: refreshMe } = useCentralAuth()
  const admin = !!me && can(me, 'admin')
  const tenants = useQuery({ queryKey: ['central', 'tenants'], queryFn: api.tenants })
  const [editing, setEditing] = useState<Tenant | 'new' | null>(null)
  const [draft, setDraft] = useState<TenantInput>({ name: '' })
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const changed = () => {
    void qc.invalidateQueries({ queryKey: ['central', 'tenants'] })
    void refreshMe() // the switcher lists the tenants
  }
  const onError = (e: unknown) => setNotice({ tone: 'danger', text: errorMessage(e) })
  const save = useMutation({
    mutationFn: () =>
      editing === 'new' || editing === null
        ? api.createTenant(draft)
        : api.updateTenant(editing.id, draft),
    onSuccess: (x) => {
      setEditing(null)
      setNotice({ tone: 'success', text: t('central.tenants.saved', { name: x.name }) })
      changed()
    },
    onError,
  })
  const remove = useMutation({
    mutationFn: (x: Tenant) => api.deleteTenant(x.id),
    onSuccess: () => {
      setNotice({ tone: 'success', text: t('central.tenants.deleted') })
      changed()
    },
    onError,
  })
  const open = (x: Tenant | 'new') => {
    setDraft(
      x === 'new'
        ? { name: '', description: '' }
        : { name: x.name, description: x.description, disabled: x.disabled },
    )
    setEditing(x)
  }

  const columns: Column<Tenant>[] = [
    {
      id: 'name',
      header: t('central.tenants.name'),
      accessor: (x) => x.name,
      sortable: true,
      cell: (x) => (
        <>
          {x.name} {x.default && <Badge tone="info">{t('central.tenants.default')}</Badge>}
          {x.id === me?.tenant && <Badge tone="success">{t('central.tenants.current')}</Badge>}
        </>
      ),
    },
    { id: 'description', header: t('central.tenants.description'), accessor: (x) => x.description },
    {
      id: 'devices',
      header: t('central.tenants.devices'),
      accessor: (x) => x.devices,
      numeric: true,
    },
    { id: 'users', header: t('central.tenants.users'), accessor: (x) => x.users, numeric: true },
    {
      id: 'state',
      header: t('central.users.state'),
      accessor: (x) => (x.disabled ? 'disabled' : 'active'),
      cell: (x) =>
        x.disabled ? (
          <Badge tone="danger">{t('central.tenants.disabled')}</Badge>
        ) : (
          <Badge tone="success">{t('central.users.active')}</Badge>
        ),
    },
    {
      id: 'created',
      header: t('central.tenants.created'),
      accessor: (x) => x.created_at,
      cell: (x) => formatDateTime(x.created_at),
    },
    {
      id: 'actions',
      header: '',
      accessor: (x) => x.id,
      cell: (x) => (
        <>
          {x.id !== me?.tenant && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => void switchTenant(x.default ? null : x.id)}
            >
              {t('central.tenants.workIn')}
            </Button>
          )}
          {admin && (
            <Button size="sm" variant="ghost" onClick={() => open(x)}>
              {t('central.tenants.edit')}
            </Button>
          )}
          {admin && !x.default && (
            <Button
              size="sm"
              variant="danger"
              onClick={() => {
                if (window.confirm(t('central.tenants.deleteConfirm', { name: x.name })))
                  remove.mutate(x)
              }}
            >
              {t('central.tenants.delete')}
            </Button>
          )}
        </>
      ),
    },
  ]

  const valid = NAME_RE.test(draft.name.trim())
  return (
    <>
      <PageHeader
        title={t('central.tenants.title')}
        subtitle={t('central.tenants.subtitle')}
        actions={
          admin && (
            <Button variant="primary" onClick={() => open('new')}>
              {t('central.tenants.create')}
            </Button>
          )
        }
      />
      {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
      {tenants.error && <Alert tone="danger">{errorMessage(tenants.error)}</Alert>}
      <Card flush>
        <DataTable
          columns={columns}
          rows={tenants.data ?? []}
          rowKey={(x) => x.id}
          loading={tenants.isLoading}
          caption={t('central.tenants.title')}
          initialSort={{ column: 'name', dir: 'asc' }}
        />
      </Card>
      <Dialog
        open={editing !== null}
        title={editing === 'new' ? t('central.tenants.create') : t('central.tenants.edit')}
        onClose={() => setEditing(null)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setEditing(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              onClick={() => save.mutate()}
              disabled={save.isPending || !valid}
            >
              {t('common.save')}
            </Button>
          </>
        }
      >
        <Input
          label={t('central.tenants.name')}
          value={draft.name}
          onChange={(e) => setDraft({ ...draft, name: e.target.value })}
          hint={t('central.tenants.nameHint')}
          required
        />
        <Input
          label={t('central.tenants.description')}
          value={draft.description ?? ''}
          onChange={(e) => setDraft({ ...draft, description: e.target.value })}
        />
        {editing !== 'new' && editing !== null && !editing.default && (
          <Checkbox
            label={t('central.tenants.disable')}
            hint={t('central.tenants.disableHint')}
            checked={!!draft.disabled}
            onChange={(e) => setDraft({ ...draft, disabled: e.target.checked })}
          />
        )}
      </Dialog>
    </>
  )
}
