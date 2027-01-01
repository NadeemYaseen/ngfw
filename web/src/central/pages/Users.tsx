import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Dialog,
  Input,
  PageHeader,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { api } from '../api'
import type { Binding, Role, User } from '../api'
import { useCentralAuth } from '../auth'

const ROLES: Role[] = ['ipdr', 'auditor', 'operator', 'admin']

/**
 * Users with their role bindings; create, disable, reset MFA, delete (global admins only).
 * Provider principals manage either the provider's own accounts or the current tenant's
 * (ADR-0136); tenant principals see their tenant's only.
 */
export function Users() {
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const [kind, setKind] = useState<'tenant' | 'provider'>(me?.provider ? 'provider' : 'tenant')
  const provider = !!me?.provider && kind === 'provider'
  const tenantName = me?.tenants?.find((x) => x.id === me.tenant)?.name ?? me?.tenant ?? ''
  const users = useQuery({
    queryKey: ['central', 'users', provider],
    queryFn: () => api.users(provider),
  })
  const groups = useQuery({ queryKey: ['central', 'groups'], queryFn: api.groups })
  const [open, setOpen] = useState(false)
  const [username, setUsername] = useState('')
  const [display, setDisplay] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState<Role>('auditor')
  const [scope, setScope] = useState('')
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const refresh = () => void qc.invalidateQueries({ queryKey: ['central', 'users'] })
  const onError = (e: unknown) => setNotice({ tone: 'danger', text: errorMessage(e) })
  const create = useMutation({
    mutationFn: () =>
      api.createUser(
        {
          username: username.trim().toLowerCase(),
          display_name: display.trim(),
          password,
          bindings: [{ role, group_id: (!provider && scope) || null }],
        },
        provider,
      ),
    onSuccess: (u) => {
      setOpen(false)
      setUsername('')
      setDisplay('')
      setPassword('')
      setNotice({ tone: 'success', text: t('central.users.created', { name: u.username }) })
      refresh()
    },
    onError,
  })
  const toggle = useMutation({
    mutationFn: (u: User) => api.setUserDisabled(u.id, !u.disabled, provider),
    onSuccess: refresh,
    onError,
  })
  const resetMfa = useMutation({
    mutationFn: (u: User) => api.resetMfa(u.id, provider),
    onSuccess: refresh,
    onError,
  })
  const remove = useMutation({
    mutationFn: (u: User) => api.deleteUser(u.id, provider),
    onSuccess: refresh,
    onError,
  })
  const groupName = new Map((groups.data ?? []).map((g) => [g.id, g.name]))
  const describe = (b: Binding) =>
    `${b.role} · ${b.group_id ? (groupName.get(b.group_id) ?? b.group_id) : t('central.users.global')}`

  const columns: Column<User>[] = [
    {
      id: 'name',
      header: t('central.users.username'),
      accessor: (u) => u.username,
      sortable: true,
      cell: (u) => <span className="mono">{u.username}</span>,
    },
    { id: 'display', header: t('central.users.displayName'), accessor: (u) => u.display_name },
    {
      id: 'source',
      header: t('central.users.source'),
      accessor: (u) => u.source,
      cell: (u) => <Badge tone={u.source === 'local' ? 'neutral' : 'info'}>{u.source}</Badge>,
    },
    {
      id: 'roles',
      header: t('central.users.roles'),
      accessor: (u) => u.bindings.map(describe).join(', '),
      cell: (u) =>
        u.bindings.length ? (
          u.bindings.map((b) => (
            <Badge key={b.group_id ?? 'global'} tone="info">
              {describe(b)}
            </Badge>
          ))
        ) : (
          <span>{t('central.users.noRoles')}</span>
        ),
    },
    {
      id: 'state',
      header: t('central.users.state'),
      accessor: (u) => (u.disabled ? 'disabled' : 'active'),
      cell: (u) => (
        <>
          {u.disabled ? (
            <Badge tone="danger">{t('central.users.disabled')}</Badge>
          ) : (
            <Badge tone="success">{t('central.users.active')}</Badge>
          )}
          {u.mfa_enabled && <Badge tone="info">MFA</Badge>}
          {u.locked_until && new Date(u.locked_until) > new Date() && (
            <Badge tone="warning">{t('central.users.locked')}</Badge>
          )}
        </>
      ),
    },
    {
      id: 'last',
      header: t('central.users.lastLogin'),
      accessor: (u) => u.last_login ?? '',
      cell: (u) => formatDateTime(u.last_login ?? undefined),
    },
    {
      id: 'actions',
      header: '',
      accessor: (u) => u.id,
      cell: (u) => (
        <>
          <Button size="sm" variant="ghost" onClick={() => toggle.mutate(u)}>
            {u.disabled ? t('central.users.enable') : t('central.users.disable')}
          </Button>
          {u.mfa_enabled && (
            <Button size="sm" variant="ghost" onClick={() => resetMfa.mutate(u)}>
              {t('central.users.resetMfa')}
            </Button>
          )}
          <Button size="sm" variant="danger" onClick={() => remove.mutate(u)}>
            {t('central.users.delete')}
          </Button>
        </>
      ),
    },
  ]

  return (
    <>
      <PageHeader
        title={t('central.users.title')}
        subtitle={t('central.users.subtitle')}
        actions={
          <Button variant="primary" onClick={() => setOpen(true)}>
            {t('central.users.create')}
          </Button>
        }
      />
      {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
      {me?.provider && (
        <Select
          label={t('central.users.accounts')}
          value={kind}
          onChange={(e) => setKind(e.target.value as 'tenant' | 'provider')}
          options={[
            { value: 'provider', label: t('central.users.accountsProvider') },
            { value: 'tenant', label: t('central.users.accountsTenant', { name: tenantName }) },
          ]}
        />
      )}
      <Card flush>
        <DataTable
          columns={columns}
          rows={users.data ?? []}
          rowKey={(u) => u.id}
          loading={users.isLoading}
          caption={t('central.users.title')}
          initialSort={{ column: 'name', dir: 'asc' }}
        />
      </Card>
      <Dialog
        open={open}
        title={t('central.users.create')}
        onClose={() => setOpen(false)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              onClick={() => create.mutate()}
              disabled={create.isPending || !username.trim() || password.length < 12}
            >
              {t('central.users.createSubmit')}
            </Button>
          </>
        }
      >
        <Input
          label={t('central.users.username')}
          value={username}
          onChange={(e) => setUsername(e.target.value)}
          autoComplete="off"
          required
        />
        <Input
          label={t('central.users.displayName')}
          value={display}
          onChange={(e) => setDisplay(e.target.value)}
        />
        <Input
          label={t('central.users.password')}
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          hint={t('central.users.passwordHint')}
          autoComplete="new-password"
          required
        />
        <Select
          label={t('central.users.role')}
          value={role}
          onChange={(e) => setRole(e.target.value as Role)}
          options={ROLES.map((r) => ({ value: r, label: r }))}
        />
        {!provider && (
          <Select
            label={t('central.users.scope')}
            value={scope}
            onChange={(e) => setScope(e.target.value)}
            options={[
              { value: '', label: t('central.users.global') },
              ...(groups.data ?? []).map((g) => ({ value: g.id, label: g.name })),
            ]}
          />
        )}
      </Dialog>
    </>
  )
}
