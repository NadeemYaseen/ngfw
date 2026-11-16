import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { auth } from '../../api/endpoints'
import { keys, useSessions, useUsers } from '../../api/hooks'
import type { Session, UserInfo } from '../../api/types'
import { Alert, Badge, Button, Card, DataTable, Dialog, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from './util'

export function Users() {
  const qc = useQueryClient()
  const users = useUsers()
  const sessions = useSessions()
  const [target, setTarget] = useState<UserInfo | null>(null)
  const [pw, setPw] = useState('')
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: keys.users })
    void qc.invalidateQueries({ queryKey: keys.sessions })
  }
  const reset = useMutation({
    mutationFn: () => auth.resetPassword(target!.name, pw),
    onSuccess: () => {
      setNotice({ tone: 'success', text: t('users.passwordSet', { name: target?.name ?? '' }) })
      setTarget(null)
      setPw('')
      refresh()
    },
    onError: (e) => setNotice({ tone: 'danger', text: errorMessage(e) }),
  })
  const resetMfa = useMutation({
    mutationFn: auth.resetMfa,
    onSuccess: (_, name) => {
      setNotice({ tone: 'success', text: t('users.mfaReset', { name }) })
      refresh()
    },
    onError: (e) => setNotice({ tone: 'danger', text: errorMessage(e) }),
  })
  const revoke = useMutation({
    mutationFn: auth.revokeSessions,
    onSuccess: (_, name) => {
      setNotice({ tone: 'success', text: t('users.sessionsRevoked', { name }) })
      refresh()
    },
    onError: (e) => setNotice({ tone: 'danger', text: errorMessage(e) }),
  })

  const userColumns: Column<UserInfo>[] = [
    {
      id: 'name',
      header: t('users.name'),
      accessor: (u) => u.name,
      sortable: true,
      cell: (u) => <span className="mono">{u.name}</span>,
    },
    {
      id: 'role',
      header: t('users.role'),
      accessor: (u) => u.role,
      cell: (u) => <Badge tone="info">{u.role}</Badge>,
    },
    {
      id: 'status',
      header: t('users.status'),
      accessor: (u) => (u.disabled ? 'disabled' : u.credential_set ? 'active' : 'no-credential'),
      cell: (u) =>
        u.disabled ? (
          <Badge tone="neutral">{t('users.disabled')}</Badge>
        ) : u.credential_set ? (
          <Badge tone="success">{t('users.active')}</Badge>
        ) : (
          <Badge tone="warning">{t('users.noCredential')}</Badge>
        ),
    },
    {
      id: 'cred',
      header: t('users.credential'),
      accessor: (u) => u.credential_ref ?? '',
      cell: (u) => (u.credential_ref ? <code>{u.credential_ref}</code> : t('users.inline')),
    },
    {
      id: 'mfa',
      header: t('users.mfa'),
      accessor: (u) => (u.mfa ? 1 : 0),
      cell: (u) =>
        u.mfa ? (
          <Badge tone="success">{t('mfa.enabled')}</Badge>
        ) : (
          <Badge>{t('mfa.disabled')}</Badge>
        ),
    },
    { id: 'sessions', header: t('users.sessions'), accessor: (u) => u.sessions, numeric: true },
    { id: 'ssh', header: t('users.sshKeys'), accessor: (u) => u.ssh_keys, numeric: true },
    {
      id: 'actions',
      header: t('table.action'),
      accessor: () => '',
      cell: (u) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          <Button size="sm" onClick={() => setTarget(u)} disabled={!u.credential_ref}>
            {t('users.setPassword')}
          </Button>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => revoke.mutate(u.name)}
            disabled={u.sessions === 0}
          >
            {t('users.revoke')}
          </Button>
          {u.mfa && (
            <Button size="sm" variant="ghost" onClick={() => resetMfa.mutate(u.name)}>
              {t('users.resetMfa')}
            </Button>
          )}
        </span>
      ),
    },
  ]
  const sessionColumns: Column<Session>[] = [
    { id: 'user', header: t('users.name'), accessor: (s) => s.user, sortable: true },
    { id: 'role', header: t('users.role'), accessor: (s) => s.role },
    {
      id: 'ip',
      header: t('users.remoteIp'),
      accessor: (s) => s.remote_ip ?? '',
      cell: (s) => <span className="mono">{s.remote_ip}</span>,
    },
    {
      id: 'created',
      header: t('users.loggedIn'),
      accessor: (s) => s.created_at,
      cell: (s) => formatDateTime(s.created_at),
      sortable: true,
    },
    {
      id: 'seen',
      header: t('users.lastSeen'),
      accessor: (s) => s.last_seen,
      cell: (s) => formatDateTime(s.last_seen),
    },
    {
      id: 'expires',
      header: t('users.expires'),
      accessor: (s) => s.expires_at,
      cell: (s) => formatDateTime(s.expires_at),
    },
  ]

  return (
    <div className="gc-stack">
      {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
      <Card title={t('users.title')} subtitle={t('users.subtitle')}>
        {users.isError && <Alert tone="danger">{errorMessage(users.error)}</Alert>}
        <DataTable
          columns={userColumns}
          rows={users.data?.users ?? []}
          rowKey={(u) => u.name}
          caption={t('users.title')}
          loading={users.isLoading}
        />
      </Card>
      <Card title={t('users.sessionsTitle')}>
        {sessions.isError && <Alert tone="danger">{errorMessage(sessions.error)}</Alert>}
        <DataTable
          columns={sessionColumns}
          rows={sessions.data?.sessions ?? []}
          rowKey={(s) => s.id}
          caption={t('users.sessionsTitle')}
          loading={sessions.isLoading}
        />
      </Card>
      <Dialog
        open={target !== null}
        onClose={() => setTarget(null)}
        title={t('users.setPasswordFor', { name: target?.name ?? '' })}
        closeLabel={t('common.close')}
        actions={
          <>
            <Button variant="ghost" onClick={() => setTarget(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              onClick={() => reset.mutate()}
              disabled={pw.length < 12 || reset.isPending}
            >
              {t('users.setPassword')}
            </Button>
          </>
        }
      >
        <Input
          label={t('users.newPassword')}
          type="password"
          autoComplete="new-password"
          value={pw}
          onChange={(e) => setPw(e.target.value)}
          hint={t('setup.passwordHint', { min: 12 })}
        />
        <p className="gc-note">{t('users.resetNote')}</p>
      </Dialog>
    </div>
  )
}
