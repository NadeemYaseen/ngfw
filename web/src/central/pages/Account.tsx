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
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { api } from '../api'
import type { SecurityKey } from '../api'
import { useCentralAuth } from '../auth'
import { createCredential, webauthnSupported } from '../webauthn'

/** Password confirmation for removing a second factor. */
function ConfirmRemove({
  title,
  onConfirm,
  onClose,
  busy,
  error,
}: {
  title: string
  onConfirm: (password: string) => void
  onClose: () => void
  busy: boolean
  error: string | null
}) {
  const [password, setPassword] = useState('')
  return (
    <Dialog
      open
      title={title}
      onClose={onClose}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="danger" onClick={() => onConfirm(password)} disabled={busy || !password}>
            {t('central.account.remove')}
          </Button>
        </>
      }
    >
      {error && <Alert tone="danger">{error}</Alert>}
      <Input
        label={t('login.password')}
        type="password"
        autoComplete="current-password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
      />
    </Dialog>
  )
}

/** Second factors for the signed-in user: TOTP and WebAuthn security keys (ADR-0016, ADR-0024). */
export function Account() {
  const qc = useQueryClient()
  const { me, refresh } = useCentralAuth()
  const keys = useQuery({ queryKey: ['central', 'security-keys'], queryFn: api.securityKeys })
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const [totp, setTotp] = useState<{ secret: string; uri: string } | null>(null)
  const [code, setCode] = useState('')
  const [adding, setAdding] = useState(false)
  const [keyName, setKeyName] = useState('')
  const [removing, setRemoving] = useState<
    { kind: 'totp' } | { kind: 'key'; key: SecurityKey } | null
  >(null)
  const [removeError, setRemoveError] = useState<string | null>(null)

  const changed = async (text: string) => {
    setNotice({ tone: 'success', text })
    await refresh()
    void qc.invalidateQueries({ queryKey: ['central', 'security-keys'] })
  }
  const onError = (e: unknown) =>
    setNotice({
      tone: 'danger',
      text: e instanceof DOMException ? t('central.keys.cancelled') : errorMessage(e),
    })

  const startTotp = useMutation({ mutationFn: api.totpSetup, onSuccess: setTotp, onError })
  const confirmTotp = useMutation({
    mutationFn: () => api.totpConfirm(code),
    onSuccess: async () => {
      setTotp(null)
      setCode('')
      await changed(t('central.account.totpOn'))
    },
    onError,
  })
  const addKey = useMutation({
    mutationFn: async () => {
      const begin = await api.registerKeyBegin()
      const credential = await createCredential(begin.options)
      return api.registerKeyFinish(begin.challenge_id, keyName.trim(), credential)
    },
    onSuccess: async (k) => {
      setAdding(false)
      setKeyName('')
      await changed(t('central.keys.added', { name: k.name }))
    },
    onError: (e) => {
      setAdding(false)
      onError(e)
    },
  })
  const remove = useMutation({
    mutationFn: (password: string) =>
      removing?.kind === 'key'
        ? api.deleteKey(removing.key.id, password)
        : api.totpDisable(password),
    onSuccess: async () => {
      setRemoving(null)
      setRemoveError(null)
      await changed(t('central.account.removed'))
    },
    onError: (e) => setRemoveError(errorMessage(e)),
  })

  const columns: Column<SecurityKey>[] = [
    { id: 'name', header: t('central.keys.name'), accessor: (k) => k.name, sortable: true },
    {
      id: 'created',
      header: t('central.keys.added_at'),
      accessor: (k) => k.created_at,
      cell: (k) => formatDateTime(k.created_at),
    },
    {
      id: 'used',
      header: t('central.keys.lastUsed'),
      accessor: (k) => k.last_used_at ?? '',
      cell: (k) => (k.last_used_at ? formatDateTime(k.last_used_at) : t('central.keys.never')),
    },
    {
      id: 'actions',
      header: '',
      accessor: (k) => k.id,
      cell: (k) => (
        <Button size="sm" variant="danger" onClick={() => setRemoving({ kind: 'key', key: k })}>
          {t('central.account.remove')}
        </Button>
      ),
    },
  ]

  return (
    <>
      <PageHeader title={t('central.account.title')} subtitle={t('central.account.subtitle')} />
      {me?.restricted && <Alert tone="warning">{t('central.account.restricted')}</Alert>}
      {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
      <div className="gc-grid gc-grid--2">
        <Card title={t('central.account.totp')} subtitle={t('central.account.totpHelp')}>
          {me?.totp_enabled ? (
            <>
              <p>
                <Badge tone="success">{t('central.account.on')}</Badge>
              </p>
              <Button variant="danger" onClick={() => setRemoving({ kind: 'totp' })}>
                {t('central.account.removeTotp')}
              </Button>
            </>
          ) : totp ? (
            <div className="gc-form">
              <p>{t('central.account.totpScan')}</p>
              <dl className="gc-kv">
                <dt>{t('central.account.secret')}</dt>
                <dd className="mono">{totp.secret}</dd>
                <dt>URI</dt>
                <dd className="mono">{totp.uri}</dd>
              </dl>
              <Input
                label={t('login.otp')}
                inputMode="numeric"
                autoComplete="one-time-code"
                value={code}
                onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
              />
              <Button
                variant="primary"
                onClick={() => confirmTotp.mutate()}
                disabled={code.length !== 6 || confirmTotp.isPending}
              >
                {t('central.account.totpConfirm')}
              </Button>
            </div>
          ) : (
            <Button
              variant="primary"
              onClick={() => startTotp.mutate()}
              disabled={startTotp.isPending}
            >
              {t('central.account.totpSetup')}
            </Button>
          )}
        </Card>
        <Card
          title={t('central.keys.title')}
          subtitle={t('central.keys.help')}
          flush
          actions={
            <Button
              size="sm"
              variant="primary"
              onClick={() => setAdding(true)}
              disabled={!webauthnSupported()}
            >
              {t('central.keys.add')}
            </Button>
          }
        >
          {!webauthnSupported() && <Alert tone="info">{t('central.keys.unsupported')}</Alert>}
          <DataTable
            columns={columns}
            rows={keys.data ?? []}
            rowKey={(k) => k.id}
            loading={keys.isLoading}
            caption={t('central.keys.title')}
            emptyMessage={keys.isError ? errorMessage(keys.error) : t('central.keys.empty')}
          />
        </Card>
      </div>
      {adding && (
        <Dialog
          open
          title={t('central.keys.add')}
          onClose={() => setAdding(false)}
          actions={
            <>
              <Button variant="ghost" onClick={() => setAdding(false)}>
                {t('common.cancel')}
              </Button>
              <Button
                variant="primary"
                onClick={() => addKey.mutate()}
                disabled={!keyName.trim() || addKey.isPending}
              >
                {addKey.isPending ? t('central.keys.touch') : t('central.keys.register')}
              </Button>
            </>
          }
        >
          <Input
            label={t('central.keys.name')}
            hint={t('central.keys.nameHint')}
            value={keyName}
            onChange={(e) => setKeyName(e.target.value)}
            maxLength={64}
          />
        </Dialog>
      )}
      {removing && (
        <ConfirmRemove
          title={
            removing.kind === 'key'
              ? t('central.keys.removeTitle', { name: removing.key.name })
              : t('central.account.removeTotp')
          }
          onConfirm={(pw) => remove.mutate(pw)}
          onClose={() => {
            setRemoving(null)
            setRemoveError(null)
          }}
          busy={remove.isPending}
          error={removeError}
        />
      )}
    </>
  )
}
