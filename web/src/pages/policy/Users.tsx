import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../../api/client'
import { compact, ptr } from '../../api/appconfig'
import { secrets } from '../../api/endpoints'
import { useWorkingConfig } from '../../api/hooks'
import { Alert, Badge, Button, Card, DataTable, Dialog, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { CandidateBanner, useCanEdit, useSave } from '../network/shared'
import { errorMessage, formatDateTime } from '../system/util'
import type { ApplianceConfig } from '../../api/appconfig'
import { NetworkUsers } from './NetworkUsers'
import { AccessControl } from './AccessControl'
import { Directory } from './Directory'
import type { DirectoryStatus } from './Directory'

/** identity.radius_accounting (ADR-0050). */
interface RADIUSClient {
  address: string
  secret: string
  description?: string
}
interface RADIUSAccounting {
  port?: number
  clients: RADIUSClient[]
  session_timeout?: string
}
interface Login {
  ip: string
  user: string
  groups?: string[]
  source: string
  since: string
  expires: string
}

const ADDR = /^[0-9a-fA-F.:]+(\/\d{1,3})?$/

/** Policy › Users: where user identities come from (RADIUS accounting) and who is logged in. */
export function Users() {
  const working = useWorkingConfig()
  const canEdit = useCanEdit()
  const [adding, setAdding] = useState(false)
  const del = useSave()
  const cfg = working.data?.config as
    { identity?: { radius_accounting?: RADIUSAccounting } } | undefined
  const ra = cfg?.identity?.radius_accounting
  const clients = (ra?.clients ?? []).map((c, index) => ({ c, index }))
  const logins = useQuery({
    queryKey: ['identity', 'logins'],
    queryFn: () => api<{ logins: Login[]; directory?: DirectoryStatus }>('/api/v1/identity/logins'),
    refetchInterval: 10_000,
    retry: false,
  })

  const remove = (index: number, address: string) =>
    del.save(
      clients.length === 1
        ? [{ op: 'remove', path: ptr('identity', 'radius_accounting') }]
        : [
            {
              op: 'test',
              path: ptr('identity', 'radius_accounting', 'clients', index, 'address'),
              value: address,
            },
            { op: 'remove', path: ptr('identity', 'radius_accounting', 'clients', index) },
          ],
    )

  const clientCols: Column<(typeof clients)[number]>[] = [
    {
      id: 'addr',
      header: t('users.clientAddress'),
      accessor: (r) => r.c.address,
      cell: (r) => <span className="mono">{r.c.address}</span>,
    },
    { id: 'desc', header: t('network.description'), accessor: (r) => r.c.description ?? '' },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) =>
        canEdit && (
          <Button
            size="sm"
            variant="danger"
            aria-label={t('network.deleteNamed', { name: r.c.address })}
            onClick={() => remove(r.index, r.c.address)}
          >
            {t('common.delete')}
          </Button>
        ),
    },
  ]
  const loginCols: Column<Login>[] = [
    {
      id: 'user',
      header: t('users.user'),
      accessor: (l) => l.user,
      sortable: true,
      cell: (l) => <strong>{l.user}</strong>,
    },
    {
      id: 'groups',
      header: t('users.groups'),
      accessor: (l) => (l.groups ?? []).join(', '),
      cell: (l) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          {(l.groups ?? []).map((g) => (
            <Badge key={g}>{g}</Badge>
          ))}
        </span>
      ),
    },
    {
      id: 'ip',
      header: t('dhcp.address'),
      accessor: (l) => l.ip,
      sortable: true,
      cell: (l) => <span className="mono">{l.ip}</span>,
    },
    { id: 'src', header: t('users.reportedBy'), accessor: (l) => l.source },
    {
      id: 'since',
      header: t('users.since'),
      accessor: (l) => l.since,
      cell: (l) => formatDateTime(l.since),
    },
  ]

  return (
    <div className="gc-stack">
      {working.data && <CandidateBanner working={working.data} />}
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      {working.data && (
        <NetworkUsers
          cfg={working.data.config as ApplianceConfig}
          canEdit={canEdit}
          problems={working.data.problems}
        />
      )}
      {working.data && (
        <Directory
          cfg={working.data.config as ApplianceConfig}
          canEdit={canEdit}
          problems={working.data.problems}
          status={logins.data?.directory}
        />
      )}
      {working.data && (
        <AccessControl
          cfg={working.data.config as ApplianceConfig}
          canEdit={canEdit}
          problems={working.data.problems}
        />
      )}
      <Card
        title={t('users.sources')}
        subtitle={t('users.sourcesSub', { port: ra?.port ?? 1813 })}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setAdding(true)}>
              {t('users.addClient')}
            </Button>
          )
        }
      >
        <DataTable
          columns={clientCols}
          rows={clients}
          rowKey={(r) => r.c.address}
          caption={t('users.sources')}
          emptyMessage={t('users.noClients')}
        />
      </Card>
      <Card title={t('users.loggedIn')} subtitle={t('users.loggedInSub')}>
        {logins.isError && <Alert tone="warning">{errorMessage(logins.error)}</Alert>}
        <DataTable
          columns={loginCols}
          rows={logins.data?.logins ?? []}
          rowKey={(l) => l.ip}
          caption={t('users.loggedIn')}
          loading={logins.isLoading}
          emptyMessage={t('users.nobody')}
        />
      </Card>
      {adding && (
        <ClientDialog
          hasSection={!!ra}
          hasIdentity={!!cfg?.identity}
          existing={(ra?.clients ?? []).map((c) => c.address)}
          onClose={() => setAdding(false)}
        />
      )}
    </div>
  )
}

function ClientDialog({
  hasSection,
  hasIdentity,
  existing,
  onClose,
}: {
  hasSection: boolean
  hasIdentity: boolean
  existing: string[]
  onClose: () => void
}) {
  const [address, setAddress] = useState('')
  const [secret, setSecret] = useState('')
  const [description, setDescription] = useState('')
  const [secretError, setSecretError] = useState<string | null>(null)
  const [storing, setStoring] = useState(false)
  const { save, busy, error } = useSave(onClose)
  const addrBad = address !== '' && !ADDR.test(address)
  const dup = existing.includes(address)

  const submit = async () => {
    // The shared secret goes to the secret store; the configuration keeps a reference.
    const id = `radius-${address.replace(/[^a-zA-Z0-9]/g, '-')}`
    setStoring(true)
    setSecretError(null)
    try {
      await secrets.set(id, secret)
    } catch (e) {
      setSecretError(errorMessage(e))
      setStoring(false)
      return
    }
    setStoring(false)
    const client: RADIUSClient = compact({
      address,
      secret: `secret://${id}`,
      description: description.trim() || undefined,
    })
    const section = { clients: [client] }
    save([
      hasSection
        ? { op: 'add', path: '/identity/radius_accounting/clients/-', value: client }
        : hasIdentity
          ? { op: 'add', path: '/identity/radius_accounting', value: section }
          : { op: 'add', path: '/identity', value: { radius_accounting: section } },
    ])
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={t('users.addClient')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={() => void submit()}
            disabled={busy || storing || !address || addrBad || dup || secret.length < 8}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {(error || secretError) && <Alert tone="danger">{error ?? secretError}</Alert>}
        <Input
          label={t('users.clientAddress')}
          hint={t('users.clientAddressHint')}
          value={address}
          onChange={(e) => setAddress(e.target.value)}
          error={
            addrBad
              ? t('routing.ipAddress')
              : dup
                ? t('network.duplicate', { name: address })
                : undefined
          }
        />
        <Input
          label={t('users.secret')}
          hint={t('users.secretHint')}
          type="password"
          autoComplete="new-password"
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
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
