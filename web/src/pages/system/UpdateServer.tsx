import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { compact } from '../../api/appconfig'
import type { UpdateServer as UpdateServerConfig } from '../../api/appconfig'
import { system } from '../../api/endpoints'
import { useWorkingConfig } from '../../api/hooks'
import type { AvailableUpdate, MirrorStatus } from '../../api/types'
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
import { formatBytes, t } from '../../i18n'
import { useCanEdit, useSave } from '../network/shared'
import { updateServerError } from './updatesutil'
import { errorMessage, formatDateTime } from './util'

/**
 * The update server of an appliance Central does not manage (ADR-0085): its setting, the last
 * check, and the updates it offers. Data updates install by themselves; GencoreOS releases wait
 * for an administrator.
 */
export function UpdateServer({ mirror }: { mirror: MirrorStatus }) {
  const { can } = useAuth()
  const canEdit = useCanEdit()
  const qc = useQueryClient()
  const [editing, setEditing] = useState(false)
  const [installing, setInstalling] = useState<AvailableUpdate | null>(null)
  const refresh = () => qc.invalidateQueries({ queryKey: ['system', 'updates'] })
  const check = useMutation({ mutationFn: system.checkUpdates, onSettled: refresh })
  const install = useMutation({
    mutationFn: (target: string) => system.installUpdate(target),
    onSuccess: () => setInstalling(null),
    onSettled: refresh,
  })
  const admin = can('system:reset')

  const columns: Column<AvailableUpdate>[] = [
    { id: 'class', header: t('updates.class'), accessor: (a) => a.class },
    {
      id: 'version',
      header: t('updates.version'),
      accessor: (a) => a.version,
      cell: (a) => <span className="mono">{a.version}</span>,
    },
    {
      id: 'size',
      header: t('updates.size'),
      accessor: (a) => a.length,
      cell: (a) => formatBytes(a.length),
    },
    {
      id: 'action',
      header: t('table.action'),
      accessor: () => '',
      cell: (a) =>
        a.auto ? (
          <Badge tone="info">{t('updates.server.auto')}</Badge>
        ) : (
          admin && (
            <Button
              size="sm"
              variant="primary"
              aria-label={t('updates.server.installNamed', { name: `${a.class} ${a.version}` })}
              onClick={() => setInstalling(a)}
            >
              {t('updates.server.install')}
            </Button>
          )
        ),
    },
  ]

  return (
    <Card
      title={t('updates.server.title')}
      subtitle={t('updates.server.subtitle')}
      actions={
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          {canEdit && (
            <Button size="sm" onClick={() => setEditing(true)}>
              {t('network.edit')}
            </Button>
          )}
          {admin && mirror.server && (
            <Button
              size="sm"
              variant="primary"
              onClick={() => check.mutate()}
              disabled={check.isPending}
            >
              {check.isPending ? t('updates.server.checking') : t('updates.server.checkNow')}
            </Button>
          )}
        </span>
      }
    >
      {check.isError && <Alert tone="danger">{errorMessage(check.error)}</Alert>}
      {install.isError && <Alert tone="danger">{errorMessage(install.error)}</Alert>}
      {mirror.error && <Alert tone="warning">{mirror.error}</Alert>}
      <dl className="gc-kv">
        <dt>{t('updates.server.server')}</dt>
        <dd className="mono">{mirror.server || t('updates.server.none')}</dd>
        <dt>{t('updates.server.channel')}</dt>
        <dd>{mirror.channel}</dd>
        <dt>{t('updates.server.checkedAt')}</dt>
        <dd>{mirror.checked_at ? formatDateTime(mirror.checked_at) : '—'}</dd>
      </dl>
      {mirror.server && (
        <DataTable
          columns={columns}
          rows={mirror.available ?? []}
          rowKey={(a) => a.target}
          caption={t('updates.server.available')}
          emptyMessage={
            mirror.checked_at ? t('updates.server.upToDate') : t('updates.server.notChecked')
          }
        />
      )}
      <p className="gc-note">{t('updates.server.note')}</p>
      {editing && <ServerDialog onClose={() => setEditing(false)} />}
      <Dialog
        open={!!installing}
        title={t('updates.server.installTitle', { version: installing?.version ?? '' })}
        onClose={() => setInstalling(null)}
        closeLabel={t('common.close')}
        actions={
          <>
            <Button variant="ghost" onClick={() => setInstalling(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              disabled={install.isPending}
              onClick={() => installing && install.mutate(installing.target)}
            >
              {t('updates.server.install')}
            </Button>
          </>
        }
      >
        <p>
          {installing?.reboot ? t('updates.server.installReboot') : t('updates.server.installHelp')}
        </p>
      </Dialog>
    </Card>
  )
}

function ServerDialog({ onClose }: { onClose: () => void }) {
  const working = useWorkingConfig()
  const cur = working.data?.config.system.updates
  const [server, setServer] = useState(cur?.server ?? '')
  const [channel, setChannel] = useState<'stable' | 'beta'>(
    cur?.channel === 'beta' ? 'beta' : 'stable',
  )
  const { save, busy, error } = useSave(onClose)
  const err = server.trim() ? updateServerError(server.trim()) : undefined

  const submit = () => {
    const value: UpdateServerConfig = compact({
      server: server.trim() || undefined,
      channel: channel === 'stable' ? undefined : channel,
    })
    if (Object.keys(value).length > 0) save([{ op: 'add', path: '/system/updates', value }])
    else if (cur) save([{ op: 'remove', path: '/system/updates' }])
    else onClose()
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={t('updates.server.title')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || !!err}>
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <Input
          label={t('updates.server.server')}
          hint={t('updates.server.serverHint')}
          value={server}
          onChange={(e) => setServer(e.target.value)}
          placeholder="https://updates.example.com/gencore"
          error={err}
        />
        <Select
          label={t('updates.server.channel')}
          value={channel}
          onChange={(e) => setChannel(e.target.value as 'stable' | 'beta')}
          options={[
            { value: 'stable', label: t('updates.server.stable') },
            { value: 'beta', label: t('updates.server.beta') },
          ]}
        />
      </div>
    </Dialog>
  )
}
