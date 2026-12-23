import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { system } from '../../api/endpoints'
import type { OSSlot } from '../../api/types'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Badge, Button, Card, DataTable, Dialog } from '../../design/components'
import type { BadgeTone, Column } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { errorMessage, formatDateTime } from './util'

const known = (prefix: string, v: string | undefined, values: string[]) =>
  v && values.includes(v) ? t(`${prefix}.${v}` as MessageKey) : (v ?? '—')

const healthTone = (h?: string): BadgeTone =>
  h === 'good' ? 'success' : h === 'bad' ? 'danger' : 'neutral'

const slotColumns: Column<OSSlot>[] = [
  { id: 'slot', header: t('os.slot'), accessor: (s) => s.bootname },
  {
    id: 'state',
    header: t('os.state'),
    accessor: (s) => s.state,
    cell: (s) => (
      <Badge tone={s.state === 'booted' ? 'info' : 'neutral'}>
        {known('os.state', s.state, ['booted', 'active', 'inactive'])}
      </Badge>
    ),
  },
  {
    id: 'health',
    header: t('os.health'),
    accessor: (s) => s.boot_status ?? '',
    cell: (s) => (
      <Badge tone={healthTone(s.boot_status)}>
        {known('os.health', s.boot_status, ['good', 'bad'])}
      </Badge>
    ),
  },
  {
    id: 'version',
    header: t('os.version'),
    accessor: (s) => s.version ?? '',
    cell: (s) =>
      s.version ? (
        <span className="mono">{s.version}</span>
      ) : (
        <span className="gc-note">{t('os.fromImage')}</span>
      ),
  },
  {
    id: 'installed',
    header: t('os.installedAt'),
    accessor: (s) => s.installed_at ?? '',
    cell: (s) => (s.installed_at ? formatDateTime(s.installed_at) : '—'),
  },
]

/**
 * GencoreOS A/B slots and local updates (ADR-0081): an administrator uploads a signed bundle,
 * RAUC writes it into the standby slot, and a reboot starts it. Nothing is shown on the software
 * edition (Gencore NGFW on the customer's own Debian).
 */
export function OsUpdate() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const [file, setFile] = useState<File | null>(null)
  const [confirm, setConfirm] = useState(false)
  const [rebooting, setRebooting] = useState(false)
  const q = useQuery({
    queryKey: ['system', 'os'],
    queryFn: system.os,
    refetchInterval: (query) => (query.state.data?.installing ? 3_000 : 30_000),
  })
  const install = useMutation({
    mutationFn: (f: File) => system.osInstall(f),
    onSuccess: () => {
      setFile(null)
      void qc.invalidateQueries({ queryKey: ['system', 'os'] })
    },
  })
  const reboot = useMutation({
    mutationFn: system.osReboot,
    onSuccess: () => {
      setConfirm(false)
      setRebooting(true)
    },
    onError: () => setConfirm(false),
  })
  const st = q.data
  if (!st?.available) return null
  const admin = can('system:reset')
  const last = st.last_update

  return (
    <Card title={t('os.title')} subtitle={t('os.subtitle')}>
      <div className="gc-stack">
        {last?.rolled_back && (
          <Alert tone="danger">
            {t('os.rolledBack', { version: last.version, slot: last.booted })}
          </Alert>
        )}
        {last && !last.rolled_back && (
          <Alert tone="success">
            {t('os.updated', { version: last.version, slot: last.booted })}
          </Alert>
        )}
        {st.error && <Alert tone="danger">{st.error}</Alert>}
        {install.isError && <Alert tone="danger">{errorMessage(install.error)}</Alert>}
        {reboot.isError && <Alert tone="danger">{errorMessage(reboot.error)}</Alert>}
        {install.isPending && <Alert tone="info">{t('os.uploading')}</Alert>}
        {st.installing && (
          <Alert tone="info">{t('os.installing', { version: st.version ?? '' })}</Alert>
        )}
        {rebooting && <Alert tone="info">{t('os.rebooting')}</Alert>}
        {st.reboot_pending && !rebooting && (
          <Alert tone="warning">
            {t('os.installed', { version: st.version ?? '' })}{' '}
            {admin && (
              <Button size="sm" variant="primary" onClick={() => setConfirm(true)}>
                {t('os.rebootNow')}
              </Button>
            )}
          </Alert>
        )}
        <dl className="gc-kv">
          <dt>{t('os.running')}</dt>
          <dd>{st.booted ?? '—'}</dd>
          <dt>{t('os.next')}</dt>
          <dd>{st.primary ?? st.booted ?? '—'}</dd>
        </dl>
        <DataTable
          columns={slotColumns}
          rows={st.slots ?? []}
          rowKey={(s) => s.name}
          caption={t('os.title')}
        />
        {admin && (
          <form
            className="gc-stack"
            onSubmit={(e) => {
              e.preventDefault()
              if (file) install.mutate(file)
            }}
          >
            <h3>{t('os.upload')}</h3>
            <p className="gc-note">{t('os.uploadHelp')}</p>
            <label>
              {t('os.file')}{' '}
              <input
                type="file"
                accept=".raucb"
                aria-label={t('os.file')}
                onChange={(e) => setFile(e.target.files?.[0] ?? null)}
              />
            </label>
            <div>
              <Button
                type="submit"
                variant="primary"
                disabled={!file || install.isPending || st.installing || st.reboot_pending}
              >
                {t('os.install')}
              </Button>
            </div>
          </form>
        )}
      </div>
      <Dialog
        open={confirm}
        title={t('os.rebootTitle')}
        onClose={() => setConfirm(false)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setConfirm(false)}>
              {t('common.cancel')}
            </Button>
            <Button variant="danger" onClick={() => reboot.mutate()} disabled={reboot.isPending}>
              {t('os.rebootNow')}
            </Button>
          </>
        }
      >
        <p>{t('os.rebootHelp')}</p>
      </Dialog>
    </Card>
  )
}
