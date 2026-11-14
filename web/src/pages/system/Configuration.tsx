import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { config } from '../../api/endpoints'
import { useCandidate, useConfigStatus, useDiff, useSnapshots, useVersions } from '../../api/hooks'
import type { ConfigVersion, Snapshot } from '../../api/types'
import { saveBlob } from '../../api/client'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Button, Card, DataTable, Dialog, Input, Select } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime, ProblemList, UnifiedDiff, VersionBadge } from './util'

const CONFIRM_OPTIONS = [
  { value: '', label: t('config.confirmNone') },
  { value: '2m', label: '2 min' },
  { value: '5m', label: '5 min' },
  { value: '15m', label: '15 min' },
  { value: '1h', label: '1 h' },
]

export function Configuration() {
  const { can } = useAuth()
  const qc = useQueryClient()
  const status = useConfigStatus()
  const versions = useVersions()
  const hasCandidate = status.data?.has_candidate ?? false
  const candidate = useCandidate(hasCandidate)
  const snapshots = useSnapshots()
  const [message, setMessage] = useState('')
  const [confirmTimeout, setConfirmTimeout] = useState('')
  const [notice, setNotice] = useState<{
    tone: 'success' | 'danger' | 'info'
    text: string
  } | null>(null)
  const [diffFrom, setDiffFrom] = useState<number | undefined>()
  const [diffTo, setDiffTo] = useState<number | undefined>()
  const [showDiff, setShowDiff] = useState(false)
  const [snapName, setSnapName] = useState('')
  const [snapNote, setSnapNote] = useState('')
  const [rollbackOf, setRollbackOf] = useState<ConfigVersion | null>(null)

  const invalidate = () => qc.invalidateQueries({ queryKey: ['config'] })
  const fail = (e: unknown) => setNotice({ tone: 'danger', text: errorMessage(e) })

  const validate = useMutation({
    mutationFn: config.validate,
    onSuccess: (r) => {
      setNotice({
        tone: r.valid ? 'success' : 'danger',
        text: r.valid
          ? t('config.valid')
          : t('config.invalid', { n: r.problems.filter((p) => p.severity === 'error').length }),
      })
      void invalidate()
    },
    onError: fail,
  })
  const commit = useMutation({
    mutationFn: () =>
      config.commit({
        message: message || undefined,
        confirm_timeout: confirmTimeout || undefined,
      }),
    onSuccess: (v) => {
      setNotice({ tone: 'success', text: t('config.committed', { n: v.n }) })
      setMessage('')
      void invalidate()
    },
    onError: fail,
  })
  const discard = useMutation({
    mutationFn: config.discardCandidate,
    onSuccess: () => void invalidate(),
    onError: fail,
  })
  const rollback = useMutation({
    mutationFn: (n: number) => config.rollback(n),
    onSuccess: (v) => {
      setNotice({
        tone: 'success',
        text: t('config.rolledBack', { n: v.n, of: v.rollback_of ?? 0 }),
      })
      setRollbackOf(null)
      void invalidate()
    },
    onError: fail,
  })
  const exportCfg = useMutation({
    mutationFn: config.export,
    onSuccess: ({ blob, name }) => saveBlob(blob, name),
    onError: fail,
  })
  const createSnap = useMutation({
    mutationFn: () => config.createSnapshot(snapName.trim(), snapNote || undefined),
    onSuccess: () => {
      setSnapName('')
      setSnapNote('')
      void invalidate()
    },
    onError: fail,
  })
  const deleteSnap = useMutation({
    mutationFn: config.deleteSnapshot,
    onSuccess: () => void invalidate(),
    onError: fail,
  })
  const restoreSnap = useMutation({
    mutationFn: config.restoreSnapshot,
    onSuccess: () => {
      setNotice({ tone: 'info', text: t('config.snapshotRestored') })
      void invalidate()
    },
    onError: fail,
  })

  const diff = useDiff(diffFrom, diffTo, showDiff)
  const canWrite = can('config:write')
  const canCommit = can('config:commit')
  const running = status.data?.running.n

  const versionColumns: Column<ConfigVersion>[] = [
    {
      id: 'n',
      header: t('config.version'),
      accessor: (v) => v.n,
      cell: (v) => (
        <span className="mono">
          v{v.n}
          {v.n === running ? ` · ${t('config.running')}` : ''}
        </span>
      ),
      sortable: true,
      width: 140,
    },
    {
      id: 'created',
      header: t('table.time'),
      accessor: (v) => v.created_at,
      cell: (v) => formatDateTime(v.created_at),
      sortable: true,
    },
    { id: 'kind', header: t('config.kind'), accessor: (v) => v.kind },
    {
      id: 'result',
      header: t('config.result'),
      accessor: (v) => v.result,
      cell: (v) => <VersionBadge v={v} />,
    },
    { id: 'author', header: t('config.author'), accessor: (v) => v.author ?? '' },
    { id: 'message', header: t('config.message'), accessor: (v) => v.message ?? '' },
    {
      id: 'actions',
      header: t('table.action'),
      accessor: () => '',
      cell: (v) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              setDiffFrom(v.n)
              setDiffTo(running)
              setShowDiff(true)
            }}
            disabled={v.n === running}
          >
            {t('config.diffToRunning')}
          </Button>
          {canCommit && v.n !== running && (
            <Button size="sm" variant="secondary" onClick={() => setRollbackOf(v)}>
              {t('config.rollback')}
            </Button>
          )}
        </span>
      ),
    },
  ]
  const snapColumns: Column<Snapshot>[] = [
    { id: 'name', header: t('config.snapshotName'), accessor: (s) => s.name, sortable: true },
    {
      id: 'version',
      header: t('config.version'),
      accessor: (s) => s.version,
      cell: (s) => <span className="mono">v{s.version}</span>,
    },
    {
      id: 'created',
      header: t('table.time'),
      accessor: (s) => s.created_at,
      cell: (s) => formatDateTime(s.created_at),
    },
    { id: 'author', header: t('config.author'), accessor: (s) => s.author ?? '' },
    { id: 'note', header: t('config.note'), accessor: (s) => s.note ?? '' },
    {
      id: 'actions',
      header: t('table.action'),
      accessor: () => '',
      cell: (s) =>
        canWrite && (
          <span className="gc-toolbar" style={{ marginBottom: 0 }}>
            <Button size="sm" onClick={() => restoreSnap.mutate(s.name)}>
              {t('config.loadAsCandidate')}
            </Button>
            <Button size="sm" variant="danger" onClick={() => deleteSnap.mutate(s.name)}>
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]

  return (
    <div className="gc-stack">
      {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
      <Card
        title={t('config.candidateTitle')}
        subtitle={
          hasCandidate
            ? t('config.candidateSub', { base: candidate.data?.base ?? '' })
            : t('config.noCandidate')
        }
        actions={
          <span className="gc-toolbar" style={{ marginBottom: 0 }}>
            <Button size="sm" variant="ghost" onClick={() => exportCfg.mutate()}>
              {t('config.export')}
            </Button>
            {hasCandidate && (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => {
                  setDiffFrom(running)
                  setDiffTo(0)
                  setShowDiff(true)
                }}
              >
                {t('config.diffCandidate')}
              </Button>
            )}
          </span>
        }
      >
        {hasCandidate && candidate.data && (
          <div className="gc-stack">
            <ProblemList problems={candidate.data.problems} />
            {candidate.data.problems.length === 0 && (
              <p className="gc-note">{t('config.noProblems')}</p>
            )}
            {canCommit && (
              <div className="gc-form__row">
                <Input
                  label={t('config.message')}
                  value={message}
                  maxLength={500}
                  onChange={(e) => setMessage(e.target.value)}
                />
                <Select
                  label={t('config.confirmTimeout')}
                  options={CONFIRM_OPTIONS}
                  value={confirmTimeout}
                  onChange={(e) => setConfirmTimeout(e.target.value)}
                  hint={t('config.confirmHint')}
                />
              </div>
            )}
            <div className="gc-form__actions">
              {canWrite && (
                <Button variant="ghost" onClick={() => discard.mutate()}>
                  {t('config.discard')}
                </Button>
              )}
              {canWrite && (
                <Button onClick={() => validate.mutate()} disabled={validate.isPending}>
                  {t('config.validate')}
                </Button>
              )}
              {canCommit && (
                <Button
                  variant="primary"
                  onClick={() => commit.mutate()}
                  disabled={commit.isPending || !!status.data?.pending}
                >
                  {t('config.commit')}
                </Button>
              )}
            </div>
          </div>
        )}
        {!hasCandidate && <p className="gc-note">{t('config.candidateHelp')}</p>}
      </Card>

      <Card title={t('config.versions')} subtitle={t('config.versionsSub')}>
        {versions.isError && <Alert tone="danger">{errorMessage(versions.error)}</Alert>}
        <DataTable
          columns={versionColumns}
          rows={versions.data?.versions ?? []}
          rowKey={(v) => String(v.n)}
          caption={t('config.versions')}
          loading={versions.isLoading}
          initialSort={{ column: 'n', dir: 'desc' }}
        />
      </Card>

      <Card title={t('config.snapshots')} subtitle={t('config.snapshotsSub')}>
        {canWrite && (
          <div className="gc-form__row" style={{ marginBottom: 'var(--space-4)' }}>
            <Input
              label={t('config.snapshotName')}
              value={snapName}
              onChange={(e) => setSnapName(e.target.value)}
              pattern="[A-Za-z0-9][A-Za-z0-9._-]{0,63}"
            />
            <Input
              label={t('config.note')}
              value={snapNote}
              onChange={(e) => setSnapNote(e.target.value)}
              maxLength={500}
            />
            <div className="gc-form__actions" style={{ alignItems: 'end' }}>
              <Button
                onClick={() => createSnap.mutate()}
                disabled={!snapName.trim() || createSnap.isPending}
              >
                {t('config.snapshotRunning', { n: running ?? '' })}
              </Button>
            </div>
          </div>
        )}
        <DataTable
          columns={snapColumns}
          rows={snapshots.data?.snapshots ?? []}
          rowKey={(s) => s.name}
          caption={t('config.snapshots')}
          loading={snapshots.isLoading}
          emptyMessage={t('config.noSnapshots')}
        />
      </Card>

      <Dialog
        open={showDiff}
        onClose={() => setShowDiff(false)}
        title={t('config.diffTitle', {
          from: diffFrom ?? '',
          to: diffTo ? `v${diffTo}` : t('config.candidate'),
        })}
        closeLabel={t('common.close')}
      >
        {diff.isLoading && <p>{t('common.loading')}</p>}
        {diff.isError && <Alert tone="danger">{errorMessage(diff.error)}</Alert>}
        {diff.data && <UnifiedDiff text={diff.data.unified} />}
      </Dialog>

      <Dialog
        open={rollbackOf !== null}
        onClose={() => setRollbackOf(null)}
        title={t('config.rollbackTitle', { n: rollbackOf?.n ?? '' })}
        closeLabel={t('common.close')}
        actions={
          <>
            <Button variant="ghost" onClick={() => setRollbackOf(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="danger"
              onClick={() => rollbackOf && rollback.mutate(rollbackOf.n)}
              disabled={rollback.isPending}
            >
              {t('config.rollback')}
            </Button>
          </>
        }
      >
        <p>{t('config.rollbackBody', { n: rollbackOf?.n ?? '' })}</p>
      </Dialog>
    </div>
  )
}
