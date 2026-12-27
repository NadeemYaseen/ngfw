import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Alert, Badge, Button, Card, DataTable, Dialog, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { errorMessage } from '../../pages/system/util'
import { api } from '../api'
import type { ConfigRollout, ConfigRolloutDevice, ConfigRolloutDeviceState } from '../api'
import { stagesProblem } from './releaseState'

type Tone = 'neutral' | 'info' | 'success' | 'warning' | 'danger'

const statusTone: Record<ConfigRollout['status'], Tone> = {
  running: 'info',
  paused: 'warning',
  completed: 'success',
  cancelled: 'neutral',
}

const deviceTone: Record<ConfigRolloutDeviceState, Tone> = {
  deployed: 'info',
  applied: 'success',
  failed: 'danger',
  invalid: 'danger',
  superseded: 'neutral',
}

const statusLabel = (s: ConfigRollout['status']) => t(`central.rollouts.status.${s}` as MessageKey)
const deviceLabel = (s: ConfigRolloutDeviceState) =>
  t(`central.configRollouts.device.${s}` as MessageKey)

/**
 * A group's staged configuration rollouts (ADR-0160): the active one with its stage, counts,
 * devices and actions, the earlier ones, and starting a new one.
 */
export function ConfigRolloutsCard({
  groupId,
  writable,
  members,
}: {
  groupId: string
  writable: boolean
  members: number
}) {
  const qc = useQueryClient()
  const key = ['central', 'configRollouts', groupId]
  const list = useQuery({
    queryKey: key,
    queryFn: () => api.configRollouts(groupId),
    refetchInterval: 10_000,
  })
  const active = list.data?.find((r) => r.status === 'running' || r.status === 'paused')
  const detail = useQuery({
    queryKey: [...key, active?.id],
    queryFn: () => api.configRollout(groupId, active?.id ?? ''),
    enabled: !!active,
    refetchInterval: 10_000,
  })
  const [open, setOpen] = useState(false)
  const [error, setError] = useState('')
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: key })
    void qc.invalidateQueries({ queryKey: ['central', 'devices'] })
  }
  const action = useMutation({
    mutationFn: (a: 'pause' | 'resume' | 'cancel') =>
      api.configRolloutAction(groupId, active?.id ?? '', a),
    onSuccess: refresh,
    onError: (e) => setError(errorMessage(e)),
  })
  const deviceColumns: Column<ConfigRolloutDevice>[] = [
    { id: 'name', header: t('central.devices.name'), accessor: (d) => d.name, sortable: true },
    { id: 'stage', header: t('central.configRollouts.stage'), accessor: (d) => d.stage + 1 },
    { id: 'version', header: t('central.configRollouts.version'), accessor: (d) => d.version },
    {
      id: 'state',
      header: t('central.configRollouts.outcome'),
      accessor: (d) => d.state,
      cell: (d) => (
        <span title={d.detail || undefined}>
          <Badge tone={deviceTone[d.state]}>{deviceLabel(d.state)}</Badge>
          {d.detail && <span className="gc-muted"> {d.detail}</span>}
        </span>
      ),
    },
  ]
  const historyColumns: Column<ConfigRollout>[] = [
    { id: 'name', header: t('central.configRollouts.name'), accessor: (r) => r.name },
    {
      id: 'status',
      header: t('central.configRollouts.status'),
      accessor: (r) => r.status,
      cell: (r) => <Badge tone={statusTone[r.status]}>{statusLabel(r.status)}</Badge>,
    },
    { id: 'reason', header: t('central.configRollouts.reason'), accessor: (r) => r.status_reason },
    {
      id: 'created',
      header: t('central.configRollouts.created'),
      accessor: (r) => r.created_at,
      cell: (r) => `${new Date(r.created_at).toLocaleString()} · ${r.created_by}`,
    },
  ]
  const d = detail.data
  return (
    <Card
      title={t('central.configRollouts.title')}
      actions={
        writable && (
          <Button onClick={() => setOpen(true)} disabled={!!active || members === 0}>
            {t('central.configRollouts.start')}
          </Button>
        )
      }
    >
      <p className="gc-muted">{t('central.configRollouts.help')}</p>
      {error && <Alert tone="danger">{error}</Alert>}
      {active && (
        <section aria-label={t('central.configRollouts.active')}>
          <h3>
            {active.name}{' '}
            <Badge tone={statusTone[active.status]}>{statusLabel(active.status)}</Badge>
          </h3>
          <p>
            {t('central.configRollouts.stageOf', {
              n: active.stage + 1,
              of: active.stages.length,
              percent: active.stages[active.stage]?.percent ?? 100,
            })}
            {active.status_reason && ` · ${active.status_reason}`}
          </p>
          {d && (
            <p>
              {t('central.configRollouts.counts', {
                applied: d.summary.applied,
                deployed: d.summary.deployed + d.summary.waiting,
                failed: d.summary.failed + d.summary.invalid,
                total: d.summary.devices,
              })}
            </p>
          )}
          {writable && (
            <div className="gc-actions">
              {active.status === 'running' ? (
                <Button
                  size="sm"
                  onClick={() => action.mutate('pause')}
                  disabled={action.isPending}
                >
                  {t('central.configRollouts.pause')}
                </Button>
              ) : (
                <Button
                  size="sm"
                  onClick={() => action.mutate('resume')}
                  disabled={action.isPending}
                >
                  {t('central.configRollouts.resume')}
                </Button>
              )}
              <Button
                size="sm"
                variant="ghost"
                onClick={() =>
                  window.confirm(t('central.configRollouts.cancelConfirm')) &&
                  action.mutate('cancel')
                }
                disabled={action.isPending}
              >
                {t('central.configRollouts.cancel')}
              </Button>
            </div>
          )}
          {d && d.devices.length > 0 && (
            <DataTable
              columns={deviceColumns}
              rows={d.devices}
              rowKey={(x) => x.device_id}
              caption={t('central.configRollouts.devices')}
            />
          )}
        </section>
      )}
      <DataTable
        columns={historyColumns}
        rows={(list.data ?? []).filter((r) => r.id !== active?.id)}
        rowKey={(r) => r.id}
        loading={list.isLoading}
        caption={t('central.configRollouts.history')}
        emptyMessage={t('central.configRollouts.none')}
      />
      <StartDialog
        open={open}
        groupId={groupId}
        onClose={() => setOpen(false)}
        onStarted={() => {
          setOpen(false)
          refresh()
        }}
      />
    </Card>
  )
}

function StartDialog({
  open,
  groupId,
  onClose,
  onStarted,
}: {
  open: boolean
  groupId: string
  onClose: () => void
  onStarted: () => void
}) {
  const [name, setName] = useState('')
  const [message, setMessage] = useState('')
  const [stages, setStages] = useState([
    { percent: '10', soak: '30' },
    { percent: '100', soak: '0' },
  ])
  const [maxFailures, setMaxFailures] = useState('0')
  const [error, setError] = useState('')
  const num = (v: string) => (v.trim() === '' ? NaN : Number(v))
  const parsed = stages.map((s) => ({ percent: num(s.percent), soak_minutes: num(s.soak) }))
  const problem =
    (!name.trim() && t('central.configRollouts.err.name')) ||
    (!message.trim() && t('central.configRollouts.err.message')) ||
    stagesProblem(parsed) ||
    (!(num(maxFailures) >= 0) && t('central.configRollouts.err.maxFailures')) ||
    ''
  const start = useMutation({
    mutationFn: () =>
      api.createConfigRollout(groupId, {
        name: name.trim(),
        message: message.trim(),
        stages: parsed,
        max_failures: num(maxFailures),
      }),
    onSuccess: onStarted,
    onError: (e) => setError(errorMessage(e)),
  })
  const setStage = (i: number, k: 'percent' | 'soak', v: string) =>
    setStages(stages.map((s, j) => (j === i ? { ...s, [k]: v } : s)))
  return (
    <Dialog
      open={open}
      title={t('central.configRollouts.startTitle')}
      onClose={onClose}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={() => start.mutate()}
            disabled={!!problem || start.isPending}
          >
            {t('central.configRollouts.start')}
          </Button>
        </>
      }
    >
      <Input
        label={t('central.configRollouts.name')}
        value={name}
        maxLength={64}
        onChange={(e) => setName(e.target.value)}
      />
      <Input
        label={t('central.deploy.message')}
        value={message}
        maxLength={512}
        onChange={(e) => setMessage(e.target.value)}
      />
      <fieldset className="gc-fieldset">
        <legend className="gc-field__label">{t('central.rollouts.stages')}</legend>
        {stages.map((s, i) => (
          <div key={i} className="gc-stage-row">
            <Input
              label={t('central.rollouts.stagePercent', { n: i + 1 })}
              type="number"
              min={1}
              max={100}
              value={s.percent}
              onChange={(e) => setStage(i, 'percent', e.target.value)}
            />
            <Input
              label={t('central.rollouts.stageSoak', { n: i + 1 })}
              type="number"
              min={0}
              max={10080}
              value={s.soak}
              onChange={(e) => setStage(i, 'soak', e.target.value)}
            />
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setStages(stages.filter((_, j) => j !== i))}
              disabled={stages.length === 1}
              aria-label={t('central.rollouts.removeStage', { n: i + 1 })}
            >
              {t('central.rollouts.remove')}
            </Button>
          </div>
        ))}
        <Button
          size="sm"
          variant="ghost"
          onClick={() => setStages([...stages, { percent: '100', soak: '0' }])}
          disabled={stages.length >= 10}
        >
          {t('central.rollouts.addStage')}
        </Button>
      </fieldset>
      <Input
        label={t('central.rollouts.maxFailures')}
        hint={t('central.configRollouts.maxFailuresHint')}
        type="number"
        min={0}
        value={maxFailures}
        onChange={(e) => setMaxFailures(e.target.value)}
      />
      {problem && <p className="gc-field__hint">{problem}</p>}
      {error && <Alert tone="danger">{error}</Alert>}
    </Dialog>
  )
}
