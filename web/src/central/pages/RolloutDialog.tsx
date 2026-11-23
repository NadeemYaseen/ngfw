import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Alert, Button, Checkbox, CheckList, Dialog, Input, Select } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from '../../pages/system/util'
import { api } from '../api'
import type { Rollout, RolloutInput, RolloutStage } from '../api'
import { stagesProblem, WEEKDAYS, weekdayLabel } from './releaseState'

const DEFAULT_STAGES: RolloutStage[] = [
  { percent: 10, soak_minutes: 60 },
  { percent: 50, soak_minutes: 240 },
  { percent: 100, soak_minutes: 0 },
]

function localZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
  } catch {
    return 'UTC'
  }
}

const num = (v: string) => (v.trim() === '' ? NaN : Number(v))

/** Starts a staged rollout of a published target (admin; ADR-0022). */
export function RolloutDialog({
  initialTarget,
  onClose,
  onCreated,
}: {
  initialTarget?: string
  onClose: () => void
  onCreated: (r: Rollout) => void
}) {
  const targets = useQuery({
    queryKey: ['central', 'release-targets'],
    queryFn: api.releaseTargets,
  })
  const groups = useQuery({ queryKey: ['central', 'groups'], queryFn: api.groups })
  const [name, setName] = useState('')
  const [target, setTarget] = useState(initialTarget ?? '')
  const [group, setGroup] = useState('')
  const [stages, setStages] = useState(
    DEFAULT_STAGES.map((s) => ({ percent: String(s.percent), soak: String(s.soak_minutes) })),
  )
  const [maxFailures, setMaxFailures] = useState('0')
  const [maxPercent, setMaxPercent] = useState('0')
  const [windowOn, setWindowOn] = useState(false)
  const [days, setDays] = useState<string[]>(['1', '2', '3', '4', '5'])
  const [start, setStart] = useState('02:00')
  const [duration, setDuration] = useState('120')
  const [zone, setZone] = useState(localZone)
  const [downgrade, setDowngrade] = useState(false)
  const [reboot, setReboot] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const available = (targets.data ?? []).filter((x) => x.available)
  const parsed = stages.map((s) => ({ percent: num(s.percent), soak_minutes: num(s.soak) }))
  const problem =
    stagesProblem(parsed) ??
    (windowOn && days.length === 0 ? t('central.rollouts.err.days') : null) ??
    (windowOn && !(num(duration) >= 15 && num(duration) <= 1440)
      ? t('central.rollouts.err.duration')
      : null) ??
    (windowOn && !zone.trim() ? t('central.rollouts.err.zone') : null) ??
    (!(num(maxFailures) >= 0) || !(num(maxPercent) >= 0 && num(maxPercent) <= 100)
      ? t('central.rollouts.err.failures')
      : null)
  const selected = available.find((x) => x.path === target)

  const create = useMutation({
    mutationFn: () => {
      const body: RolloutInput = {
        name: name.trim(),
        target,
        stages: parsed,
        max_failures: num(maxFailures),
        max_failure_percent: num(maxPercent),
        allow_downgrade: downgrade || undefined,
        reboot,
      }
      if (group) body.group_id = group
      if (windowOn)
        body.maintenance_window = {
          days: days.map(Number).sort((a, b) => a - b),
          start,
          duration_minutes: num(duration),
          time_zone: zone.trim(),
        }
      return api.createRollout(body)
    },
    onSuccess: onCreated,
    onError: (e) => setError(errorMessage(e)),
  })
  const setStage = (i: number, key: 'percent' | 'soak', v: string) =>
    setStages(stages.map((s, j) => (j === i ? { ...s, [key]: v } : s)))

  return (
    <Dialog
      open
      title={t('central.rollouts.new')}
      onClose={onClose}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={() => create.mutate()}
            disabled={create.isPending || !name.trim() || !target || !!problem}
          >
            {t('central.rollouts.start')}
          </Button>
        </>
      }
    >
      {error && <Alert tone="danger">{error}</Alert>}
      <Input
        label={t('central.rollouts.name')}
        value={name}
        onChange={(e) => setName(e.target.value)}
        maxLength={64}
        required
      />
      <Select
        label={t('central.rollouts.target')}
        value={target}
        onChange={(e) => setTarget(e.target.value)}
        placeholder={t('central.rollouts.pickTarget')}
        hint={
          selected
            ? t('central.rollouts.targetHint', {
                class: selected.custom.class,
                version: selected.custom.version,
                channel: selected.custom.channel,
              })
            : available.length === 0 && !targets.isLoading
              ? t('central.rollouts.noTargets')
              : undefined
        }
        options={available.map((x) => ({ value: x.path, label: x.path }))}
      />
      <Select
        label={t('central.rollouts.scope')}
        value={group}
        onChange={(e) => setGroup(e.target.value)}
        options={[
          { value: '', label: t('central.rollouts.allDevices') },
          ...(groups.data ?? []).map((g) => ({ value: g.id, label: g.name })),
        ]}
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
        hint={t('central.rollouts.maxFailuresHint')}
        type="number"
        min={0}
        value={maxFailures}
        onChange={(e) => setMaxFailures(e.target.value)}
      />
      <Input
        label={t('central.rollouts.maxFailurePercent')}
        hint={t('central.rollouts.maxFailurePercentHint')}
        type="number"
        min={0}
        max={100}
        value={maxPercent}
        onChange={(e) => setMaxPercent(e.target.value)}
      />
      <Checkbox
        label={t('central.rollouts.window')}
        hint={t('central.rollouts.windowHint')}
        checked={windowOn}
        onChange={(e) => setWindowOn(e.target.checked)}
      />
      {windowOn && (
        <>
          <CheckList
            label={t('central.rollouts.days')}
            options={WEEKDAYS.map((d) => ({ value: String(d), label: weekdayLabel(d) }))}
            value={days}
            onChange={setDays}
          />
          <Input
            label={t('central.rollouts.windowStart')}
            type="time"
            value={start}
            onChange={(e) => setStart(e.target.value)}
          />
          <Input
            label={t('central.rollouts.windowDuration')}
            type="number"
            min={15}
            max={1440}
            value={duration}
            onChange={(e) => setDuration(e.target.value)}
          />
          <Input
            label={t('central.rollouts.timeZone')}
            hint={t('central.rollouts.timeZoneHint')}
            value={zone}
            onChange={(e) => setZone(e.target.value)}
          />
        </>
      )}
      <Checkbox
        label={t('central.rollouts.reboot')}
        checked={reboot}
        onChange={(e) => setReboot(e.target.checked)}
      />
      <Checkbox
        label={t('central.rollouts.downgrade')}
        hint={t('central.rollouts.downgradeHint')}
        checked={downgrade}
        onChange={(e) => setDowngrade(e.target.checked)}
      />
      {problem && (
        <p className="gc-field__error" role="status">
          {problem}
        </p>
      )}
    </Dialog>
  )
}
