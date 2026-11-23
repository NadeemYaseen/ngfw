import type { BadgeTone } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import type { RolloutStage, RolloutStatus } from '../api'

export const rolloutTone = (s: RolloutStatus): BadgeTone =>
  s === 'running' ? 'info' : s === 'paused' ? 'warning' : s === 'completed' ? 'success' : 'neutral'

export const rolloutLabel = (s: RolloutStatus) => t(`central.rollouts.status.${s}` as MessageKey)

/** Device states reported to Central (pkg/enroll UpdateStatus) plus "pending" (not reported). */
export const deviceTone = (s: string): BadgeTone =>
  s === 'installed'
    ? 'success'
    : s === 'failed'
      ? 'danger'
      : s === 'rejected'
        ? 'warning'
        : s === 'pending'
          ? 'neutral'
          : 'info'

export const deviceStateLabel = (s: string) =>
  ['downloading', 'installing', 'installed', 'failed', 'rejected', 'pending'].includes(s)
    ? t(`central.rollouts.device.${s}` as MessageKey)
    : s

export const WEEKDAYS = [0, 1, 2, 3, 4, 5, 6]
export const weekdayLabel = (d: number) => t(`central.rollouts.day.${d}` as MessageKey)

/** Mirrors release.ValidateRollout: 1-10 stages, strictly increasing to 100, soak 0-10080. */
export function stagesProblem(stages: RolloutStage[]): string | null {
  if (stages.length === 0 || stages.length > 10) return t('central.rollouts.err.stageCount')
  let prev = 0
  for (const [i, s] of stages.entries()) {
    if (!Number.isInteger(s.percent) || s.percent <= prev || s.percent > 100)
      return t('central.rollouts.err.increasing', { n: i + 1 })
    if (!Number.isInteger(s.soak_minutes) || s.soak_minutes < 0 || s.soak_minutes > 10080)
      return t('central.rollouts.err.soak', { n: i + 1 })
    prev = s.percent
  }
  return prev === 100 ? null : t('central.rollouts.err.last')
}

/** Soak time in a compact form: 90 → "1 h 30 min". */
export function formatMinutes(m: number): string {
  if (m === 0) return '0'
  const d = Math.floor(m / 1440)
  const h = Math.floor((m % 1440) / 60)
  const min = m % 60
  return [d && `${d} d`, h && `${h} h`, min && `${min} min`].filter(Boolean).join(' ')
}
