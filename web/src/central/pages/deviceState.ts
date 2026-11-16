import type { BadgeTone } from '../../design/components'
import { t } from '../../i18n'
import type { Device } from '../api'

/** Devices whose last heartbeat is older than this are shown as offline. */
const OFFLINE_AFTER_MS = 3 * 60_000

export function isOnline(d: Device, now = Date.now()): boolean {
  return !!d.last_seen && now - new Date(d.last_seen).getTime() < OFFLINE_AFTER_MS
}

export function configBadge(d: Device): { tone: BadgeTone; label: string } {
  if (d.config.drift) return { tone: 'warning', label: t('central.config.drift') }
  switch (d.config.status) {
    case 'applied':
      return {
        tone: 'success',
        label: t('central.config.applied', { n: d.config.applied_version }),
      }
    case 'pending':
      return { tone: 'info', label: t('central.config.pending', { n: d.config.desired_version }) }
    case 'failed':
      return { tone: 'danger', label: t('central.config.failed', { n: d.config.desired_version }) }
    default:
      return { tone: 'neutral', label: t('central.config.unmanaged') }
  }
}
