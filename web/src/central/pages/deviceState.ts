import type { BadgeTone } from '../../design/components'
import { t } from '../../i18n'
import type { Device } from '../api'

/** Devices whose last heartbeat is older than this are shown as offline. */
const OFFLINE_AFTER_MS = 3 * 60_000

export function isOnline(d: Device, now = Date.now()): boolean {
  return !!d.last_seen && now - new Date(d.last_seen).getTime() < OFFLINE_AFTER_MS
}

/** The HA badge of a pair node (ADR-0122), or null standalone. */
export function haBadge(d: Device): { tone: BadgeTone; label: string } | null {
  if (!d.ha) return null
  const role = d.ha.role === 'secondary' ? t('central.ha.secondary') : t('central.ha.primary')
  switch (d.ha.state) {
    case 'active':
      return { tone: 'success', label: t('central.ha.active', { role }) }
    case 'standby':
      return { tone: 'info', label: t('central.ha.standby', { role }) }
    case 'partial':
      return { tone: 'warning', label: t('central.ha.partial', { role }) }
  }
  return { tone: 'danger', label: t('central.ha.unknown', { role }) }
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
