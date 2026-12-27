import { t } from '../../i18n'

/** A device's type and OS family, as the clients list and the client page show it (ADR-0129). */
export function deviceLabel(type?: string, os?: string, vendor?: string): string {
  const kind = type ? t(`device.type.${type}` as 'device.type.phone') : ''
  return [kind, os, vendor].filter(Boolean).join(' · ')
}
