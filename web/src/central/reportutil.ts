import { t } from '../i18n'
import type { MessageKey } from '../i18n'
import type { Group, ReportTemplateInput } from './api'

/** Fleet report sections, in report order (reports.FleetSections). */
export const FLEET_SECTIONS = [
  'appliances',
  'bandwidth',
  'clients',
  'users',
  'applications',
  'categories',
  'sites',
  'blocked',
  'threats',
  'vpn_users',
] as const
export const NAME_RE = /^[a-zA-Z0-9_-]{1,32}$/

export const split = (s: string) =>
  s
    .split(/[\s,;]+/)
    .map((x) => x.trim())
    .filter(Boolean)

export const sectionLabel = (s: string) =>
  s === 'appliances'
    ? t('central.reports.section.appliances')
    : t(`reports.section.${s}` as MessageKey)

export function clientError(s: string): boolean {
  const v4 = /^(\d{1,3})(\.\d{1,3}){3}(\/\d{1,2})?$/
  const v6 = /^[0-9a-fA-F:]+(\/\d{1,3})?$/
  return !(v4.test(s) || (s.includes(':') && v6.test(s)))
}

/** The browser's time zone, the default for a new report. */
export function localZone(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'
  } catch {
    return 'UTC'
  }
}

/** What a report covers, in words. */
export function describeScope(r: ReportTemplateInput, groups: Group[]): string {
  const where = r.group_id
    ? t('central.reports.inGroup', {
        name: groups.find((g) => g.id === r.group_id)?.name ?? r.group_id,
      })
    : t('central.reports.wholeFleet')
  return r.device_ids.length
    ? t('central.reports.someDevices', { n: r.device_ids.length, where })
    : where
}

export function describeContent(r: ReportTemplateInput): string {
  const parts = [
    r.sections.length ? r.sections.map(sectionLabel).join(', ') : t('reports.allSections'),
  ]
  if (r.clients.length) parts.push(t('reports.forClients', { list: r.clients.join(', ') }))
  if (r.users.length) parts.push(t('reports.forUsers', { list: r.users.join(', ') }))
  if (r.zones.length) parts.push(t('reports.forZones', { list: r.zones.join(', ') }))
  return parts.join(' · ')
}
