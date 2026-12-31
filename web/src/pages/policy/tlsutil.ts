import type { ApplianceConfig, PatchOp, TLSInspection } from '../../api/appconfig'

export const TLS_PATH = '/security/tls_inspection'

/** The JSON Patch that sets security.tls_inspection to next (removed when empty). */
export function tlsPatch(config: ApplianceConfig, next: TLSInspection): PatchOp[] {
  const value = Object.fromEntries(
    Object.entries(next).filter(
      ([, v]) => v !== false && v !== undefined && !(Array.isArray(v) && v.length === 0),
    ),
  ) as TLSInspection
  const empty = Object.keys(value).length === 0
  if (!config.security)
    return empty ? [] : [{ op: 'add', path: '/security', value: { tls_inspection: value } }]
  if (empty) return config.security.tls_inspection ? [{ op: 'remove', path: TLS_PATH }] : []
  return [{ op: 'add', path: TLS_PATH, value }]
}
