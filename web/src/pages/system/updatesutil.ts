import { t } from '../../i18n'

/** updateServerError mirrors the agent's check (ADR-0085): HTTPS, or HTTP to a private address. */
export function updateServerError(raw: string): string | undefined {
  let u: URL
  try {
    u = new URL(raw)
  } catch {
    return t('updates.server.invalid')
  }
  if (u.username || u.password || u.search || u.hash) return t('updates.server.noExtras')
  if (u.protocol === 'https:') return undefined
  if (u.protocol === 'http:' && isPrivateHost(u.hostname)) return undefined
  return t('updates.server.https')
}

function isPrivateHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase()
  const v4 = /^(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(h)
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])]
    return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168)
  }
  return h === '::1' || /^f[cd][0-9a-f]{2}:/.test(h)
}
