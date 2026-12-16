import { t } from '../../i18n'

/** A community or password stands as one word in snmpd.conf (render.snmpWord). */
export function snmpSecretProblem(v: string, minLen: number): string | null {
  if (v.length < minLen) return t('snmp.tooShort', { n: minLen })
  if (v.length > 64) return t('snmp.tooLong')
  if (v.startsWith('-') || /[\s"'\\#]/.test(v) || /\p{Cc}/u.test(v)) return t('snmp.badChars')
  return null
}
