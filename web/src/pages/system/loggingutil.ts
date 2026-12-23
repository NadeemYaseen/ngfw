import { t } from '../../i18n'

/**
 * Checks a syslog destination as the agent does (net.SplitHostPort): host:port, with an IPv6
 * address in brackets. Returns the message to show, or undefined when it is well formed.
 */
export function syslogAddressError(address: string): string | undefined {
  const a = address.trim()
  const m = /^\[([0-9a-fA-F:.]+)\]:(\d+)$/.exec(a) ?? /^([^\s:[\]]+):(\d+)$/.exec(a)
  if (!m) return t('logging.addressFormat')
  const port = Number(m[2])
  if (port < 1 || port > 65535) return t('logging.portRange')
  return undefined
}
