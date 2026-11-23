import { Alert } from '../../design/components'
import { t } from '../../i18n'
import { formatDateTime } from '../../pages/system/util'
import type { LocalOverride } from '../api'

/** The appliance refuses Central changes (ADR-0023); deploys and updates wait until it ends. */
export function OverrideNotice({ o }: { o: LocalOverride }) {
  return (
    <Alert tone="warning" title={t('central.override.title')}>
      {t('central.override.since', { since: formatDateTime(o.since), by: o.by })}
      {o.reason && <> {t('central.override.reason', { reason: o.reason })}</>}{' '}
      {t('central.override.help')}
    </Alert>
  )
}
