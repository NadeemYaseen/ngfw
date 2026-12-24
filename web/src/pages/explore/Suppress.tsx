import { useState } from 'react'
import { splitList } from '../../api/appconfig'
import type { Suppression } from '../../api/appconfig'
import { useWorkingConfig } from '../../api/hooks'
import { Alert, Button, Dialog, Input, Select } from '../../design/components'
import { t } from '../../i18n'
import { useSave } from '../network/shared'

const NET_RE = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]*)(\/\d{1,3})?$/

/** Suppresses an IDS signature everywhere or for some hosts (UI-07 rule tuning, ADR-0105): a
 *  security.suppressions entry in the candidate. */
export function SuppressDialog({
  sid,
  gid,
  signature,
  source,
  destination,
  onClose,
}: {
  sid: number
  gid: number
  signature: string
  /** The alert's (or the busiest) source and destination, offered as the addresses. */
  source?: string
  destination?: string
  onClose: () => void
}) {
  const working = useWorkingConfig()
  const [track, setTrack] = useState<'' | 'by_src' | 'by_dst' | 'by_either'>(source ? 'by_src' : '')
  const [ips, setIps] = useState(source ?? '')
  const [note, setNote] = useState('')
  const { save, busy, error } = useSave(onClose)
  const list = splitList(ips)
  const ipsOk = track === '' || (list.length > 0 && list.every((a) => NET_RE.test(a)))
  const security = working.data?.config.security
  const submit = () => {
    const entry: Suppression = { sid, ...(gid > 1 ? { gid } : {}) }
    if (track) Object.assign(entry, { track, ips: list })
    if (note.trim()) entry.note = note.trim()
    save([
      !security
        ? { op: 'add', path: '/security', value: { suppressions: [entry] } }
        : security.suppressions
          ? { op: 'add', path: '/security/suppressions/-', value: entry }
          : { op: 'add', path: '/security/suppressions', value: [entry] },
    ])
  }
  const pick = (v: string) => {
    setTrack(v as typeof track)
    if (v === 'by_dst' && destination) setIps(destination)
    else if ((v === 'by_src' || v === 'by_either') && source) setIps(source)
  }
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('tune.title', { sid: String(sid) })}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" onClick={submit} disabled={busy || !ipsOk || !working.data}>
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        <p>{signature}</p>
        {error && <Alert tone="danger">{error}</Alert>}
        <Select
          label={t('tune.scope')}
          value={track}
          onChange={(e) => pick(e.target.value)}
          options={[
            { value: '', label: t('tune.everywhere') },
            { value: 'by_src', label: t('tune.bySrc') },
            { value: 'by_dst', label: t('tune.byDst') },
            { value: 'by_either', label: t('tune.byEither') },
          ]}
        />
        {track && (
          <Input
            label={t('tune.addresses')}
            value={ips}
            onChange={(e) => setIps(e.target.value)}
            placeholder="10.20.10.5, 10.20.30.0/24"
            error={ipsOk ? undefined : t('tune.addressesBad')}
          />
        )}
        <Input
          label={t('tune.note')}
          value={note}
          maxLength={200}
          onChange={(e) => setNote(e.target.value)}
          placeholder={t('tune.notePlaceholder')}
        />
        <p className="gc-note">{t('tune.hint')}</p>
      </div>
    </Dialog>
  )
}
