import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import type { ApplianceConfig } from '../../api/appconfig'
import { analytics } from '../../api/endpoints'
import type { RetentionDataset, RetentionStatus } from '../../api/types'
import { useWorkingConfig } from '../../api/hooks'
import { Alert, Button, Card, DataTable, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { formatBytes, formatTime, t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { CandidateBanner, useCanEdit, useSave } from '../network/shared'

/** telemetry.retention (TEL-15, ADR-0110): days per data set; absent = as installed. */
type RetentionConfig = Partial<Record<`${string}_days`, number>>

const MAX_RETENTION_DAYS = 730
/** Free space kept back when a change is estimated (ClickHouse merges need room). */
const HEADROOM = 0.8

/** What IPDR answers from: kept at least ipdr_days (ADR-0183 §6). */
const IPDR_DATASETS = ['nat', 'sessions', 'logins']

const configKey = (id: string) => `${id}_days` as const

/** The disk a set of days needs, from each data set's average bytes per day held. */
function estimate(ds: RetentionDataset, days: number): { bytes: number; known: boolean } {
  if (!ds.bytes_per_day) return { bytes: ds.bytes, known: false }
  return { bytes: ds.bytes_per_day * days, known: true }
}

/** System › Data retention: how long each data set is kept, and the disk that takes. */
export function Retention() {
  const working = useWorkingConfig()
  const status = useQuery({ queryKey: ['analytics', 'retention'], queryFn: analytics.retention })
  if (!working.data) return null
  const cfg = working.data.config as ApplianceConfig & {
    telemetry?: { retention?: RetentionConfig }
  }
  const r = cfg.telemetry?.retention ?? {}
  return (
    <div className="gc-stack">
      <CandidateBanner working={working.data} />
      {status.error && <Alert tone="warning">{t('retention.unavailable')}</Alert>}
      {status.data && <RetentionForm key={JSON.stringify(r)} initial={r} status={status.data} />}
    </div>
  )
}

interface Row extends RetentionDataset {
  input: string
}

function RetentionForm({ initial, status }: { initial: RetentionConfig; status: RetentionStatus }) {
  const canEdit = useCanEdit()
  const [values, setValues] = useState<Record<string, string>>(() =>
    Object.fromEntries(
      status.datasets.map((d) => [d.id, initial[configKey(d.id)]?.toString() ?? '']),
    ),
  )
  const [ipdr, setIpdr] = useState(initial.ipdr_days?.toString() ?? '')
  const [saved, setSaved] = useState(false)
  const { save, busy, error } = useSave(() => setSaved(true))

  const daysOf = (d: RetentionDataset) => {
    const v = values[d.id]
    const days = v === '' ? d.effective_days : Number(v)
    return IPDR_DATASETS.includes(d.id) && /^\d+$/.test(ipdr) && v === ''
      ? Math.max(days, Number(ipdr))
      : days
  }
  const bad = (v: string) =>
    v !== '' && (!/^\d+$/.test(v) || Number(v) < 1 || Number(v) > MAX_RETENTION_DAYS)
  const invalid = bad(ipdr) || status.datasets.some((d) => bad(values[d.id]))
  // The extra disk the change needs: data sets kept longer grow to their new size.
  let growth = 0
  let unknown = false
  for (const d of status.datasets) {
    if (bad(values[d.id])) continue
    const e = estimate(d, daysOf(d))
    if (daysOf(d) > d.effective_days) {
      if (!e.known) unknown = true
      else growth += Math.max(0, e.bytes - d.bytes)
    }
  }
  const tooBig = status.disk_free > 0 && growth > status.disk_free * HEADROOM
  const shortened = status.datasets.filter(
    (d) => !bad(values[d.id]) && d.effective_days > 0 && daysOf(d) < d.effective_days,
  )

  const rows: Row[] = status.datasets.map((d) => ({ ...d, input: values[d.id] }))
  const columns: Column<Row>[] = [
    {
      id: 'ds',
      header: t('retention.dataset'),
      accessor: (d) => d.id,
      cell: (d) => (
        <div>
          <strong>{t(`retention.ds.${d.id}` as MessageKey)}</strong>
          <div className="gc-muted">{t(`retention.dsHint.${d.id}` as MessageKey)}</div>
        </div>
      ),
    },
    {
      id: 'now',
      header: t('retention.keptNow'),
      accessor: (d) => d.effective_days,
      numeric: true,
      cell: (d) => (d.effective_days ? t('retention.days', { n: d.effective_days }) : '—'),
    },
    {
      id: 'holds',
      header: t('retention.holds'),
      accessor: (d) => d.bytes,
      numeric: true,
      cell: (d) => (
        <div>
          {formatBytes(d.bytes)}
          {d.oldest && (
            <div className="gc-muted">{t('retention.since', { t: formatTime(d.oldest) })}</div>
          )}
        </div>
      ),
    },
    {
      id: 'keep',
      header: t('retention.keep'),
      accessor: (d) => d.input,
      cell: (d) => (
        <div>
          <input
            className="gc-input"
            style={{ width: '7em' }}
            aria-label={t('retention.keepFor', { name: t(`retention.ds.${d.id}` as MessageKey) })}
            aria-invalid={bad(d.input) || undefined}
            inputMode="numeric"
            placeholder={d.effective_days ? String(d.effective_days) : ''}
            value={d.input}
            onChange={(e) => {
              setSaved(false)
              setValues({ ...values, [d.id]: e.target.value.trim() })
            }}
            disabled={!canEdit}
          />
          {bad(d.input) && (
            <div className="gc-field__error" role="alert">
              {t('retention.badDays', { max: MAX_RETENTION_DAYS })}
            </div>
          )}
        </div>
      ),
    },
    {
      id: 'est',
      header: t('retention.estimate'),
      accessor: (d) => (bad(d.input) ? null : estimate(d, daysOf(d)).bytes),
      numeric: true,
      cell: (d) => {
        if (bad(d.input)) return '—'
        const e = estimate(d, daysOf(d))
        return e.known ? `≈ ${formatBytes(e.bytes)}` : t('retention.noEstimate')
      },
    },
  ]

  const submit = () => {
    const value: RetentionConfig = {}
    for (const d of status.datasets)
      if (values[d.id] !== '') value[configKey(d.id)] = Number(values[d.id])
    // captures_days belongs to System › Packet capture; keep it.
    if (ipdr !== '') value.ipdr_days = Number(ipdr)
    if (initial.captures_days) value.captures_days = initial.captures_days
    save([{ op: 'add', path: '/telemetry/retention', value }])
  }

  return (
    <Card title={t('retention.title')} subtitle={t('retention.subtitle')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
        {status.last_error && (
          <Alert tone="warning">{t('retention.notApplied', { error: status.last_error })}</Alert>
        )}
        <Input
          label={t('retention.ipdr')}
          hint={t('retention.ipdrHint')}
          error={bad(ipdr) ? t('retention.badDays', { max: MAX_RETENTION_DAYS }) : undefined}
          inputMode="numeric"
          value={ipdr}
          disabled={!canEdit}
          onChange={(e) => {
            setSaved(false)
            setIpdr(e.target.value.trim())
          }}
        />
        <DataTable columns={columns} rows={rows} rowKey={(d) => d.id} />
        <p className="gc-muted">
          {status.disk_total > 0
            ? t('retention.disk', {
                free: formatBytes(status.disk_free),
                total: formatBytes(status.disk_total),
              })
            : null}{' '}
          {growth > 0 && t('retention.growth', { bytes: formatBytes(growth) })}
        </p>
        {!!status.days_to_full && (
          <Alert tone={status.days_to_full <= 14 ? 'danger' : 'warning'}>
            {t('retention.fullIn', { n: status.days_to_full })}
          </Alert>
        )}
        {tooBig && <Alert tone="danger">{t('retention.tooBig')}</Alert>}
        {unknown && <Alert tone="info">{t('retention.unknownGrowth')}</Alert>}
        {shortened.length > 0 && (
          <Alert tone="warning">
            {t('retention.shortened', {
              names: shortened.map((d) => t(`retention.ds.${d.id}` as MessageKey)).join(', '),
            })}
          </Alert>
        )}
        {canEdit && (
          <div>
            <Button onClick={submit} disabled={invalid || tooBig || busy}>
              {t('retention.save')}
            </Button>
          </div>
        )}
      </div>
    </Card>
  )
}
