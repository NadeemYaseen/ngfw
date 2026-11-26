import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Link } from 'react-router'
import { analytics } from '../../api/endpoints'
import { useInspection } from '../../api/hooks'
import type { AnalyticsAlertDetail, Inspection } from '../../api/types'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Dialog,
  Input,
  PageHeader,
  Select,
  SeverityBadge,
  severityFromSuricata,
} from '../../design/components'
import type { Column } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { errorMessage } from '../system/util'
import { endpoint, formatDateTimeMs, useFilters, WindowSelect } from './common'

const SEVERITIES = [
  { value: '', label: t('threats.anySeverity') },
  { value: '1', label: t('threats.sev1') },
  { value: '2', label: t('threats.sev2') },
  { value: '3', label: t('threats.sev3') },
]

export function Threats() {
  const f = useFilters({ window: '24h' })
  const [before, setBefore] = useState<number | undefined>()
  const [detail, setDetail] = useState<AnalyticsAlertDetail | null>(null)
  const query = { ...f.query(['window', 'severity', 'ip', 'q']), before }
  const q = useQuery({
    queryKey: ['analytics', 'alerts', query],
    queryFn: () => analytics.alerts(query),
    retry: false,
  })
  const reset = (patch: Record<string, string>) => {
    setBefore(undefined)
    f.set(patch)
  }
  const columns: Column<AnalyticsAlertDetail>[] = [
    {
      id: 'ts',
      header: t('table.time'),
      accessor: (a) => a.ts,
      cell: (a) => <span className="mono">{formatDateTimeMs(a.ts)}</span>,
      width: 170,
    },
    {
      id: 'sev',
      header: t('table.severity'),
      accessor: (a) => a.severity,
      cell: (a) => <SeverityBadge severity={severityFromSuricata(a.severity)} />,
      width: 100,
    },
    {
      id: 'sig',
      header: t('table.signature'),
      accessor: (a) => a.signature,
      cell: (a) => (
        <Button variant="ghost" size="sm" onClick={() => setDetail(a)}>
          {a.signature}
        </Button>
      ),
    },
    { id: 'cat', header: t('threats.category'), accessor: (a) => a.category },
    {
      id: 'src',
      header: t('table.source'),
      accessor: (a) => a.src,
      cell: (a) => <span className="mono">{endpoint(a.src, a.src_port)}</span>,
    },
    {
      id: 'dst',
      header: t('table.destination'),
      accessor: (a) => a.dst,
      cell: (a) => <span className="mono">{endpoint(a.dst, a.dst_port)}</span>,
    },
    {
      id: 'action',
      header: t('table.action'),
      accessor: (a) => a.action,
      cell: (a) => <Badge tone={a.action === 'blocked' ? 'danger' : 'neutral'}>{a.action}</Badge>,
      width: 90,
    },
  ]
  return (
    <>
      <PageHeader title={t('nav.threats')} subtitle={t('threats.subtitle')} />
      <Card>
        <div className="gc-form__row">
          <WindowSelect value={f.get('window')} onChange={(v) => reset({ window: v })} />
          <Select
            label={t('table.severity')}
            value={f.get('severity')}
            onChange={(e) => reset({ severity: e.target.value })}
            options={SEVERITIES}
          />
          <Input
            label={t('threats.ip')}
            value={f.get('ip')}
            onChange={(e) => reset({ ip: e.target.value.trim() })}
            placeholder="10.20.10.5"
          />
          <Input
            label={t('threats.search')}
            value={f.get('q')}
            onChange={(e) => reset({ q: e.target.value })}
            placeholder={t('threats.searchHint')}
          />
        </div>
      </Card>
      <InspectionCard />
      {q.isError && (
        <Alert tone="info" title={t('dashboard.unavailableTitle')}>
          {errorMessage(q.error)}
        </Alert>
      )}
      <Card title={t('threats.alerts')} flush>
        <DataTable
          columns={columns}
          rows={q.data?.alerts ?? []}
          rowKey={(a) => `${a.ts}-${a.sid}-${a.src}-${a.src_port}`}
          caption={t('threats.alerts')}
          loading={q.isLoading}
          emptyMessage={t('threats.none')}
        />
      </Card>
      <div className="gc-form__actions" style={{ marginTop: 'var(--space-3)' }}>
        {before && <Button onClick={() => setBefore(undefined)}>{t('threats.newest')}</Button>}
        {q.data?.next_before && (
          <Button onClick={() => setBefore(q.data!.next_before)}>{t('audit.older')}</Button>
        )}
      </div>
      {detail && (
        <Dialog
          open
          onClose={() => setDetail(null)}
          title={detail.signature}
          closeLabel={t('common.close')}
        >
          <dl className="gc-kv">
            <dt>{t('table.time')}</dt>
            <dd>{formatDateTimeMs(detail.ts)}</dd>
            <dt>SID</dt>
            <dd className="mono">{detail.sid}</dd>
            <dt>{t('threats.category')}</dt>
            <dd>{detail.category}</dd>
            <dt>{t('threats.flow')}</dt>
            <dd className="mono">
              {detail.proto} {endpoint(detail.src, detail.src_port)} →{' '}
              {endpoint(detail.dst, detail.dst_port)} {detail.app_proto && `(${detail.app_proto})`}
            </dd>
            <dt>{t('threats.ruleset')}</dt>
            <dd>{detail.ruleset || '—'}</dd>
          </dl>
          {detail.payload_printable && (
            <>
              <h3 className="gc-card__title" style={{ marginTop: 'var(--space-4)' }}>
                {t('threats.payload')}
              </h3>
              <pre className="gc-pre">{detail.payload_printable}</pre>
            </>
          )}
          <p>
            <Link
              to={`/clients?view=sessions&ip=${encodeURIComponent(detail.dst)}&port=${detail.dst_port}`}
              onClick={() => setDetail(null)}
            >
              {t('threats.sessionsLink')}
            </Link>
          </p>
        </Dialog>
      )}
    </>
  )
}

/** Whether Suricata is passing traffic through the data plane, shown when gsteer inspects zones. */
function InspectionCard() {
  const q = useInspection(true)
  const d: Inspection | undefined = q.data
  if (!d?.available || !d.transport) return null
  const inline = d.interfaces.some((i) => i.mode === 'inline')
  const c = d.counters
  return (
    <Card title={t('threats.inspection')} subtitle={t('threats.inspectionSub')}>
      {d.healthy ? (
        <p>
          <Badge tone="success">{t('threats.inspectionUp')}</Badge>
        </p>
      ) : (
        <Alert tone="danger" title={t('threats.inspectionDown')}>
          {inline && d.fail_closed
            ? t('threats.inspectionDownClosed')
            : t('threats.inspectionDownOpen')}
        </Alert>
      )}
      <dl className="gc-kv">
        <dt>{t('threats.inspected')}</dt>
        <dd>
          {d.interfaces.map((i) => (
            <span key={i.name} style={{ marginRight: 'var(--space-3)' }}>
              <span className="mono">{i.name}</span>{' '}
              <Badge tone={i.mode === 'inline' ? 'danger' : 'info'}>
                {i.mode === 'inline' ? t('policy.ipsModeIps') : t('policy.ipsModeIds')}
              </Badge>
              {i.per_rule && <> {t('threats.perRule')}</>}
            </span>
          ))}
        </dd>
        <dt>{t('threats.inspectedPackets')}</dt>
        <dd>{formatNumber(c.sent)}</dd>
        {inline && (
          <>
            <dt>{t('threats.droppedByVerdict')}</dt>
            <dd>{formatNumber(c.dropped)}</dd>
          </>
        )}
        {c.bypass_unhealthy + c.released_unhealthy + c.overflow + c.gso > 0 && (
          <>
            <dt>{t('threats.uninspected')}</dt>
            <dd>{formatNumber(c.bypass_unhealthy + c.released_unhealthy + c.overflow + c.gso)}</dd>
          </>
        )}
      </dl>
    </Card>
  )
}
