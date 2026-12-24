import { useQuery } from '@tanstack/react-query'
import { Fragment, useState } from 'react'
import { Link } from 'react-router'
import { downloadCapture, matchAlert, useCaptures } from '../../api/captures'
import { analytics } from '../../api/endpoints'
import { useBlocks, useInspection, useUnblock } from '../../api/hooks'
import { useAuth } from '../../auth/AuthProvider'
import type {
  AnalyticsAlertDetail,
  AnalyticsSignature,
  AnalyticsL2Event,
  BlockedAddress,
  BlockedFlow,
  Inspection,
} from '../../api/types'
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
import { useCanEdit } from '../network/shared'
import { errorMessage } from '../system/util'
import { SuppressDialog } from './Suppress'
import { ZeekView } from './Zeek'
import { endpoint, formatDateTimeMs, useFilters, WindowSelect } from './common'

const SEVERITIES = [
  { value: '', label: t('threats.anySeverity') },
  { value: '1', label: t('threats.sev1') },
  { value: '2', label: t('threats.sev2') },
  { value: '3', label: t('threats.sev3') },
]

export function Threats() {
  const f = useFilters({ view: 'alerts' })
  const view = f.get('view')
  const tab = (v: string, label: string) => (
    <a
      href={`?view=${v}`}
      className={view === v ? 'is-active' : undefined}
      onClick={(e) => {
        e.preventDefault()
        // Each view keeps its own filters; switching starts from its defaults.
        f.set({ view: v, window: '', severity: '', ip: '', q: '', log: '', port: '', uid: '' })
      }}
    >
      {label}
    </a>
  )
  return (
    <>
      <PageHeader title={t('nav.threats')} subtitle={t('threats.subtitle')} />
      <nav className="gc-subnav" aria-label={t('threats.views')}>
        {tab('alerts', t('threats.view.alerts'))}
        {tab('zeek', t('threats.view.zeek'))}
      </nav>
      {view === 'zeek' ? <ZeekView /> : <ThreatAlerts />}
    </>
  )
}

function ThreatAlerts() {
  const f = useFilters({ window: '24h' })
  const [before, setBefore] = useState<number | undefined>()
  const [detail, setDetail] = useState<AnalyticsAlertDetail | null>(null)
  const [tuning, setTuning] = useState<AnalyticsAlertDetail | null>(null)
  const canTune = useCanEdit()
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
      <BlockedCard />
      <SignaturesCard window={f.get('window')} />
      <L2Card window={f.get('window')} ip={f.get('ip')} />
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
          <AlertPackets alert={detail} />
          {canTune && (
            <p>
              <Button size="sm" onClick={() => setTuning(detail)}>
                {t('tune.button')}
              </Button>
            </p>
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
      {tuning && (
        <SuppressDialog
          sid={tuning.sid}
          gid={1}
          signature={tuning.signature}
          source={tuning.src}
          destination={tuning.dst}
          onClose={() => {
            setTuning(null)
            setDetail(null)
          }}
        />
      )}
    </>
  )
}

const L2_LEVELS = ['', 'critical', 'warning'] as const

/** ARP spoofing, address conflicts and loops on the appliance's networks (FW-14, ADR-0103). */
function L2Card({ window, ip }: { window: string; ip: string }) {
  const [level, setLevel] = useState('')
  const query = { window, ip: ip || undefined, level: level || undefined }
  const q = useQuery({
    queryKey: ['analytics', 'l2', query],
    queryFn: () => analytics.l2Events(query),
    retry: false,
  })
  const columns: Column<AnalyticsL2Event>[] = [
    {
      id: 'ts',
      header: t('table.time'),
      accessor: (e) => e.ts,
      cell: (e) => <span className="mono">{formatDateTimeMs(e.ts)}</span>,
      width: 170,
    },
    {
      id: 'sev',
      header: t('table.severity'),
      accessor: (e) => e.severity,
      cell: (e) => <SeverityBadge severity={e.severity === 'critical' ? 'critical' : 'medium'} />,
      width: 100,
    },
    {
      id: 'kind',
      header: t('l2.kind'),
      accessor: (e) => e.kind,
      cell: (e) => <span title={e.text}>{t(`l2.kind.${e.kind}`)}</span>,
    },
    {
      id: 'where',
      header: t('l2.where'),
      accessor: (e) => e.addr || e.interface,
      cell: (e) => (
        <span className="mono">
          {[e.addr, e.interface].filter(Boolean).join(' · ') || t('l2.anyPort')}
        </span>
      ),
    },
    {
      id: 'macs',
      header: t('l2.macs'),
      accessor: (e) => e.mac,
      cell: (e) =>
        e.mac ? (
          <span className="mono">
            {e.prev_mac ? `${e.prev_mac} → ` : ''}
            {e.mac}
          </span>
        ) : e.rate ? (
          t(e.kind === 'own_address' ? 'l2.packets' : 'l2.rate', { n: formatNumber(e.rate) })
        ) : (
          '—'
        ),
    },
  ]
  return (
    <Card
      title={t('l2.title')}
      subtitle={t('l2.subtitle')}
      flush
      actions={
        <Select
          label={t('l2.level')}
          value={level}
          onChange={(e) => setLevel(e.target.value)}
          options={L2_LEVELS.map((v) => ({
            value: v,
            label: v ? t(`l2.level.${v}`) : t('threats.anySeverity'),
          }))}
        />
      }
    >
      {q.isError ? (
        <Alert tone="info" title={t('dashboard.unavailableTitle')}>
          {errorMessage(q.error)}
        </Alert>
      ) : (
        <DataTable
          columns={columns}
          rows={q.data?.events ?? []}
          rowKey={(e) => `${e.ts}-${e.kind}-${e.addr}-${e.interface}-${e.mac}`}
          caption={t('l2.title')}
          loading={q.isLoading}
          emptyMessage={t('l2.none')}
        />
      )}
    </Card>
  )
}

/** The alert's captured packets, when a capture profile kept them (ADR-0060). */
function AlertPackets({ alert }: { alert: AnalyticsAlertDetail }) {
  const can = useAuth().can('capture:read')
  const hour = 3600_000
  const q = useCaptures(
    {
      addr: alert.src,
      since: new Date(alert.ts - hour).toISOString(),
      until: new Date(alert.ts + hour).toISOString(),
    },
    can,
  )
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  if (!can || !q.data) return null
  const s = matchAlert(q.data.sessions, alert)
  return (
    <div style={{ marginTop: 'var(--space-4)' }}>
      {err && <Alert tone="danger">{err}</Alert>}
      {s ? (
        <Button
          disabled={busy}
          onClick={async () => {
            setBusy(true)
            setErr(null)
            try {
              await downloadCapture(s.session_id)
            } catch (e) {
              setErr(errorMessage(e))
            }
            setBusy(false)
          }}
        >
          {t('capture.alertDownload', { n: formatNumber(s.packets) })}
        </Button>
      ) : (
        <p className="gc-note">{t('capture.alertNone')}</p>
      )}
    </div>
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
        {(d.bypass ?? [])
          .filter((x) => x.by_size + x.by_app > 0)
          .map((x) => (
            <Fragment key={x.profile}>
              <dt>{t('threats.bypassed', { profile: x.profile })}</dt>
              <dd>
                {t('threats.bypassedFlows', {
                  size: formatNumber(x.by_size),
                  app: formatNumber(x.by_app),
                })}
              </dd>
            </Fragment>
          ))}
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

/** Alert-driven blocking (ADR-0054): blocked addresses with an unblock button, and the latest
 *  connections alerts blocked. Shown once something was blocked. */
function BlockedCard() {
  const q = useBlocks(true)
  const unblock = useUnblock()
  const canEdit = useCanEdit()
  const d = q.data
  if (!d || (d.addresses.length === 0 && d.flows.length === 0 && d.stats.considered === 0))
    return null
  const addrCols: Column<BlockedAddress>[] = [
    {
      id: 'addr',
      header: t('clients.address'),
      accessor: (a) => a.addr,
      cell: (a) => <span className="mono">{a.addr}</span>,
    },
    {
      id: 'until',
      header: t('threats.until'),
      accessor: (a) => a.until ?? '',
      cell: (a) => (a.until ? formatDateTimeMs(Date.parse(a.until)) : '—'),
      width: 170,
    },
    { id: 'profile', header: t('threats.profile'), accessor: (a) => a.profile },
    { id: 'sig', header: t('table.signature'), accessor: (a) => a.signature },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (a) =>
        canEdit && (
          <Button
            size="sm"
            onClick={() => unblock.mutate(a.addr)}
            disabled={unblock.isPending}
            aria-label={t('threats.unblockNamed', { addr: a.addr })}
          >
            {t('threats.unblock')}
          </Button>
        ),
    },
  ]
  const flowCols: Column<BlockedFlow>[] = [
    {
      id: 'at',
      header: t('table.time'),
      accessor: (f) => f.at,
      cell: (f) => <span className="mono">{formatDateTimeMs(Date.parse(f.at))}</span>,
      width: 170,
    },
    {
      id: 'sev',
      header: t('table.severity'),
      accessor: (f) => f.severity,
      cell: (f) => <SeverityBadge severity={severityFromSuricata(f.severity)} />,
      width: 100,
    },
    {
      id: 'flow',
      header: t('threats.flow'),
      accessor: (f) => f.src,
      cell: (f) => (
        <span className="mono">
          {f.proto} {f.src} → {f.dst}
        </span>
      ),
    },
    { id: 'profile', header: t('threats.profile'), accessor: (f) => f.profile },
    { id: 'sig', header: t('table.signature'), accessor: (f) => f.signature },
  ]
  return (
    <Card title={t('threats.blocked')} subtitle={t('threats.blockedSub')}>
      <p>
        {t('threats.blockStats', {
          blocked: formatNumber(d.stats.flows_blocked),
          notFound: formatNumber(d.stats.not_found),
          exceptions: formatNumber(d.stats.exceptions),
        })}
      </p>
      {unblock.isError && <Alert tone="danger">{errorMessage(unblock.error)}</Alert>}
      <DataTable
        columns={addrCols}
        rows={d.addresses.filter((a) => !a.manual)}
        rowKey={(a) => a.addr}
        caption={t('threats.blockedAddresses')}
        emptyMessage={t('threats.noBlockedAddresses')}
      />
      <DataTable
        columns={flowCols}
        rows={d.flows}
        rowKey={(f) => `${f.at}-${f.src}-${f.dst}`}
        caption={t('threats.blockedFlows')}
        emptyMessage={t('threats.noBlockedFlows')}
      />
    </Card>
  )
}

/** The window's noisiest signatures, to tune them (UI-07, ADR-0105). */
function SignaturesCard({ window }: { window: string }) {
  const canTune = useCanEdit()
  const [tuning, setTuning] = useState<AnalyticsSignature | null>(null)
  const q = useQuery({
    queryKey: ['analytics', 'signatures', window],
    queryFn: () => analytics.signatures(window),
    retry: false,
  })
  const rows = (q.data?.signatures ?? []).slice(0, 10)
  if (!rows.length) return null
  const columns: Column<AnalyticsSignature>[] = [
    {
      id: 'sig',
      header: t('table.signature'),
      accessor: (s) => s.signature,
      cell: (s) => (
        <span>
          {s.signature} <span className="gc-note mono">{s.sid}</span>
        </span>
      ),
    },
    {
      id: 'sev',
      header: t('table.severity'),
      accessor: (s) => s.severity,
      cell: (s) => <SeverityBadge severity={severityFromSuricata(s.severity)} />,
      width: 100,
    },
    {
      id: 'alerts',
      header: t('threats.alerts'),
      accessor: (s) => s.alerts,
      numeric: true,
      cell: (s) => formatNumber(s.alerts),
    },
    {
      id: 'hosts',
      header: t('tune.hosts'),
      accessor: (s) => s.sources,
      cell: (s) =>
        t('tune.hostsCell', {
          src: formatNumber(s.sources),
          dst: formatNumber(s.destinations),
          top: s.top_source,
        }),
    },
    ...(canTune
      ? [
          {
            id: 'tune',
            header: '',
            accessor: (s: AnalyticsSignature) => s.sid,
            cell: (s: AnalyticsSignature) => (
              <Button
                size="sm"
                variant="ghost"
                onClick={() => setTuning(s)}
                aria-label={t('tune.buttonFor', { sid: String(s.sid) })}
              >
                {t('tune.button')}
              </Button>
            ),
          },
        ]
      : []),
  ]
  return (
    <Card title={t('tune.noisiest')} subtitle={t('tune.noisiestHint')} flush>
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(s) => `${s.gid}:${s.sid}`}
        caption={t('tune.noisiest')}
      />
      {tuning && (
        <SuppressDialog
          sid={tuning.sid}
          gid={tuning.gid}
          signature={tuning.signature}
          source={tuning.sources === 1 ? tuning.top_source : undefined}
          destination={tuning.destinations === 1 ? tuning.top_destination : undefined}
          onClose={() => setTuning(null)}
        />
      )}
    </Card>
  )
}
