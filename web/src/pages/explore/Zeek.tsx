import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { downloadCapture, findConnectionCaptures } from '../../api/captures'
import type { CapturedSession } from '../../api/captures'
import { analytics, firewall } from '../../api/endpoints'
import { useAuth } from '../../auth/AuthProvider'
import type { ZeekConfig } from '../../api/appconfig'
import type { ZeekRecord, ZeekStatus } from '../../api/types'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  CheckList,
  DataTable,
  Dialog,
  Input,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { useCanEdit, useSave } from '../network/shared'
import { usePolicy } from '../policy/common'
import { errorMessage } from '../system/util'
import { endpoint, formatDateTimeMs, useFilters, WindowSelect } from './common'

/** The logs the sensor keeps (ADR-0126), in display order. */
const ZEEK_LOGS = ['conn', 'dns', 'http', 'ssl', 'files', 'notice', 'weird'] as const

/** Per log, the fields shown as columns (the rest are in the record's details). */
const COLUMNS: Record<string, string[]> = {
  conn: ['proto', 'service', 'conn_state', 'duration', 'orig_bytes', 'resp_bytes'],
  dns: ['query', 'qtype', 'rcode', 'answers'],
  http: ['method', 'host', 'uri', 'status_code', 'user_agent'],
  ssl: ['version', 'server_name', 'validation_status', 'established'],
  files: ['source', 'mime_type', 'filename', 'seen_bytes', 'sha256'],
  notice: ['note', 'msg'],
  weird: ['name', 'addl', 'source'],
}

/** Threats › Network logs: the Zeek sensor's switch and state, and its logs (IDS-10). */
export function ZeekView() {
  const f = useFilters({ window: '24h', log: 'conn' })
  const [before, setBefore] = useState<number | undefined>()
  const [detail, setDetail] = useState<ZeekRecord | null>(null)
  const log = f.get('log')
  const query = { ...f.query(['log', 'window', 'ip', 'port', 'uid', 'q']), before }
  const q = useQuery({
    queryKey: ['analytics', 'zeek', query],
    queryFn: () => analytics.zeek(query),
    retry: false,
  })
  const reset = (patch: Record<string, string>) => {
    setBefore(undefined)
    f.set(patch)
  }
  const columns: Column<ZeekRecord>[] = [
    {
      id: 'ts',
      header: t('table.time'),
      accessor: (r) => r.ts,
      cell: (r) => (
        <Button variant="ghost" size="sm" onClick={() => setDetail(r)}>
          <span className="mono">{formatDateTimeMs(r.ts)}</span>
        </Button>
      ),
      width: 180,
    },
    {
      id: 'src',
      header: t('table.source'),
      accessor: (r) => r.src,
      cell: (r) => <span className="mono">{endpoint(r.src, r.src_port)}</span>,
    },
    {
      id: 'dst',
      header: t('table.destination'),
      accessor: (r) => r.dst,
      cell: (r) => <span className="mono">{endpoint(r.dst, r.dst_port)}</span>,
    },
    ...(COLUMNS[log] ?? []).map((k): Column<ZeekRecord> => ({
      id: k,
      header: k,
      accessor: (r) => r.fields[k] ?? '',
      cell: (r) => r.fields[k] || '—',
    })),
    {
      id: 'uid',
      header: t('zeek.uid'),
      accessor: (r) => r.uid,
      cell: (r) =>
        r.uid ? (
          <Button
            variant="ghost"
            size="sm"
            title={t('zeek.uidHint')}
            onClick={() => reset({ uid: r.uid })}
          >
            <span className="mono">{r.uid}</span>
          </Button>
        ) : (
          '—'
        ),
    },
  ]
  return (
    <>
      <ZeekSensorCard />
      <Card>
        <div className="gc-form__row">
          <Select
            label={t('zeek.log')}
            value={log}
            onChange={(e) => reset({ log: e.target.value })}
            options={ZEEK_LOGS.map((l) => ({ value: l, label: t(`zeek.log.${l}` as MessageKey) }))}
          />
          <WindowSelect value={f.get('window')} onChange={(v) => reset({ window: v })} />
          <Input
            label={t('threats.ip')}
            value={f.get('ip')}
            onChange={(e) => reset({ ip: e.target.value.trim() })}
            placeholder="10.20.10.5"
          />
          <Input
            label={t('zeek.port')}
            value={f.get('port')}
            inputMode="numeric"
            onChange={(e) => reset({ port: e.target.value.replace(/\D/g, '') })}
            placeholder="443"
          />
          <Input
            label={t('threats.search')}
            value={f.get('q')}
            onChange={(e) => reset({ q: e.target.value })}
            placeholder={t('zeek.searchHint')}
          />
        </div>
        {f.get('uid') && (
          <p>
            {t('zeek.oneConnection')} <span className="mono">{f.get('uid')}</span>{' '}
            <Button size="sm" variant="ghost" onClick={() => reset({ uid: '' })}>
              {t('zeek.allConnections')}
            </Button>
          </p>
        )}
      </Card>
      {q.isError && (
        <Alert tone="info" title={t('dashboard.unavailableTitle')}>
          {errorMessage(q.error)}
        </Alert>
      )}
      <Card title={t(`zeek.log.${log}` as MessageKey)} flush>
        <DataTable
          columns={columns}
          rows={q.data?.records ?? []}
          rowKey={(r) => `${r.ts}-${r.uid}-${r.src}-${r.src_port}-${JSON.stringify(r.fields)}`}
          caption={t('zeek.title')}
          loading={q.isLoading}
          emptyMessage={t('zeek.none')}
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
          title={t(`zeek.log.${log}` as MessageKey)}
          closeLabel={t('common.close')}
        >
          <dl className="gc-kv">
            <dt>{t('table.time')}</dt>
            <dd>{formatDateTimeMs(detail.ts)}</dd>
            <dt>{t('zeek.uid')}</dt>
            <dd className="mono">{detail.uid || '—'}</dd>
            {Object.entries(detail.fields)
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([k, v]) => (
                <div key={k} style={{ display: 'contents' }}>
                  <dt>{k}</dt>
                  <dd className="mono">{v || '—'}</dd>
                </div>
              ))}
          </dl>
          {detail.src && detail.dst && <ConnectionCapture record={detail} />}
        </Dialog>
      )}
    </>
  )
}

/**
 * The packets of a record's connection, when the appliance captured them: by a rule's capture
 * profile or after an IDS alert (ADR-0060). Zeek's records only describe the connection.
 */
function ConnectionCapture({ record }: { record: ZeekRecord }) {
  const can = useAuth().can('capture:read')
  const [state, setState] = useState<{
    busy?: boolean
    found?: CapturedSession[]
    error?: string
  }>({})
  if (!can) return null
  const find = async () => {
    setState({ busy: true })
    try {
      const r = await findConnectionCaptures({
        src: record.src,
        dst: record.dst,
        dst_port: record.dst_port,
        proto: record.fields.proto,
        ts: record.ts,
        durationSec: Number(record.fields.duration) || 0,
      })
      setState({ found: r.sessions })
    } catch (e) {
      setState({ error: errorMessage(e) })
    }
  }
  const download = async (id: string) => {
    try {
      await downloadCapture(id)
    } catch (e) {
      setState((s) => ({ ...s, error: errorMessage(e) }))
    }
  }
  return (
    <div className="gc-stack">
      <h4>{t('zeek.capture')}</h4>
      {state.error && <Alert tone="danger">{state.error}</Alert>}
      {!state.found && (
        <div>
          <Button size="sm" onClick={() => void find()} disabled={state.busy}>
            {t('zeek.findCapture')}
          </Button>
        </div>
      )}
      {state.found && state.found.length === 0 && (
        <p className="gc-note">{t('zeek.notCaptured')}</p>
      )}
      {state.found?.map((s) => (
        <div key={s.session_id}>
          <Button
            size="sm"
            variant="primary"
            aria-label={t('capture.downloadNamed', { id: s.session_id })}
            onClick={() => void download(s.session_id)}
          >
            pcap
          </Button>{' '}
          {t('zeek.captured', { packets: formatNumber(s.packets), trigger: s.trigger })}
        </div>
      ))}
    </div>
  )
}

const UNIT_TONE: Record<string, 'success' | 'warning' | 'danger' | 'neutral'> = {
  active: 'success',
  activating: 'warning',
  failed: 'danger',
  'not-installed': 'danger',
}

/** The sensor's one-line state, from GET /security/zeek. */
function zeekStatusLine(s: ZeekStatus): string {
  if (!s.enabled) return t('zeek.statusOff')
  const records = Object.values(s.records).reduce((a, b) => a + b, 0)
  return t('zeek.statusOn', {
    unit: s.unit || t('zeek.unmanaged'),
    interfaces: s.interfaces.length ? s.interfaces.join(', ') : t('zeek.noInterfaces'),
    records: formatNumber(records),
  })
}

function ZeekSensorCard() {
  const st = useQuery({
    queryKey: ['security', 'zeek'],
    queryFn: firewall.zeek,
    retry: false,
    refetchInterval: 15_000,
  })
  const working = usePolicy()
  const canEdit = useCanEdit()
  const s = st.data
  return (
    <Card title={t('zeek.sensor')} subtitle={t('zeek.sensorHint')}>
      {s && (
        <p>
          <Badge tone={!s.enabled ? 'neutral' : (UNIT_TONE[s.unit] ?? 'warning')}>
            {s.enabled ? s.unit || t('zeek.unmanaged') : t('zeek.off')}
          </Badge>{' '}
          <span data-testid="zeek-status">{zeekStatusLine(s)}</span>
        </p>
      )}
      {s && s.enabled && Object.values(s.errors).some((n) => n > 0) && (
        <Alert tone="warning" title={t('zeek.collectorErrors')}>
          {Object.entries(s.errors)
            .map(([k, n]) => `${k}: ${formatNumber(n)}`)
            .join(', ')}
        </Alert>
      )}
      {working && (
        <ZeekSwitch
          key={JSON.stringify(working.config.security?.zeek ?? {})}
          value={working.config.security?.zeek}
          hasSecurity={!!working.config.security}
          zones={working.policy.zones.map((z) => z.name)}
          canEdit={canEdit}
        />
      )}
    </Card>
  )
}

function ZeekSwitch({
  value,
  hasSecurity,
  zones,
  canEdit,
}: {
  value: ZeekConfig | undefined
  hasSecurity: boolean
  zones: string[]
  canEdit: boolean
}) {
  const [on, setOn] = useState(!!value?.enabled)
  const [sel, setSel] = useState<string[]>(value?.zones ?? [])
  const { save, busy, error } = useSave()
  const next: ZeekConfig = {}
  if (on) next.enabled = true
  if (sel.length) next.zones = sel
  const changed = JSON.stringify(next) !== JSON.stringify(value ?? {})
  const submit = () =>
    save([
      hasSecurity
        ? Object.keys(next).length
          ? { op: value ? 'replace' : 'add', path: '/security/zeek', value: next }
          : { op: 'remove', path: '/security/zeek' }
        : { op: 'add', path: '/security', value: { zeek: next } },
    ])
  return (
    <div className="gc-form">
      {error && <Alert tone="danger">{error}</Alert>}
      <Checkbox
        label={t('zeek.enable')}
        hint={t('zeek.enableHint')}
        checked={on}
        disabled={!canEdit || busy}
        onChange={(e) => setOn(e.target.checked)}
      />
      <CheckList
        label={t('zeek.zones')}
        hint={t('zeek.zonesHint')}
        emptyLabel={t('zeek.allZones')}
        options={zones.map((z) => ({ value: z }))}
        value={sel}
        onChange={setSel}
        disabled={!canEdit || busy || !on}
      />
      {canEdit && (
        <div className="gc-form__actions">
          <Button size="sm" variant="primary" onClick={submit} disabled={busy || !changed}>
            {t('network.saveToCandidate')}
          </Button>
        </div>
      )}
    </div>
  )
}
