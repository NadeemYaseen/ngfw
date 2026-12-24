import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Fragment, useState } from 'react'
import { api } from '../../api/client'
import { config } from '../../api/endpoints'
import { useBuildInfo, useConfigStatus, useDataplane, useHealth } from '../../api/hooks'
import type { DataplaneInterface } from '../../api/types'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Badge, Button, Card, DataTable, StatTile } from '../../design/components'
import type { Column } from '../../design/components'
import { formatBytes, formatNumber, t } from '../../i18n'
import { errorMessage, formatDateTime, VersionBadge } from './util'

const ifColumns: Column<DataplaneInterface>[] = [
  {
    id: 'name',
    header: t('dataplane.interface'),
    accessor: (i) => i.name || `#${i.index}`,
    sortable: true,
  },
  {
    id: 'rxp',
    header: t('dataplane.rxPackets'),
    accessor: (i) => i.rx_packets,
    numeric: true,
    sortable: true,
    cell: (i) => formatNumber(i.rx_packets),
  },
  {
    id: 'rxb',
    header: t('dataplane.rxBytes'),
    accessor: (i) => i.rx_bytes,
    numeric: true,
    cell: (i) => formatBytes(i.rx_bytes),
  },
  {
    id: 'txp',
    header: t('dataplane.txPackets'),
    accessor: (i) => i.tx_packets,
    numeric: true,
    cell: (i) => formatNumber(i.tx_packets),
  },
  {
    id: 'txb',
    header: t('dataplane.txBytes'),
    accessor: (i) => i.tx_bytes,
    numeric: true,
    cell: (i) => formatBytes(i.tx_bytes),
  },
  {
    id: 'drops',
    header: t('dataplane.drops'),
    accessor: (i) => i.drops,
    numeric: true,
    sortable: true,
    cell: (i) => formatNumber(i.drops),
  },
  {
    id: 'err',
    header: t('dataplane.errors'),
    accessor: (i) => i.rx_errors + i.tx_errors,
    numeric: true,
    cell: (i) => formatNumber(i.rx_errors + i.tx_errors),
  },
]

function DataplaneCard() {
  const dp = useDataplane()
  const snap = dp.data
  return (
    <Card title={t('dataplane.title')} subtitle={t('dataplane.subtitle')}>
      {dp.isError && <Alert tone="warning">{t('dataplane.unavailable')}</Alert>}
      {snap && (
        <div className="gc-stack">
          <dl className="gc-kv">
            <dt>{t('dataplane.workers')}</dt>
            <dd>{snap.system.workers}</dd>
            <dt>{t('dataplane.vectorRate')}</dt>
            <dd>{formatNumber(snap.system.vector_rate)}</dd>
            <dt>{t('dataplane.inputRate')}</dt>
            <dd>{formatNumber(snap.system.input_rate)} pps</dd>
            <dt>{t('dataplane.errorCounters')}</dt>
            <dd>{snap.errors.length}</dd>
          </dl>
          <DataTable
            columns={ifColumns}
            rows={snap.interfaces ?? []}
            rowKey={(i) => String(i.index)}
            caption={t('dataplane.interfaces')}
            emptyMessage={t('dataplane.noInterfaces')}
          />
        </div>
      )}
    </Card>
  )
}

export function Overview() {
  const { session, can } = useAuth()
  const status = useConfigStatus()
  const health = useHealth()
  const build = useBuildInfo()
  const qc = useQueryClient()
  const [msg, setMsg] = useState<string | null>(null)
  const confirm = useMutation({
    mutationFn: config.confirm,
    onSuccess: () => {
      setMsg(t('config.confirmed'))
      void qc.invalidateQueries({ queryKey: ['config'] })
    },
    onError: (e) => setMsg(errorMessage(e)),
  })

  const st = status.data
  return (
    <div className="gc-stack">
      {st?.pending && (
        <Alert
          tone="warning"
          title={t('config.pendingTitle', { n: st.pending.version })}
          actions={
            can('config:commit') && (
              <Button
                variant="primary"
                size="sm"
                onClick={() => confirm.mutate()}
                disabled={confirm.isPending}
              >
                {t('config.confirm')}
              </Button>
            )
          }
        >
          {t('config.pendingBody', { deadline: formatDateTime(st.pending.deadline) })}
        </Alert>
      )}
      {st?.degraded && (
        <Alert tone="danger" title={t('config.degradedTitle')}>
          {st.degraded}
        </Alert>
      )}
      {msg && <Alert tone="info">{msg}</Alert>}
      <div className="gc-grid gc-grid--stats">
        <StatTile
          label={t('overview.runningVersion')}
          value={st ? `v${st.running.n}` : '…'}
          meta={st ? formatDateTime(st.running.created_at) : undefined}
        />
        <StatTile label={t('overview.versions')} value={st ? String(st.versions) : '…'} />
        <StatTile
          label={t('overview.health')}
          value={
            health.data
              ? t(health.data.status === 'ready' ? 'overview.ready' : 'overview.notReady')
              : '…'
          }
        />
        <StatTile label={t('overview.user')} value={session?.user ?? ''} meta={session?.role} />
      </div>
      <div className="gc-grid gc-grid--2">
        <Card title={t('overview.appliance')}>
          {build.isError && <Alert tone="danger">{errorMessage(build.error)}</Alert>}
          <dl className="gc-kv">
            <dt>{t('overview.agentVersion')}</dt>
            <dd className="mono">{build.data?.version ?? '…'}</dd>
            <dt>{t('overview.commit')}</dt>
            <dd className="mono">{build.data?.commit ?? '…'}</dd>
            <dt>{t('overview.buildDate')}</dt>
            <dd>
              {build.data ? formatDateTime(build.data.build_date) || build.data.build_date : '…'}
            </dd>
            <dt>{t('overview.schemaVersion')}</dt>
            <dd>{st?.schema_version ?? '…'}</dd>
            <dt>{t('overview.runningSince')}</dt>
            <dd>{st ? formatDateTime(st.running.created_at) : '…'}</dd>
            <dt>{t('overview.lastChange')}</dt>
            <dd>
              {st ? (
                <>
                  <VersionBadge v={st.running} /> {st.running.kind}{' '}
                  {st.running.author && `· ${st.running.author}`}{' '}
                  {st.running.message && `· ${st.running.message}`}
                </>
              ) : (
                '…'
              )}
            </dd>
          </dl>
        </Card>
        <Card title={t('overview.readiness')} subtitle={t('overview.readinessSub')}>
          {health.isError && <Alert tone="danger">{errorMessage(health.error)}</Alert>}
          <ul className="gc-checks">
            {health.data?.checks.map((c) => (
              <li key={c.name}>
                <Badge tone={c.ok ? 'success' : 'danger'}>
                  {c.ok ? t('overview.ok') : t('overview.failing')}
                </Badge>{' '}
                <code>{c.name}</code>
                {c.error && <span className="gc-note"> — {c.error}</span>}
              </li>
            ))}
            {health.data && health.data.checks.length === 0 && <li>{t('overview.noChecks')}</li>}
          </ul>
        </Card>
      </div>
      <ResourcesCard />
      <DataplaneCard />
      <p className="gc-note">{t('overview.attribution')}</p>
    </div>
  )
}

interface Resources {
  uptime_seconds: number
  cpus: number
  load: [number, number, number]
  mem_total_bytes: number
  mem_available_bytes: number
  mem_used_pct: number
  hugepages_total: number
  disks: Array<{
    path: string
    total_bytes: number
    used_bytes: number
    free_bytes: number
    used_pct: number
  }>
}

function Meter({ pct, label }: { pct: number; label: string }) {
  const tone =
    pct >= 90
      ? 'var(--color-danger, #c62828)'
      : pct >= 75
        ? 'var(--color-warning, #b26a00)'
        : 'var(--color-accent, #0b5bd3)'
  return (
    <div
      role="meter"
      aria-label={label}
      aria-valuenow={Math.round(pct)}
      aria-valuemin={0}
      aria-valuemax={100}
      style={{
        height: 8,
        borderRadius: 4,
        background: 'var(--color-border, #d9dee6)',
        overflow: 'hidden',
        marginTop: 4,
      }}
    >
      <div style={{ width: `${Math.min(100, pct)}%`, height: '100%', background: tone }} />
    </div>
  )
}

function uptime(s: number): string {
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  return d > 0 ? t('overview.uptimeDays', { d, h }) : t('overview.uptimeHours', { h, m })
}

/** Host resources (SYS-02): load, memory and the filesystems the appliance writes to. */
function ResourcesCard() {
  const q = useQuery({
    queryKey: ['system', 'resources'],
    queryFn: () => api<Resources>('/api/v1/system/resources'),
    refetchInterval: 30_000,
    retry: false,
  })
  const r = q.data
  return (
    <Card title={t('overview.resources')} subtitle={t('overview.resourcesSub')}>
      {q.isError && <Alert tone="warning">{errorMessage(q.error)}</Alert>}
      {r && (
        <dl className="gc-kv">
          <dt>{t('overview.uptime')}</dt>
          <dd>{uptime(r.uptime_seconds)}</dd>
          <dt>{t('overview.load')}</dt>
          <dd>
            {r.load.map((l) => l.toFixed(2)).join(' / ')}{' '}
            <span className="gc-note">{t('overview.loadOf', { n: r.cpus })}</span>
          </dd>
          <dt>{t('overview.memory')}</dt>
          <dd>
            {formatBytes(r.mem_total_bytes - r.mem_available_bytes)} /{' '}
            {formatBytes(r.mem_total_bytes)} ({r.mem_used_pct.toFixed(0)} %)
            <Meter pct={r.mem_used_pct} label={t('overview.memory')} />
          </dd>
          {r.disks.map((d) => (
            <Fragment key={d.path}>
              <dt>
                {t('overview.disk')} <code>{d.path}</code>
              </dt>
              <dd>
                {t('overview.diskFree', {
                  free: formatBytes(d.free_bytes),
                  total: formatBytes(d.total_bytes),
                })}{' '}
                ({d.used_pct.toFixed(0)} % {t('overview.used')})
                <Meter pct={d.used_pct} label={`${t('overview.disk')} ${d.path}`} />
              </dd>
            </Fragment>
          ))}
        </dl>
      )}
    </Card>
  )
}
