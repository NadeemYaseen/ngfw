import { Link } from 'react-router'
import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { downloadCapture } from '../../api/captures'
import { analytics } from '../../api/endpoints'
import { useAuth } from '../../auth/AuthProvider'
import type { AnalyticsClient, AnalyticsSession, AnalyticsUser } from '../../api/types'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Input,
  PageHeader,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { formatBytes, formatNumber, t } from '../../i18n'
import { errorMessage } from '../system/util'
import { endpoint, formatDateTimeMs, protoName, useFilters, WindowSelect } from './common'
import { BlockedClients } from './Blocking'
import { deviceLabel } from './device'
import { NetworkAccess } from './NetworkAccess'
import { LiveClientsView } from './LiveClients'
import { NATLog } from './NATLog'
import { WebReport } from './WebReport'
import { Flows } from './Flows'
import { SavedViews } from './SavedViews'

const VERDICTS = [
  { value: '', label: t('clients.anyVerdict') },
  { value: 'allow', label: 'allow' },
  { value: 'deny', label: 'deny' },
  { value: 'reject', label: 'reject' },
]

/** The filters of the Sessions view, also what a saved view stores. */
const SESSION_FILTERS = ['window', 'ip', 'port', 'app', 'zone', 'verdict', 'user', 'q']

/** How a session ended (ADR-0101). */
const END_REASONS = ['fin', 'rst', 'policy', 'idle', 'timeout']

export function Clients() {
  const { can } = useAuth()
  const f = useFilters({ window: '24h', view: 'clients' })
  const view = f.get('view')
  return (
    <>
      <PageHeader title={t('nav.clients')} subtitle={t('clients.subtitle')} />
      <nav className="gc-subnav" aria-label={t('clients.views')}>
        <a
          href="?view=live"
          className={view === 'live' ? 'is-active' : undefined}
          onClick={(e) => {
            e.preventDefault()
            f.set({ view: 'live', ip: '', port: '', app: '', zone: '', verdict: '', user: '' })
          }}
        >
          {t('clients.live.tab')}
        </a>
        <a
          href="?view=clients"
          className={view === 'clients' ? 'is-active' : undefined}
          onClick={(e) => {
            e.preventDefault()
            f.set({ view: 'clients', ip: '', port: '', app: '', zone: '', verdict: '', user: '' })
          }}
        >
          {t('clients.clients')}
        </a>
        <a
          href="?view=users"
          className={view === 'users' ? 'is-active' : undefined}
          onClick={(e) => {
            e.preventDefault()
            f.set({ view: 'users', ip: '', port: '', app: '', zone: '', verdict: '', user: '' })
          }}
        >
          {t('clients.users')}
        </a>
        <a
          href="?view=sessions"
          className={view === 'sessions' ? 'is-active' : undefined}
          onClick={(e) => {
            e.preventDefault()
            f.set({ view: 'sessions' })
          }}
        >
          {t('clients.sessions')}
        </a>
        <a
          href="?view=flows"
          className={view === 'flows' ? 'is-active' : undefined}
          onClick={(e) => {
            e.preventDefault()
            f.set({ view: 'flows' })
          }}
        >
          {t('flows.tab')}
        </a>
        <a
          href="?view=web"
          className={view === 'web' ? 'is-active' : undefined}
          onClick={(e) => {
            e.preventDefault()
            f.set({ view: 'web', ip: '', port: '', app: '', verdict: '' })
          }}
        >
          {t('webReport.tab')}
        </a>
        <a
          href="?view=blocked"
          className={view === 'blocked' ? 'is-active' : undefined}
          onClick={(e) => {
            e.preventDefault()
            f.set({ view: 'blocked' })
          }}
        >
          {t('block.tab')}
        </a>
        <a
          href="?view=access"
          className={view === 'access' ? 'is-active' : undefined}
          onClick={(e) => {
            e.preventDefault()
            f.set({ view: 'access' })
          }}
        >
          {t('access.tab')}
        </a>
        {can('ipdr:use') && (
          <a
            href="?view=nat"
            className={view === 'nat' ? 'is-active' : undefined}
            onClick={(e) => {
              e.preventDefault()
              f.set({ view: 'nat' })
            }}
          >
            {t('clients.natLog')}
          </a>
        )}
      </nav>
      {view === 'live' ? (
        <LiveClientsView />
      ) : view === 'web' ? (
        <WebReport filters={f} />
      ) : view === 'blocked' ? (
        <BlockedClients />
      ) : view === 'access' ? (
        <NetworkAccess />
      ) : view === 'sessions' ? (
        <Sessions filters={f} />
      ) : view === 'flows' ? (
        <Flows filters={f} />
      ) : view === 'nat' && can('ipdr:use') ? (
        <NATLog filters={f} />
      ) : view === 'users' ? (
        <UserList filters={f} />
      ) : (
        <ClientList filters={f} />
      )}
    </>
  )
}

type Filters = ReturnType<typeof useFilters>

function ClientList({ filters: f }: { filters: Filters }) {
  const query = f.query(['window', 'q'])
  const q = useQuery({
    queryKey: ['analytics', 'clients', query],
    queryFn: () => analytics.clients(query),
    retry: false,
  })
  const columns: Column<AnalyticsClient>[] = [
    {
      id: 'ip',
      header: t('clients.address'),
      accessor: (c) => c.ip,
      sortable: true,
      cell: (c) => (
        <Button
          variant="ghost"
          size="sm"
          onClick={() => f.set({ view: 'sessions', ip: c.ip })}
          aria-label={t('clients.sessionsOf', { ip: c.ip })}
        >
          <span className="mono">{c.ip}</span>
        </Button>
      ),
    },
    {
      id: 'host',
      header: t('clients.host'),
      accessor: (c) => c.hostname,
      sortable: true,
      cell: (c) => (
        <Link
          to={`/clients/${encodeURIComponent(c.ip)}?window=${f.get('window')}`}
          aria-label={t('clients.detailsOf', { ip: c.ip })}
          title={
            c.dhcp_hostname && c.dhcp_hostname !== c.hostname
              ? t('clients.dhcpName', { name: c.dhcp_hostname })
              : undefined
          }
        >
          {c.hostname || c.dhcp_hostname || t('clients.details')}
        </Link>
      ),
    },
    {
      id: 'device',
      header: t('clients.device'),
      accessor: (c) => deviceLabel(c.device_type, c.os, c.vendor),
      sortable: true,
      cell: (c) => deviceLabel(c.device_type, c.os, c.vendor) || '—',
    },
    {
      id: 'user',
      header: t('clients.user'),
      accessor: (c) => c.user,
      sortable: true,
      cell: (c) => c.user || '—',
    },
    {
      id: 'mac',
      header: 'MAC',
      accessor: (c) => c.mac,
      cell: (c) => <span className="mono">{c.mac}</span>,
    },
    {
      id: 'bytes',
      header: t('table.bytes'),
      accessor: (c) => c.bytes,
      numeric: true,
      sortable: true,
      cell: (c) => formatBytes(c.bytes),
    },
    {
      id: 'flows',
      header: t('dashboard.flows'),
      accessor: (c) => c.flows,
      numeric: true,
      sortable: true,
      cell: (c) => formatNumber(c.flows),
    },
    { id: 'apps', header: t('policy.apps'), accessor: (c) => c.apps, numeric: true },
    { id: 'top', header: t('clients.topApp'), accessor: (c) => c.top_app },
    {
      id: 'seen',
      header: t('users.lastSeen'),
      accessor: (c) => c.last_seen,
      sortable: true,
      cell: (c) => formatDateTimeMs(c.last_seen),
    },
  ]
  return (
    <>
      <Card>
        <div className="gc-form__row">
          <WindowSelect value={f.get('window')} onChange={(v) => f.set({ window: v })} />
          <Input
            label={t('clients.search')}
            value={f.get('q')}
            onChange={(e) => f.set({ q: e.target.value })}
            placeholder={t('clients.searchHint')}
          />
        </div>
      </Card>
      {q.isError && (
        <Alert tone="info" title={t('dashboard.unavailableTitle')}>
          {errorMessage(q.error)}
        </Alert>
      )}
      <Card title={t('clients.clients')} flush>
        <DataTable
          columns={columns}
          rows={q.data?.clients ?? []}
          rowKey={(c) => c.ip}
          caption={t('clients.clients')}
          loading={q.isLoading}
          emptyMessage={t('clients.none')}
          initialSort={{ column: 'bytes', dir: 'desc' }}
        />
      </Card>
    </>
  )
}

function Sessions({ filters: f }: { filters: Filters }) {
  const [before, setBefore] = useState<number | undefined>()
  const canCapture = useAuth().can('capture:read')
  const [pcap, setPcap] = useState<{ busy?: string; error?: string }>({})
  const download = async (id: string) => {
    setPcap({ busy: id })
    try {
      await downloadCapture(id)
      setPcap({})
    } catch (e) {
      setPcap({ error: errorMessage(e) })
    }
  }
  const query = { ...f.query(SESSION_FILTERS), before }
  const q = useQuery({
    queryKey: ['analytics', 'sessions', query],
    queryFn: () => analytics.sessions(query),
    retry: false,
  })
  const reset = (patch: Record<string, string>) => {
    setBefore(undefined)
    f.set(patch)
  }
  const columns: Column<AnalyticsSession>[] = [
    {
      id: 'start',
      header: t('clients.start'),
      accessor: (s) => s.start,
      cell: (s) => <span className="mono">{formatDateTimeMs(s.start)}</span>,
      width: 170,
    },
    {
      id: 'flow',
      header: t('threats.flow'),
      accessor: (s) => s.src,
      cell: (s) => (
        <span className="mono">
          {protoName(s.proto)} {endpoint(s.src, s.src_port)} → {endpoint(s.dst, s.dst_port)}
        </span>
      ),
    },
    {
      id: 'public',
      header: t('clients.public'),
      accessor: (s) => s.nat_src,
      cell: (s) => (s.nat_src ? <span className="mono">{s.nat_src}</span> : '—'),
    },
    {
      id: 'client',
      header: t('clients.host'),
      accessor: (s) => s.client_host || s.client_mac,
      cell: (s) => s.client_host || <span className="mono">{s.client_mac}</span>,
    },
    {
      id: 'user',
      header: t('clients.user'),
      accessor: (s) => s.client_user,
      cell: (s) => s.client_user || '—',
    },
    {
      id: 'app',
      header: t('table.app'),
      accessor: (s) => s.app,
      cell: (s) => (
        <span>
          {s.app || '—'}
          {s.sni && <span className="gc-note"> {s.sni}</span>}
        </span>
      ),
    },
    {
      id: 'zones',
      header: t('policy.fromTo'),
      accessor: (s) => `${s.in_zone}>${s.out_zone}`,
      cell: (s) => (
        <span className="mono">
          {s.in_zone} → {s.out_zone}
        </span>
      ),
    },
    {
      id: 'verdict',
      header: t('clients.verdict'),
      accessor: (s) => s.verdict,
      cell: (s) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          <Badge tone={s.verdict === 'allow' ? 'success' : 'danger'}>{s.verdict}</Badge>
          {s.ids_alert_count > 0 && (
            <Badge tone={s.ips_action === 'drop' ? 'danger' : 'warning'}>
              {t('clients.alerts', { n: s.ids_alert_count })}
            </Badge>
          )}
          {!s.closed && <Badge tone="info">{t('clients.open')}</Badge>}
          {s.capture_ref && canCapture && (
            <Button
              size="sm"
              variant="ghost"
              disabled={pcap.busy === s.session_id}
              aria-label={t('capture.downloadNamed', { id: s.session_id })}
              onClick={() => void download(s.session_id)}
            >
              pcap
            </Button>
          )}
          {!!s.closed && END_REASONS.includes(s.close_reason) && (
            <span title={t(`session.endHint.${s.close_reason}` as 'session.endHint.fin')}>
              <Badge>{t(`session.end.${s.close_reason}` as 'session.end.fin')}</Badge>
            </span>
          )}
        </span>
      ),
    },
    {
      id: 'bytes',
      header: t('table.bytes'),
      accessor: (s) => s.bytes_fwd + s.bytes_rev,
      numeric: true,
      cell: (s) => `${formatBytes(s.bytes_fwd)} / ${formatBytes(s.bytes_rev)}`,
    },
    {
      id: 'rule',
      header: t('clients.rule'),
      accessor: (s) => s.rule_name,
      cell: (s) => s.rule_name || '—',
    },
    {
      id: 'records',
      header: '',
      accessor: (s) => s.session_id,
      cell: (s) => (
        <Link
          to={`/clients?view=flows&ip=${encodeURIComponent(s.src)}&port=${s.src_port}&window=${
            ['30d', '365d', 'all'].includes(f.get('window')) ? '7d' : f.get('window') || '24h'
          }`}
          aria-label={t('flows.ofSession', { flow: endpoint(s.src, s.src_port) })}
        >
          {t('flows.records')}
        </Link>
      ),
    },
  ]
  return (
    <>
      <Card>
        <div className="gc-form__row">
          <WindowSelect
            value={f.get('window')}
            onChange={(v) => reset({ window: v })}
            long={!!f.get('ip')}
          />
          <Input
            label={t('threats.ip')}
            value={f.get('ip')}
            onChange={(e) => {
              const ip = e.target.value.trim()
              // The long periods exist for one client's sessions only.
              const long = ['30d', '365d', 'all'].includes(f.get('window'))
              reset(ip || !long ? { ip } : { ip, window: '24h' })
            }}
          />
          <Input
            label={t('clients.port')}
            inputMode="numeric"
            value={f.get('port')}
            onChange={(e) => reset({ port: e.target.value.replace(/\D/g, '') })}
          />
          <Input
            label={t('table.app')}
            value={f.get('app')}
            onChange={(e) => reset({ app: e.target.value })}
          />
          <Input
            label={t('clients.user')}
            value={f.get('user')}
            onChange={(e) => reset({ user: e.target.value.trim() })}
          />
          <Select
            label={t('clients.verdict')}
            value={f.get('verdict')}
            onChange={(e) => reset({ verdict: e.target.value })}
            options={VERDICTS}
          />
          <Input
            label={t('clients.sessionSearch')}
            value={f.get('q')}
            onChange={(e) => reset({ q: e.target.value })}
            placeholder={t('clients.sessionSearchHint')}
          />
        </div>
        <SavedViews
          view="sessions"
          current={
            Object.fromEntries(
              SESSION_FILTERS.map((k) => [k, f.get(k)]).filter(([, v]) => v),
            ) as Record<string, string>
          }
          apply={(p) => reset(Object.fromEntries(SESSION_FILTERS.map((k) => [k, p[k] ?? ''])))}
        />
      </Card>
      {q.isError && (
        <Alert tone="info" title={t('dashboard.unavailableTitle')}>
          {errorMessage(q.error)}
        </Alert>
      )}
      {pcap.error && <Alert tone="danger">{pcap.error}</Alert>}
      <Card title={t('clients.sessions')} flush>
        <DataTable
          columns={columns}
          rows={q.data?.sessions ?? []}
          rowKey={(s) => s.session_id}
          caption={t('clients.sessions')}
          loading={q.isLoading}
          emptyMessage={t('clients.noSessions')}
        />
      </Card>
      <div className="gc-form__actions" style={{ marginTop: 'var(--space-3)' }}>
        {before && <Button onClick={() => setBefore(undefined)}>{t('threats.newest')}</Button>}
        {q.data?.next_before && (
          <Button onClick={() => setBefore(q.data!.next_before)}>{t('audit.older')}</Button>
        )}
      </div>
    </>
  )
}

/** Users seen in the window's traffic (ADR-0055): the user stamped on each flow by the identity
 *  sources (RADIUS accounting). Each user links to their page (TEL-07). */
function UserList({ filters: f }: { filters: Filters }) {
  const query = f.query(['window', 'q'])
  const q = useQuery({
    queryKey: ['analytics', 'users', query],
    queryFn: () => analytics.users(query),
    retry: false,
  })
  const columns: Column<AnalyticsUser>[] = [
    {
      id: 'user',
      header: t('clients.user'),
      accessor: (u) => u.user,
      sortable: true,
      cell: (u) => (
        <Link
          to={`/clients/users/${encodeURIComponent(u.user)}?window=${f.get('window') || '24h'}`}
        >
          {u.user}
        </Link>
      ),
    },
    {
      id: 'addresses',
      header: t('clients.addresses'),
      accessor: (u) => u.addresses.join(' '),
      cell: (u) => <span className="mono">{u.addresses.join(', ')}</span>,
    },
    {
      id: 'bytes',
      header: t('table.bytes'),
      accessor: (u) => u.bytes,
      numeric: true,
      sortable: true,
      cell: (u) => formatBytes(u.bytes),
    },
    {
      id: 'flows',
      header: t('dashboard.flows'),
      accessor: (u) => u.flows,
      numeric: true,
      sortable: true,
      cell: (u) => formatNumber(u.flows),
    },
    { id: 'top', header: t('clients.topApp'), accessor: (u) => u.top_app },
    {
      id: 'seen',
      header: t('users.lastSeen'),
      accessor: (u) => u.last_seen,
      sortable: true,
      cell: (u) => formatDateTimeMs(u.last_seen),
    },
  ]
  return (
    <>
      <Card>
        <div className="gc-form__row">
          <WindowSelect value={f.get('window')} onChange={(v) => f.set({ window: v })} />
          <Input
            label={t('clients.search')}
            value={f.get('q')}
            onChange={(e) => f.set({ q: e.target.value })}
            placeholder={t('clients.userSearchHint')}
          />
        </div>
      </Card>
      {q.isError && (
        <Alert tone="info" title={t('dashboard.unavailableTitle')}>
          {errorMessage(q.error)}
        </Alert>
      )}
      <Card title={t('clients.users')} subtitle={t('clients.usersSub')} flush>
        <DataTable
          columns={columns}
          rows={q.data?.users ?? []}
          rowKey={(u) => u.user}
          caption={t('clients.users')}
          loading={q.isLoading}
          emptyMessage={t('clients.noUsers')}
          initialSort={{ column: 'bytes', dir: 'desc' }}
        />
      </Card>
    </>
  )
}
