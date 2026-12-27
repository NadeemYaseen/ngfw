import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router'
import { analytics } from '../../api/endpoints'
import type { WebReportCategory, WebReportClient, WebReportSite } from '../../api/types'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Input,
  Select,
  StatTile,
} from '../../design/components'
import type { Column } from '../../design/components'
import { formatBytes, formatNumber, t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { errorMessage } from '../system/util'
import { formatDateTimeMs, useFilters } from './common'

type Filters = ReturnType<typeof useFilters>

/** The appliance-wide web report's periods (the agent's WebReportWindows). */
const WEB_WINDOWS = ['24h', '7d', '30d', '90d', '365d'].map((w) => ({
  value: w,
  label: t(`dashboard.window.${w}` as MessageKey),
}))

const blockedCell = (n: number, blocked: number) =>
  blocked > 0 ? (
    <>
      {formatNumber(n)}{' '}
      <Badge tone="danger">{t('clientWeb.blocked', { n: formatNumber(blocked) })}</Badge>
    </>
  ) : (
    formatNumber(n)
  )

/** Web activity of all clients (TEL-14): sites and URL categories by traffic from the hourly
 *  site summary, and who visited a site. */
export function WebReport({ filters: f }: { filters: Filters }) {
  const window = WEB_WINDOWS.some((w) => w.value === f.get('window')) ? f.get('window') : '24h'
  const site = f.get('site')
  const query = { window, ...f.query(['q', 'category', 'zone', 'user', 'site']) }
  const q = useQuery({
    queryKey: ['analytics', 'web', query],
    queryFn: () => analytics.web(query),
    retry: false,
  })
  const d = q.data
  const siteCols: Column<WebReportSite>[] = [
    {
      id: 'site',
      header: t('clientWeb.site'),
      accessor: (s) => s.site,
      cell: (s) => (
        <Button
          variant="ghost"
          size="sm"
          className="mono"
          aria-label={t('webReport.whoVisited', { site: s.site })}
          onClick={() => f.set({ site: s.site })}
        >
          {s.site}
        </Button>
      ),
    },
    {
      id: 'cats',
      header: t('policy.webCategories'),
      accessor: (s) => s.categories.join(', '),
      cell: (s) => (
        <span style={{ display: 'inline-flex', gap: 4, flexWrap: 'wrap' }}>
          {s.categories.map((c) => (
            <Badge key={c}>{c}</Badge>
          ))}
        </span>
      ),
    },
    {
      id: 'clients',
      header: t('webReport.clients'),
      numeric: true,
      accessor: (s) => s.clients,
      cell: (s) => formatNumber(s.clients),
    },
    {
      id: 'users',
      header: t('webReport.users'),
      numeric: true,
      accessor: (s) => s.users,
      cell: (s) => formatNumber(s.users),
    },
    {
      id: 'bytes',
      header: t('clientWeb.volume'),
      numeric: true,
      accessor: (s) => s.bytes,
      cell: (s) => formatBytes(s.bytes),
    },
    {
      id: 'flows',
      header: t('clientWeb.connections'),
      numeric: true,
      accessor: (s) => s.flows,
      cell: (s) => blockedCell(s.flows, s.blocked),
    },
    {
      id: 'last',
      header: t('webReport.lastHour'),
      accessor: (s) => s.last,
      cell: (s) => formatDateTimeMs(s.last),
    },
  ]
  const catCols: Column<WebReportCategory>[] = [
    {
      id: 'cat',
      header: t('policy.webCategories'),
      accessor: (c) => c.category,
      cell: (c) => (
        <Button variant="ghost" size="sm" onClick={() => f.set({ category: c.category })}>
          {c.category}
        </Button>
      ),
    },
    {
      id: 'sites',
      header: t('webReport.sites'),
      numeric: true,
      accessor: (c) => c.sites,
      cell: (c) => formatNumber(c.sites),
    },
    {
      id: 'clients',
      header: t('webReport.clients'),
      numeric: true,
      accessor: (c) => c.clients,
      cell: (c) => formatNumber(c.clients),
    },
    {
      id: 'bytes',
      header: t('clientWeb.volume'),
      numeric: true,
      accessor: (c) => c.bytes,
      cell: (c) => formatBytes(c.bytes),
    },
    {
      id: 'blocked',
      header: t('webReport.blocked'),
      numeric: true,
      accessor: (c) => c.blocked,
      cell: (c) => formatNumber(c.blocked),
    },
  ]
  const clientCols: Column<WebReportClient>[] = [
    {
      id: 'ip',
      header: t('webReport.client'),
      accessor: (c) => c.ip,
      cell: (c) => (
        <Link className="mono" to={`/clients/${encodeURIComponent(c.ip)}`}>
          {c.ip}
        </Link>
      ),
    },
    { id: 'user', header: t('webReport.user'), accessor: (c) => c.user },
    {
      id: 'bytes',
      header: t('clientWeb.volume'),
      numeric: true,
      accessor: (c) => c.bytes,
      cell: (c) => formatBytes(c.bytes),
    },
    {
      id: 'flows',
      header: t('clientWeb.connections'),
      numeric: true,
      accessor: (c) => c.flows,
      cell: (c) => blockedCell(c.flows, c.blocked),
    },
    {
      id: 'first',
      header: t('webReport.firstHour'),
      accessor: (c) => c.first,
      cell: (c) => formatDateTimeMs(c.first),
    },
    {
      id: 'last',
      header: t('webReport.lastHour'),
      accessor: (c) => c.last,
      cell: (c) => formatDateTimeMs(c.last),
    },
  ]
  return (
    <div className="gc-stack">
      <div className="gc-toolbar">
        <Select
          label={t('dashboard.window')}
          value={window}
          onChange={(e) => f.set({ window: e.target.value })}
          options={WEB_WINDOWS}
        />
        <Input
          label={t('clientWeb.search')}
          value={f.get('q')}
          onChange={(e) => f.set({ q: e.target.value })}
          maxLength={128}
        />
        <Select
          label={t('policy.webCategories')}
          value={f.get('category')}
          onChange={(e) => f.set({ category: e.target.value })}
          options={[
            { value: '', label: t('clientWeb.allCategories') },
            ...(d?.categories ?? []).map((c) => ({ value: c.category, label: c.category })),
            ...(f.get('category') &&
            !(d?.categories ?? []).some((c) => c.category === f.get('category'))
              ? [{ value: f.get('category'), label: f.get('category') }]
              : []),
          ]}
        />
        <Input
          label={t('dashboard.zone')}
          value={f.get('zone')}
          onChange={(e) => f.set({ zone: e.target.value })}
          maxLength={64}
        />
        <Input
          label={t('webReport.user')}
          value={f.get('user')}
          onChange={(e) => f.set({ user: e.target.value })}
          maxLength={128}
        />
      </div>
      {q.error && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      <div className="gc-grid gc-grid--stats">
        <StatTile
          label={t('webReport.sites')}
          value={formatNumber(d?.totals.sites ?? 0)}
          loading={q.isLoading}
        />
        <StatTile
          label={t('webReport.clients')}
          value={formatNumber(d?.totals.clients ?? 0)}
          loading={q.isLoading}
        />
        <StatTile
          label={t('clientWeb.volume')}
          value={formatBytes(d?.totals.bytes ?? 0)}
          loading={q.isLoading}
        />
        <StatTile
          label={t('webReport.blocked')}
          value={formatNumber(d?.totals.blocked ?? 0)}
          loading={q.isLoading}
        />
      </div>
      {site && (
        <Card
          title={t('webReport.clientsOf', { site })}
          subtitle={t('webReport.clientsOfNote')}
          actions={
            <Button size="sm" onClick={() => f.set({ site: '' })}>
              {t('webReport.clearSite')}
            </Button>
          }
          flush
        >
          <DataTable
            columns={clientCols}
            rows={d?.clients ?? []}
            rowKey={(c) => c.ip}
            loading={q.isLoading}
            caption={t('webReport.clientsOf', { site })}
            emptyMessage={t('webReport.noClients')}
          />
        </Card>
      )}
      <Card title={t('webReport.title')} subtitle={t('webReport.subtitle')} flush>
        <DataTable
          columns={siteCols}
          rows={d?.sites ?? []}
          rowKey={(s) => s.site}
          loading={q.isLoading}
          caption={t('webReport.title')}
          emptyMessage={t('clientWeb.none')}
        />
      </Card>
      <Card title={t('webReport.categories')} flush>
        <DataTable
          columns={catCols}
          rows={d?.categories ?? []}
          rowKey={(c) => c.category}
          loading={q.isLoading}
          caption={t('webReport.categories')}
          emptyMessage={t('webReport.noCategories')}
        />
      </Card>
    </div>
  )
}
