import { useURLCategories } from '../../api/hooks'
import type { URLCatalogEntry, URLCategory } from '../../api/types'
import type { Policy } from '../../api/policy'
import { Alert, Badge, Card, DataTable } from '../../design/components'
import type { Column } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { useAuth } from '../../auth/AuthProvider'

interface Row {
  name: string
  entry?: URLCatalogEntry
  status?: URLCategory
  objects: string[]
}

/** App objects naming each web category. */
function webCategoryUsers(policy: Policy): Map<string, string[]> {
  const out = new Map<string, string[]>()
  for (const o of policy.app_objects ?? [])
    for (const c of o.web_categories ?? []) out.set(c, [...(out.get(c) ?? []), o.name])
  return out
}

/** URL categories (DPI-09, ADR-0089): the UT1 lists app objects name, their state, and the
 *  database the data plane uses. */
export function WebCategories({ policy }: { policy: Policy }) {
  const canRead = useAuth().can('analytics:read')
  const q = useURLCategories(canRead)
  const users = webCategoryUsers(policy)
  const catalog = new Map((q.data?.catalog ?? []).map((e) => [e.name, e]))
  const status = new Map((q.data?.in_use ?? []).map((s) => [s.name, s]))
  const rows: Row[] = [...users.keys()].sort().map((name) => ({
    name,
    entry: catalog.get(name),
    status: status.get(name),
    objects: users.get(name) ?? [],
  }))
  const db = q.data?.database
  const columns: Column<Row>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.name,
      sortable: true,
      cell: (r) => <span className="mono">{r.name}</span>,
    },
    {
      id: 'desc',
      header: t('network.description'),
      accessor: (r) => r.entry?.description ?? '',
    },
    {
      id: 'domains',
      header: t('policy.webDomains'),
      numeric: true,
      accessor: (r) => r.status?.domains ?? 0,
      cell: (r) => (r.status?.domains ? formatNumber(r.status.domains) : '—'),
    },
    {
      id: 'used',
      header: t('policy.usedBy'),
      accessor: (r) => r.objects.join(', '),
      cell: (r) => <span className="mono">{r.objects.join(', ')}</span>,
    },
    {
      id: 'state',
      header: t('policy.feedState'),
      accessor: (r) => r.status?.error ?? '',
      cell: (r) => {
        const s = r.status
        if (!s) return '—'
        if (s.error)
          return (
            <span title={s.error}>
              <Badge tone={s.domains > 0 ? 'warning' : 'danger'}>
                {s.domains > 0 ? t('policy.threatFeedStale') : t('policy.feedError')}
              </Badge>{' '}
              {s.error}
            </span>
          )
        if (!s.checked) return <Badge>{t('policy.feedPending')}</Badge>
        return (
          <span title={new Date(s.checked).toLocaleString()}>
            <Badge tone="success">{t('policy.feedOk')}</Badge>
            {s.updated &&
              ` ${t('policy.threatFeedChanged', { when: new Date(s.updated).toLocaleString() })}`}
          </span>
        )
      },
    },
    {
      id: 'dns',
      header: t('policy.webDNS'),
      accessor: (r) => r.status?.dns ?? '',
      cell: (r) => {
        const d = r.status?.dns
        if (!d) return <span title={t('policy.webDNSOffHint')}>{t('policy.webDNSOff')}</span>
        if (d === 'enforced') return <Badge tone="success">{t('policy.webDNSEnforced')}</Badge>
        if (d === 'too_large')
          return (
            <span title={t('policy.webDNSTooLargeHint')}>
              <Badge tone="warning">{t('policy.webDNSTooLarge')}</Badge>
            </span>
          )
        return <Badge>{t('policy.feedPending')}</Badge>
      },
    },
  ]
  return (
    <Card title={t('policy.webCategories')} subtitle={t('policy.webCategoriesSub')}>
      {q.data?.note && <Alert tone="info">{q.data.note}</Alert>}
      {db?.error && <Alert tone="warning">{db.error}</Alert>}
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r) => r.name}
        caption={t('policy.webCategories')}
        emptyMessage={t('policy.noWebCategories')}
      />
      {db && db.domains > 0 && (
        <p className="gc-note">
          {t('policy.webDatabase', {
            domains: formatNumber(db.domains),
            n: db.categories.length,
            when: db.built ? new Date(db.built).toLocaleString() : '—',
          })}
        </p>
      )}
      <p className="gc-note">{q.data?.attribution ?? t('policy.webAttribution')}</p>
    </Card>
  )
}
