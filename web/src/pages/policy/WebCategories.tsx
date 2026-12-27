import { useState } from 'react'
import { useURLCategories } from '../../api/hooks'
import type { ApplianceConfig, PatchOp } from '../../api/appconfig'
import type { URLCatalogEntry, URLCategory } from '../../api/types'
import type { Policy } from '../../api/policy'
import { Alert, Badge, Button, Card, DataTable, Select } from '../../design/components'
import type { Column } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { useAuth } from '../../auth/AuthProvider'
import { useCanEdit, useSave } from '../network/shared'

/** A suggested set of reporting categories: everyday kinds of site, each list of moderate size
 *  (adult and porn, with millions of domains, are left to the administrator). */
const COMMON_REPORT_CATEGORIES = [
  'ai',
  'audio-video',
  'bank',
  'chat',
  'dating',
  'download',
  'filehosting',
  'financial',
  'forums',
  'gambling',
  'games',
  'jobsearch',
  'malware',
  'phishing',
  'press',
  'radio',
  'remote-control',
  'shopping',
  'social_networks',
  'sports',
  'update',
  'vpn',
  'webmail',
]

/** The JSON Patch that sets security.url_categories.report. */
function reportPatch(config: ApplianceConfig, next: string[]): PatchOp[] {
  if (!config.security)
    return [{ op: 'add', path: '/security', value: { url_categories: { report: next } } }]
  if (!config.security.url_categories)
    return [{ op: 'add', path: '/security/url_categories', value: { report: next } }]
  if (next.length === 0)
    return config.security.url_categories.report
      ? [{ op: 'remove', path: '/security/url_categories/report' }]
      : []
  return [{ op: 'add', path: '/security/url_categories/report', value: next }]
}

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
export function WebCategories({ policy, config }: { policy: Policy; config: ApplianceConfig }) {
  const canRead = useAuth().can('analytics:read')
  const canEdit = useCanEdit()
  const q = useURLCategories(canRead)
  const users = webCategoryUsers(policy)
  const report = config.security?.url_categories?.report ?? []
  for (const c of report) users.set(c, [...(users.get(c) ?? [])])
  const catalog = new Map((q.data?.catalog ?? []).map((e) => [e.name, e]))
  const status = new Map((q.data?.in_use ?? []).map((s) => [s.name, s]))
  const { save, busy, error } = useSave()
  const [pick, setPick] = useState('')
  const setReport = (next: string[]) => {
    const ops = reportPatch(config, [...new Set(next)].sort())
    if (ops.length) save(ops)
  }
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
      cell: (r) => (
        <>
          <span className="mono">{r.objects.join(', ')}</span>
          {report.includes(r.name) && (
            <>
              {' '}
              <Badge>{t('policy.webReportOnly')}</Badge>
              {canEdit && (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={busy}
                  aria-label={t('policy.webReportRemove', { name: r.name })}
                  onClick={() => setReport(report.filter((c) => c !== r.name))}
                >
                  {t('common.delete')}
                </Button>
              )}
            </>
          )}
        </>
      ),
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
      <h4>{t('policy.webReportTitle')}</h4>
      <p className="gc-note">{t('policy.webReportNote')}</p>
      {error && <Alert tone="danger">{error}</Alert>}
      {canEdit && (
        <div className="gc-form__row" style={{ alignItems: 'end' }}>
          <Select
            label={t('policy.webReportAdd')}
            value={pick}
            onChange={(e) => setPick(e.target.value)}
            options={[
              { value: '', label: t('policy.webReportPick') },
              ...(q.data?.catalog ?? [])
                .filter((e) => !users.has(e.name))
                .map((e) => ({ value: e.name, label: `${e.name}: ${e.description}` })),
            ]}
          />
          <Button
            size="sm"
            disabled={!pick || busy}
            onClick={() => {
              setReport([...report, pick])
              setPick('')
            }}
          >
            {t('policy.webReportAddButton')}
          </Button>
          <Button
            size="sm"
            disabled={busy || COMMON_REPORT_CATEGORIES.every((c) => users.has(c))}
            onClick={() =>
              setReport([...report, ...COMMON_REPORT_CATEGORIES.filter((c) => !users.has(c))])
            }
          >
            {t('policy.webReportCommon')}
          </Button>
        </div>
      )}
      <p className="gc-note">{q.data?.attribution ?? t('policy.webAttribution')}</p>
    </Card>
  )
}
