import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { analytics } from '../../api/endpoints'
import type { WebSite } from '../../api/types'
import { Alert, Badge, Card, DataTable, Input, Select } from '../../design/components'
import type { Column } from '../../design/components'
import { formatBytes, formatNumber, t } from '../../i18n'
import { errorMessage } from '../system/util'
import { formatDateTimeMs } from './common'

/** A client's web activity (TEL-14): the sites it visited, with their URL categories
 *  (ADR-0089), newest first. Flows are kept 30 days, so longer windows show 30 days. */
export function ClientWeb({ ip, window }: { ip: string; window: string }) {
  const [text, setText] = useState('')
  const [category, setCategory] = useState('')
  const q = useQuery({
    queryKey: ['analytics', 'client-web', ip, window, text, category],
    queryFn: () => analytics.clientWeb(ip, window, text, category),
    retry: false,
  })
  const d = q.data
  const cols: Column<WebSite>[] = [
    {
      id: 'site',
      header: t('clientWeb.site'),
      accessor: (s) => s.site,
      cell: (s) => (
        <span className="mono" title={s.hosts.join('\n')}>
          {s.site}
        </span>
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
      id: 'last',
      header: t('clientWeb.last'),
      accessor: (s) => s.last,
      cell: (s) => formatDateTimeMs(s.last),
    },
    {
      id: 'first',
      header: t('clientWeb.first'),
      accessor: (s) => s.first,
      cell: (s) => formatDateTimeMs(s.first),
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
      cell: (s) =>
        s.blocked > 0 ? (
          <>
            {formatNumber(s.flows)}{' '}
            <Badge tone="danger">{t('clientWeb.blocked', { n: formatNumber(s.blocked) })}</Badge>
          </>
        ) : (
          formatNumber(s.flows)
        ),
    },
  ]
  return (
    <Card title={t('clientWeb.title')} subtitle={t('clientWeb.subtitle')} flush>
      <div className="gc-toolbar">
        <Input
          label={t('clientWeb.search')}
          value={text}
          onChange={(e) => setText(e.target.value)}
          maxLength={128}
        />
        <Select
          label={t('policy.webCategories')}
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          options={[
            { value: '', label: t('clientWeb.allCategories') },
            ...(d?.categories ?? []).map((c) => ({
              value: c.category,
              label: `${c.category} (${formatBytes(c.bytes)})`,
            })),
            ...(category && !(d?.categories ?? []).some((c) => c.category === category)
              ? [{ value: category, label: category }]
              : []),
          ]}
        />
      </div>
      {q.error && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      {d?.detail_window && <p className="gc-note">{t('clientWeb.detailWindow')}</p>}
      <DataTable
        columns={cols}
        rows={d?.sites ?? []}
        rowKey={(s) => s.site}
        loading={q.isLoading}
        caption={t('clientWeb.title')}
        emptyMessage={t('clientWeb.none')}
      />
    </Card>
  )
}
