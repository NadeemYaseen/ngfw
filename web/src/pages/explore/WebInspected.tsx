import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router'
import { analytics } from '../../api/endpoints'
import type { WebInspectedRecord } from '../../api/endpoints'
import { Alert, Badge, Card, DataTable, Input } from '../../design/components'
import type { BadgeTone, Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from '../system/util'
import { formatDateTimeMs } from './common'

const TONE: Record<string, BadgeTone> = { decrypt: 'info', bypass: 'neutral', block: 'danger' }

/** What TLS inspection did (DPI-10, ADR-0181 §6): connections passed through (and why),
 *  refused or decrypted, and the decrypted requests. With ip, only that client's. */
export function WebInspected({ window, ip }: { window: string; ip?: string }) {
  const [text, setText] = useState('')
  const q = useQuery({
    queryKey: ['analytics', 'web-inspected', window, ip ?? '', text],
    queryFn: () => analytics.webInspected(window, ip, text),
    retry: false,
  })
  const d = q.data
  const cols: Column<WebInspectedRecord>[] = [
    {
      id: 'ts',
      header: t('tlsLog.time'),
      accessor: (r) => r.ts,
      cell: (r) => formatDateTimeMs(r.ts),
    },
    ...(ip
      ? []
      : [
          {
            id: 'client',
            header: t('tlsLog.client'),
            accessor: (r: WebInspectedRecord) => r.client,
            cell: (r: WebInspectedRecord) => (
              <Link className="mono" to={`/clients/${encodeURIComponent(r.client)}`}>
                {r.client}
              </Link>
            ),
          },
        ]),
    {
      id: 'what',
      header: t('tlsLog.what'),
      accessor: (r) => r.url || r.sni,
      cell: (r) =>
        r.method ? (
          <span className="mono">
            {r.method} {r.url}
          </span>
        ) : (
          <span className="mono">{r.sni || r.server}</span>
        ),
    },
    {
      id: 'action',
      header: t('tlsLog.action'),
      accessor: (r) => r.action,
      cell: (r) =>
        r.method ? (
          <span>{r.status ?? ''}</span>
        ) : (
          <span title={r.reason}>
            <Badge tone={TONE[r.action] ?? 'neutral'}>
              {t(`tlsLog.action.${r.action}` as 'tlsLog.action.decrypt')}
            </Badge>
            {r.category ? ` ${r.category}` : r.reason ? ` ${r.reason}` : ''}
          </span>
        ),
    },
  ]
  return (
    <Card title={t('tlsLog.title')} subtitle={t('tlsLog.subtitle')} flush>
      <div className="gc-toolbar">
        <Input
          label={t('tlsLog.search')}
          value={text}
          onChange={(e) => setText(e.target.value)}
          maxLength={128}
        />
        {(d?.actions ?? []).map((a) => (
          <Badge key={a.key} tone={TONE[a.key] ?? 'neutral'}>
            {t(`tlsLog.action.${a.key}` as 'tlsLog.action.decrypt')}: {a.connections}
          </Badge>
        ))}
      </div>
      {q.error && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      {d?.detail_window && <p className="gc-note">{t('tlsLog.detailWindow')}</p>}
      <DataTable
        columns={cols}
        rows={d?.recent ?? []}
        rowKey={(r) => `${r.ts}-${r.client}-${r.sni}-${r.method ?? ''}-${r.url ?? ''}`}
        loading={q.isLoading}
        caption={t('tlsLog.recent')}
        emptyMessage={t('tlsLog.none')}
      />
    </Card>
  )
}
