import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { analytics } from '../../api/endpoints'
import type { FileTransfer } from '../../api/types'
import { Alert, Badge, Card, DataTable, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { formatBytes, t } from '../../i18n'
import { errorMessage } from '../system/util'
import { formatDateTimeMs } from './common'

/** A client's file transfers (IDS-05, ADR-0150): files it received or sent in clear text, as
 *  Suricata tracked them, newest first. The hash is shown only for a complete file. */
export function ClientFiles({ ip, window }: { ip: string; window: string }) {
  const [text, setText] = useState('')
  const q = useQuery({
    queryKey: ['analytics', 'client-files', ip, window, text],
    queryFn: () => analytics.clientFiles(ip, window, text),
    retry: false,
  })
  const d = q.data
  const cols: Column<FileTransfer>[] = [
    {
      id: 'ts',
      header: t('clientFiles.time'),
      accessor: (f) => f.ts,
      cell: (f) => formatDateTimeMs(f.ts),
    },
    {
      id: 'direction',
      header: t('clientFiles.direction'),
      accessor: (f) => f.direction,
      cell: (f) => t(f.direction === 'sent' ? 'clientFiles.sent' : 'clientFiles.received'),
    },
    {
      id: 'name',
      header: t('clientFiles.name'),
      accessor: (f) => f.filename,
      cell: (f) => (
        <span className="mono" title={f.url ? `${f.host}${f.url}` : undefined}>
          {f.filename}
        </span>
      ),
    },
    { id: 'type', header: t('clientFiles.type'), accessor: (f) => f.type },
    {
      id: 'size',
      header: t('clientFiles.size'),
      accessor: (f) => f.size,
      cell: (f) => formatBytes(f.size),
    },
    {
      id: 'sha256',
      header: t('clientFiles.sha256'),
      accessor: (f) => f.sha256 ?? '',
      cell: (f) =>
        f.complete && f.sha256 ? (
          <span className="mono" title={f.sha256}>
            {f.sha256.slice(0, 16)}…
          </span>
        ) : (
          <span title={t('clientFiles.partialHint')}>
            <Badge tone="neutral">
              {t('clientFiles.partial', { state: f.state.toLowerCase() })}
            </Badge>
          </span>
        ),
    },
    {
      id: 'peer',
      header: t('clientFiles.peer'),
      accessor: (f) => f.host || f.peer,
      cell: (f) => (
        <span className="mono">
          {f.host || `${f.peer}:${f.peer_port}`} ({f.app_proto})
        </span>
      ),
    },
  ]
  return (
    <Card title={t('clientFiles.title')} subtitle={t('clientFiles.subtitle')} flush>
      <div className="gc-toolbar">
        <Input
          label={t('clientFiles.search')}
          value={text}
          onChange={(e) => setText(e.target.value)}
          maxLength={128}
        />
      </div>
      {q.error && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      {d?.detail_window && <p className="gc-note">{t('clientFiles.detailWindow')}</p>}
      <DataTable
        columns={cols}
        rows={d?.files ?? []}
        rowKey={(f) => `${f.ts}-${f.peer}-${f.peer_port}-${f.filename}`}
        loading={q.isLoading}
        caption={t('clientFiles.title')}
        emptyMessage={t('clientFiles.none')}
      />
    </Card>
  )
}
