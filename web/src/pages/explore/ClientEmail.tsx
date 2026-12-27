import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { analytics } from '../../api/endpoints'
import type { EmailMessage } from '../../api/types'
import { Alert, Card, DataTable, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from '../system/util'
import { formatDateTimeMs } from './common'

/** A client's e-mail (TEL-14, ADR-0149): messages it sent over clear-text SMTP, as Suricata
 *  read them, newest first. Encrypted mail is not listed. */
export function ClientEmail({ ip, window }: { ip: string; window: string }) {
  const [text, setText] = useState('')
  const q = useQuery({
    queryKey: ['analytics', 'client-email', ip, window, text],
    queryFn: () => analytics.clientEmail(ip, window, text),
    retry: false,
  })
  const d = q.data
  const cols: Column<EmailMessage>[] = [
    {
      id: 'ts',
      header: t('clientEmail.sent'),
      accessor: (m) => m.ts,
      cell: (m) => formatDateTimeMs(m.ts),
    },
    {
      id: 'from',
      header: t('clientEmail.from'),
      accessor: (m) => m.mail_from,
      cell: (m) => (
        <span className="mono" title={m.from}>
          {m.mail_from || m.from}
        </span>
      ),
    },
    {
      id: 'to',
      header: t('clientEmail.to'),
      accessor: (m) => m.rcpt_to.join(', '),
      cell: (m) => <span className="mono">{(m.rcpt_to.length ? m.rcpt_to : m.to).join(', ')}</span>,
    },
    {
      id: 'subject',
      header: t('clientEmail.subject'),
      accessor: (m) => m.subject,
    },
    {
      id: 'attachments',
      header: t('clientEmail.attachments'),
      accessor: (m) => m.attachments.join(', '),
      cell: (m) => <span className="mono">{m.attachments.join(', ')}</span>,
    },
    {
      id: 'server',
      header: t('clientEmail.server'),
      accessor: (m) => m.server,
      cell: (m) => (
        <span className="mono">
          {m.server}:{m.port}
        </span>
      ),
    },
  ]
  return (
    <Card title={t('clientEmail.title')} subtitle={t('clientEmail.subtitle')} flush>
      <div className="gc-toolbar">
        <Input
          label={t('clientEmail.search')}
          value={text}
          onChange={(e) => setText(e.target.value)}
          maxLength={128}
        />
      </div>
      {q.error && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      {d?.detail_window && <p className="gc-note">{t('clientEmail.detailWindow')}</p>}
      <DataTable
        columns={cols}
        rows={d?.messages ?? []}
        rowKey={(m) => `${m.ts}-${m.mail_from}-${m.subject}`}
        loading={q.isLoading}
        caption={t('clientEmail.title')}
        emptyMessage={t('clientEmail.none')}
      />
    </Card>
  )
}
