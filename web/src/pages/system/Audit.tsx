import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import { audit } from '../../api/endpoints'
import { useAudit } from '../../api/hooks'
import type { AuditEntry } from '../../api/types'
import { Alert, Badge, Button, Card, DataTable } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from './util'

const toneFor = (r: AuditEntry['result']) =>
  r === 'success' ? 'success' : r === 'denied' ? 'warning' : 'danger'

export function Audit() {
  const [before, setBefore] = useState<number | undefined>()
  const [pages, setPages] = useState<AuditEntry[]>([])
  const page = useAudit(before)
  const verify = useMutation({ mutationFn: audit.verify })
  const entries = before ? [...pages, ...(page.data?.entries ?? [])] : (page.data?.entries ?? [])

  const columns: Column<AuditEntry>[] = [
    { id: 'seq', header: '#', accessor: (e) => e.seq, numeric: true, width: 70 },
    {
      id: 'ts',
      header: t('table.time'),
      accessor: (e) => e.ts,
      cell: (e) => formatDateTime(e.ts),
      width: 190,
    },
    {
      id: 'actor',
      header: t('audit.actor'),
      accessor: (e) => e.actor.name ?? '',
      cell: (e) => (
        <span className="mono">
          {e.actor.name || '—'}
          {e.actor.method && e.actor.method !== 'session' ? ` (${e.actor.method})` : ''}
        </span>
      ),
    },
    {
      id: 'action',
      header: t('audit.action'),
      accessor: (e) => e.action,
      cell: (e) => <code>{e.action}</code>,
    },
    {
      id: 'result',
      header: t('config.result'),
      accessor: (e) => e.result,
      cell: (e) => <Badge tone={toneFor(e.result)}>{e.result}</Badge>,
    },
    {
      id: 'status',
      header: t('audit.status'),
      accessor: (e) => e.status ?? '',
      numeric: true,
      width: 70,
    },
    {
      id: 'src',
      header: t('audit.source'),
      accessor: (e) => e.src_ip ?? '',
      cell: (e) => <span className="mono">{e.src_ip}</span>,
    },
    {
      id: 'detail',
      header: t('audit.detail'),
      accessor: (e) => (e.detail ? JSON.stringify(e.detail) : ''),
      cell: (e) => (e.detail ? <code className="gc-detail">{JSON.stringify(e.detail)}</code> : ''),
    },
  ]

  return (
    <div className="gc-stack">
      <Card
        title={t('audit.title')}
        subtitle={t('audit.subtitle')}
        actions={
          <Button size="sm" onClick={() => verify.mutate()} disabled={verify.isPending}>
            {t('audit.verify')}
          </Button>
        }
      >
        {verify.data && (
          <Alert tone={verify.data.ok ? 'success' : 'danger'}>
            {verify.data.ok
              ? t('audit.verified', { n: verify.data.entries })
              : t('audit.broken', { err: verify.data.error ?? '' })}
          </Alert>
        )}
        {verify.isError && <Alert tone="danger">{errorMessage(verify.error)}</Alert>}
        {page.isError && <Alert tone="danger">{errorMessage(page.error)}</Alert>}
        <DataTable
          columns={columns}
          rows={entries}
          rowKey={(e) => String(e.seq)}
          caption={t('audit.title')}
          loading={page.isLoading}
          emptyMessage={t('audit.none')}
        />
        {page.data?.next_before && (
          <div className="gc-form__actions" style={{ marginTop: 'var(--space-3)' }}>
            <Button
              onClick={() => {
                setPages(entries)
                setBefore(page.data!.next_before)
              }}
            >
              {t('audit.older')}
            </Button>
          </div>
        )}
      </Card>
    </div>
  )
}
