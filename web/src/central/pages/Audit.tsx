import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { Alert, Badge, Button, Card, DataTable, PageHeader } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { api } from '../api'
import type { AuditEntry } from '../api'

/** The hash-chained audit log, newest first, with paging and chain verification. */
export function Audit() {
  const [before, setBefore] = useState<number | undefined>(undefined)
  const page = useQuery({
    queryKey: ['central', 'audit', before],
    queryFn: () => api.audit(before),
  })
  const verify = useMutation({ mutationFn: api.verifyAudit })
  const entries = page.data?.entries ?? []
  const columns: Column<AuditEntry>[] = [
    { id: 'seq', header: '#', accessor: (e) => e.seq, numeric: true },
    { id: 'ts', header: t('table.time'), accessor: (e) => e.ts, cell: (e) => formatDateTime(e.ts) },
    {
      id: 'actor',
      header: t('central.audit.actor'),
      accessor: (e) => e.actor,
      cell: (e) => <span className="mono">{`${e.actor} (${e.method})`}</span>,
    },
    {
      id: 'action',
      header: t('central.audit.action'),
      accessor: (e) => e.action,
      cell: (e) => <span className="mono">{e.action}</span>,
    },
    {
      id: 'target',
      header: t('central.audit.target'),
      accessor: (e) => e.target,
      cell: (e) => <span className="mono">{e.target}</span>,
    },
    {
      id: 'result',
      header: t('central.audit.result'),
      accessor: (e) => e.result,
      cell: (e) => (
        <Badge
          tone={e.result === 'success' ? 'success' : e.result === 'denied' ? 'warning' : 'danger'}
        >{`${e.result} ${e.status || ''}`}</Badge>
      ),
    },
    {
      id: 'src',
      header: t('table.source'),
      accessor: (e) => e.src_ip,
      cell: (e) => <span className="mono">{e.src_ip}</span>,
    },
  ]
  const oldest = entries.length ? entries[entries.length - 1].seq : undefined
  return (
    <>
      <PageHeader
        title={t('central.audit.title')}
        subtitle={t('central.audit.subtitle')}
        actions={
          <Button onClick={() => verify.mutate()} disabled={verify.isPending}>
            {t('central.audit.verify')}
          </Button>
        }
      />
      {verify.data &&
        (verify.data.valid ? (
          <Alert tone="success">{t('central.audit.valid', { n: verify.data.entries })}</Alert>
        ) : (
          <Alert tone="danger">{verify.data.error ?? t('common.error')}</Alert>
        ))}
      {verify.error && <Alert tone="danger">{errorMessage(verify.error)}</Alert>}
      <Card flush>
        <DataTable
          columns={columns}
          rows={entries}
          rowKey={(e) => String(e.seq)}
          loading={page.isLoading}
          caption={t('central.audit.title')}
          emptyMessage={t('central.audit.empty')}
        />
      </Card>
      <div className="gc-form__actions">
        {before !== undefined && (
          <Button variant="ghost" onClick={() => setBefore(undefined)}>
            {t('central.audit.newest')}
          </Button>
        )}
        {entries.length === 100 && oldest !== undefined && (
          <Button variant="ghost" onClick={() => setBefore(oldest)}>
            {t('central.audit.older')}
          </Button>
        )}
      </div>
    </>
  )
}
