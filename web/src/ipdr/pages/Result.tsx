import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Link, useParams } from 'react-router'
import { Alert, Badge, Button, Card, PageHeader } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { errorText, keys, useIPDR } from '../client'
import type { AnswerStatus, SearchResult } from '../types'
import { AnswerView, DownloadButton, STATUS_TONE, statusText, useTime } from '../view'

/** One stored search: what was asked, the answers, and the files for the requester. */
export function Result() {
  const { id = '' } = useParams()
  const api = useIPDR()
  const time = useTime()
  const qc = useQueryClient()
  const key = [...keys.searches, id]
  const q = useQuery({
    queryKey: key,
    queryFn: () => api.call<SearchResult>(`/searches/${id}`),
    refetchInterval: (x) => (x.state.data?.search.status === 'running' ? 1500 : false),
  })
  const cancel = useMutation({
    mutationFn: () => api.call<SearchResult>(`/searches/${id}/cancel`, { method: 'POST' }),
    onSuccess: (r) => qc.setQueryData(key, r),
  })
  if (q.isError) return <Alert tone="danger">{errorText(q.error)}</Alert>
  if (!q.data) return <p className="gc-empty">{t('common.loading')}</p>
  const s = q.data.search
  const answers = q.data.answers ?? []
  const counts = new Map<AnswerStatus, number>()
  for (const a of answers) counts.set(a.status, (counts.get(a.status) ?? 0) + 1)
  return (
    <div className="ipdr-stack">
      <PageHeader
        title={s.title}
        subtitle={t('ipdr.result.by', { by: s.by, at: time(s.created) })}
        actions={
          s.status === 'done' && (
            <>
              <DownloadButton variant="primary" path={`/searches/${id}/files/pdf`}>
                {t('ipdr.result.pdf')}
              </DownloadButton>
              <DownloadButton path={`/searches/${id}/files/csv`}>CSV</DownloadButton>
              <DownloadButton path={`/searches/${id}/files/json`}>
                {t('ipdr.result.evidence')}
              </DownloadButton>
              <DownloadButton path={`/searches/${id}/files/zip`}>ZIP</DownloadButton>
            </>
          )
        }
      />
      <Card>
        <dl className="ipdr-who" style={{ marginBottom: 0 }}>
          <div>
            <dt>{t('ipdr.searches.why')}</dt>
            <dd>
              {s.case_id ? (
                <Link to={`/ipdr/cases/${s.case_id}`}>{t('ipdr.caseNo', { n: s.case ?? '' })}</Link>
              ) : (
                s.reason
              )}
            </dd>
          </div>
          <div>
            <dt>{t('ipdr.result.status')}</dt>
            <dd>
              {t(`ipdr.searchStatus.${s.status}` as MessageKey)}
              {answers.length > 1 &&
                [...counts].map(([k, n]) => (
                  <span key={k}>
                    {' '}
                    <Badge tone={STATUS_TONE[k]}>
                      {statusText(k)}: {n}
                    </Badge>
                  </span>
                ))}
            </dd>
          </div>
          {s.sha256 && (
            <div>
              <dt>{t('ipdr.result.sha')}</dt>
              <dd className="mono ipdr-hash">{s.sha256}</dd>
            </div>
          )}
        </dl>
      </Card>
      {s.status === 'running' && (
        <Alert
          tone="info"
          title={t('ipdr.result.running', { done: s.done, items: s.items })}
          actions={
            <Button size="sm" disabled={cancel.isPending} onClick={() => cancel.mutate()}>
              {t('ipdr.result.cancel')}
            </Button>
          }
        >
          {t('ipdr.result.runningHelp')}
        </Alert>
      )}
      {cancel.isError && <Alert tone="danger">{errorText(cancel.error)}</Alert>}
      {s.status === 'failed' && <Alert tone="danger">{s.error}</Alert>}
      {answers.map((a, i) => (
        <AnswerView key={i} a={a} open={answers.length <= 3} />
      ))}
    </div>
  )
}
