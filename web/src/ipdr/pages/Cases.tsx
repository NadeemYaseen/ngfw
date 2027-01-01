import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Dialog,
  Input,
  PageHeader,
  Select,
  Textarea,
} from '../../design/components'
import { t } from '../../i18n'
import { errorText, keys, useIPDR, useMe } from '../client'
import { usePurpose } from '../purpose'
import { fromInput, toInput } from '../time'
import type { Case, CaseFields, CaseView } from '../types'
import { useTime } from '../view'

/** The fields people write, for a new and an existing case. */
export function CaseForm({
  initial,
  busy,
  error,
  submit,
  onSubmit,
}: {
  initial: CaseFields
  busy: boolean
  error?: string
  submit: string
  onSubmit: (f: CaseFields) => void
}) {
  const { time_zone: tz } = useMe()
  const [f, setF] = useState<CaseFields>(initial)
  const text = (k: 'title' | 'agency' | 'reference' | 'officer' | 'contact' | 'legal_basis') => ({
    value: f[k] ?? '',
    maxLength: k === 'legal_basis' ? 500 : 200,
    onChange: (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value }),
  })
  const date = (k: 'received' | 'due') => ({
    type: 'datetime-local',
    value: toInput(f[k], tz),
    onChange: (e: { target: { value: string } }) =>
      setF({ ...f, [k]: fromInput(e.target.value, tz) }),
  })
  return (
    <form
      className="gc-form"
      onSubmit={(e) => {
        e.preventDefault()
        onSubmit({ ...f, title: f.title.trim() })
      }}
    >
      {error && <Alert tone="danger">{error}</Alert>}
      <Input label={t('ipdr.case.title')} {...text('title')} required />
      <div className="gc-form__row">
        <Input label={t('ipdr.case.agency')} {...text('agency')} />
        <Input label={t('ipdr.case.reference')} {...text('reference')} />
        <Input label={t('ipdr.case.officer')} {...text('officer')} />
        <Input label={t('ipdr.case.contact')} {...text('contact')} />
        <Input label={t('ipdr.case.received')} {...date('received')} />
        <Input label={t('ipdr.case.due')} {...date('due')} />
      </div>
      <Input
        label={t('ipdr.case.legal')}
        hint={t('ipdr.case.legalHint')}
        {...text('legal_basis')}
      />
      <Textarea
        label={t('ipdr.case.request')}
        rows={6}
        value={f.request ?? ''}
        onChange={(e) => setF({ ...f, request: e.target.value })}
      />
      <div className="gc-form__actions">
        <Button type="submit" variant="primary" disabled={busy || !f.title.trim()}>
          {submit}
        </Button>
      </div>
    </form>
  )
}

export function DueBadge({ c, now }: { c: Case; now: number }) {
  const time = useTime()
  if (!c.due) return <>—</>
  const left = c.due - now
  if (c.status === 'closed' || left > 2 * 86_400_000)
    return <span className="mono">{time(c.due)}</span>
  return <Badge tone={left < 0 ? 'danger' : 'warning'}>{time(c.due)}</Badge>
}

export function Cases() {
  const api = useIPDR()
  const me = useMe()
  const qc = useQueryClient()
  const time = useTime()
  const navigate = useNavigate()
  const { set } = usePurpose()
  const request = (useLocation().state as { request?: string } | null)?.request
  const [now] = useState(() => Date.now())
  const [status, setStatus] = useState('open')
  const [text, setText] = useState('')
  const [adding, setAdding] = useState(!!request)
  const q = useQuery({
    queryKey: [...keys.cases, status, text],
    queryFn: () => api.call<Case[] | null>('/cases', { query: { status, q: text.trim() } }),
    placeholderData: (p) => p,
  })
  const create = useMutation({
    mutationFn: (f: CaseFields) => api.call<CaseView>('/cases', { method: 'POST', body: f }),
    onSuccess: (v) => {
      void qc.invalidateQueries({ queryKey: keys.cases })
      set({ case_id: v.case.id }) // what follows is most likely done for it
      void navigate(request ? '/ipdr/search' : `/ipdr/cases/${v.case.id}`, {
        state: request ? { text: request } : null,
      })
    },
  })
  return (
    <div className="ipdr-stack">
      <PageHeader
        title={t('ipdr.nav.cases')}
        subtitle={t(me.admin ? 'ipdr.cases.allHelp' : 'ipdr.cases.ownHelp')}
        actions={
          <Button variant="primary" onClick={() => setAdding(true)}>
            {t('ipdr.cases.new')}
          </Button>
        }
      />
      <Card>
        <div className="gc-form__row">
          <Select
            label={t('ipdr.cases.status')}
            value={status}
            onChange={(e) => setStatus(e.target.value)}
            options={[
              { value: 'open', label: t('ipdr.cases.open') },
              { value: 'closed', label: t('ipdr.cases.closed') },
              { value: '', label: t('ipdr.cases.all') },
            ]}
          />
          <Input label={t('ipdr.cases.q')} value={text} onChange={(e) => setText(e.target.value)} />
        </div>
      </Card>
      {q.isError && <Alert tone="danger">{errorText(q.error)}</Alert>}
      <Card flush>
        <DataTable
          caption={t('ipdr.nav.cases')}
          rows={q.data ?? []}
          loading={q.isLoading}
          rowKey={(c) => c.id}
          emptyMessage={t('ipdr.cases.none')}
          columns={[
            {
              id: 'number',
              header: t('ipdr.cases.number'),
              accessor: (c) => c.number,
              cell: (c) => <Link to={`/ipdr/cases/${c.id}`}>{c.number}</Link>,
            },
            { id: 'title', header: t('ipdr.case.title'), accessor: (c) => c.title },
            {
              id: 'agency',
              header: t('ipdr.case.agency'),
              accessor: (c) => [c.agency, c.reference].filter(Boolean).join(' · '),
            },
            {
              id: 'people',
              header: t('ipdr.case.people'),
              accessor: (c) => [...new Set([c.owner, ...(c.assignees ?? [])])].join(', '),
            },
            {
              id: 'due',
              header: t('ipdr.case.due'),
              accessor: (c) => c.due || Number.MAX_SAFE_INTEGER,
              cell: (c) => <DueBadge c={c} now={now} />,
            },
            {
              id: 'updated',
              header: t('ipdr.cases.updated'),
              accessor: (c) => c.updated,
              cell: (c) => <span className="mono">{time(c.updated)}</span>,
            },
            {
              id: 'status',
              header: t('ipdr.cases.status'),
              accessor: (c) => c.status,
              cell: (c) => (
                <Badge tone={c.status === 'open' ? 'info' : 'neutral'}>
                  {t(c.status === 'open' ? 'ipdr.cases.open' : 'ipdr.cases.closed')}
                </Badge>
              ),
            },
          ]}
        />
      </Card>
      <Dialog open={adding} title={t('ipdr.cases.new')} onClose={() => setAdding(false)}>
        <CaseForm
          initial={{ title: '', received: now, request }}
          busy={create.isPending}
          error={create.isError ? errorText(create.error) : undefined}
          submit={t('ipdr.cases.create')}
          onSubmit={(f) => create.mutate(f)}
        />
      </Dialog>
    </div>
  )
}
