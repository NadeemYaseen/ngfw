import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useNavigate, useParams } from 'react-router'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Dialog,
  PageHeader,
  Textarea,
} from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { errorText, keys, useIPDR, useMe } from '../client'
import { usePurpose } from '../purpose'
import type { Case, CaseFields, CaseView } from '../types'
import { DownloadButton, SearchTable, useTime } from '../view'
import { CaseForm, DueBadge } from './Cases'

type Update = Partial<CaseFields> & { status?: string; assignees?: string[]; note?: string }

const fieldsOf = (c: Case): CaseFields => ({
  title: c.title,
  agency: c.agency,
  reference: c.reference,
  officer: c.officer,
  contact: c.contact,
  legal_basis: c.legal_basis,
  received: c.received,
  due: c.due,
  request: c.request,
})

export function CaseDetail() {
  const { id = '' } = useParams()
  const api = useIPDR()
  const me = useMe()
  const qc = useQueryClient()
  const time = useTime()
  const navigate = useNavigate()
  const { set } = usePurpose()
  const [now] = useState(() => Date.now())
  const [note, setNote] = useState('')
  const [dialog, setDialog] = useState<'edit' | 'people' | 'close' | null>(null)
  const [people, setPeople] = useState<string[]>([])
  const key = [...keys.cases, 'one', id]
  const q = useQuery({ queryKey: key, queryFn: () => api.call<CaseView>(`/cases/${id}`) })
  const stored = (v: CaseView) => {
    qc.setQueryData(key, v)
    void qc.invalidateQueries({ queryKey: keys.cases })
    setDialog(null)
    setNote('')
  }
  const update = useMutation({
    mutationFn: (u: Update) =>
      api.call<CaseView>(`/cases/${id}`, {
        method: 'PATCH',
        body: { revision: q.data?.case.revision, ...u },
      }),
    onSuccess: stored,
    onError: () => void qc.invalidateQueries({ queryKey: key }),
  })
  const addNote = useMutation({
    mutationFn: () =>
      api.call<CaseView>(`/cases/${id}/notes`, { method: 'POST', body: { text: note } }),
    onSuccess: stored,
  })
  if (q.isError) return <Alert tone="danger">{errorText(q.error)}</Alert>
  if (!q.data) return <p className="gc-empty">{t('common.loading')}</p>
  const c = q.data.case
  const open = c.status === 'open'
  const facts: Array<[MessageKey, React.ReactNode]> = [
    ['ipdr.case.agency', c.agency],
    ['ipdr.case.reference', c.reference],
    ['ipdr.case.officer', c.officer],
    ['ipdr.case.contact', c.contact],
    ['ipdr.case.legal', c.legal_basis],
    ['ipdr.case.received', c.received && time(c.received)],
    ['ipdr.case.due', c.due && <DueBadge c={c} now={now} />],
    ['ipdr.case.owner', c.owner],
    ['ipdr.case.assignees', c.assignees?.join(', ')],
  ]
  const show = (d: typeof dialog) => {
    update.reset()
    setDialog(d)
  }
  return (
    <div className="ipdr-stack">
      <PageHeader
        title={`${c.number} · ${c.title}`}
        subtitle={
          <Badge tone={open ? 'info' : 'neutral'}>
            {t(open ? 'ipdr.cases.open' : 'ipdr.cases.closed')}
          </Badge>
        }
        actions={
          <>
            {open && (
              <>
                <Button
                  variant="primary"
                  onClick={() => {
                    set({ case_id: c.id })
                    void navigate('/ipdr/search')
                  }}
                >
                  {t('ipdr.case.search')}
                </Button>
                {c.request && (
                  <Button
                    onClick={() => {
                      set({ case_id: c.id })
                      void navigate('/ipdr/search', { state: { text: c.request } })
                    }}
                  >
                    {t('ipdr.case.searchRequest')}
                  </Button>
                )}
                <Button onClick={() => show('edit')}>{t('ipdr.case.edit')}</Button>
                <Button
                  onClick={() => {
                    setPeople(c.assignees ?? [])
                    show('people')
                  }}
                >
                  {t('ipdr.case.assign')}
                </Button>
              </>
            )}
            <DownloadButton path={`/cases/${id}/report`}>{t('ipdr.case.report')}</DownloadButton>
            {open ? (
              <Button onClick={() => show('close')}>{t('ipdr.case.close')}</Button>
            ) : (
              <Button onClick={() => update.mutate({ status: 'open' })}>
                {t('ipdr.case.reopen')}
              </Button>
            )}
          </>
        }
      />
      {update.isError && !dialog && <Alert tone="danger">{errorText(update.error)}</Alert>}
      <Card>
        <dl className="ipdr-who" style={{ marginBottom: 0 }}>
          {facts
            .filter(([, v]) => v)
            .map(([k, v]) => (
              <div key={k}>
                <dt>{t(k)}</dt>
                <dd>{v}</dd>
              </div>
            ))}
        </dl>
      </Card>
      {c.request && (
        <Card title={t('ipdr.case.request')}>
          {/* Scrolls when long, so it can be focused. */}
          <pre className="ipdr-pre" tabIndex={0}>
            {c.request}
          </pre>
        </Card>
      )}
      <Card title={t('ipdr.nav.searches')} flush>
        <SearchTable searches={q.data.searches ?? []} />
      </Card>
      <Card title={t('ipdr.case.history')}>
        {open && (
          <form
            className="gc-form"
            onSubmit={(e) => {
              e.preventDefault()
              addNote.mutate()
            }}
          >
            {addNote.isError && <Alert tone="danger">{errorText(addNote.error)}</Alert>}
            <Textarea
              label={t('ipdr.case.note')}
              rows={2}
              maxLength={5000}
              value={dialog ? '' : note}
              onChange={(e) => setNote(e.target.value)}
            />
            <div className="gc-form__actions">
              <Button type="submit" disabled={!note.trim() || addNote.isPending}>
                {t('ipdr.case.addNote')}
              </Button>
            </div>
          </form>
        )}
        <ul className="ipdr-history">
          {[...(c.events ?? [])].reverse().map((e, i) => (
            <li key={i}>
              <span className="gc-muted">
                <span className="mono">{time(e.at)}</span> · {e.by} ·{' '}
                {t(`ipdr.event.${e.kind}` as MessageKey)}
              </span>
              {e.text && <div>{e.text}</div>}
            </li>
          ))}
        </ul>
      </Card>
      <Dialog open={dialog === 'edit'} title={t('ipdr.case.edit')} onClose={() => show(null)}>
        <CaseForm
          key={c.revision}
          initial={fieldsOf(c)}
          busy={update.isPending}
          error={update.isError ? errorText(update.error) : undefined}
          submit={t('ipdr.save')}
          onSubmit={(f) => update.mutate(f)}
        />
      </Dialog>
      <Dialog
        open={dialog === 'people'}
        title={t('ipdr.case.assign')}
        onClose={() => show(null)}
        actions={
          <Button
            variant="primary"
            disabled={update.isPending}
            onClick={() => update.mutate({ assignees: people })}
          >
            {t('ipdr.save')}
          </Button>
        }
      >
        {update.isError && <Alert tone="danger">{errorText(update.error)}</Alert>}
        <p className="gc-note">{t('ipdr.case.assignHelp')}</p>
        {[...new Set([...(me.users ?? []), ...people])].map((u) => (
          <Checkbox
            key={u}
            label={u}
            checked={people.includes(u)}
            onChange={(e) =>
              setPeople(e.target.checked ? [...people, u] : people.filter((p) => p !== u))
            }
          />
        ))}
      </Dialog>
      <Dialog
        open={dialog === 'close'}
        title={t('ipdr.case.close')}
        onClose={() => show(null)}
        actions={
          <Button
            variant="primary"
            disabled={update.isPending}
            onClick={() => update.mutate({ status: 'closed', note: note.trim() || undefined })}
          >
            {t('ipdr.case.close')}
          </Button>
        }
      >
        {update.isError && <Alert tone="danger">{errorText(update.error)}</Alert>}
        <Textarea
          label={t('ipdr.case.closeNote')}
          rows={3}
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
      </Dialog>
    </div>
  )
}
