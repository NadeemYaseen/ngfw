import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import type { FormEvent } from 'react'
import { useSearchParams } from 'react-router'
import { Alert, Badge, Button, Card, DataTable, Input, PageHeader } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { errorText, useIPDR } from '../client'
import { PurposeBar, usePurpose } from '../purpose'
import type { Found } from '../types'
import { ContactText, UserLink, useTime } from '../view'

/** Finds a subscriber by name, customer, address or device. */
export function Subscribers() {
  const api = useIPDR()
  const time = useTime()
  const { purpose, ok } = usePurpose()
  const [params, setParams] = useSearchParams()
  const asked = params.get('q')
  const [text, setText] = useState(asked ?? '')
  const q = useQuery({
    queryKey: ['ipdr', 'subscribers', asked, purpose],
    queryFn: () =>
      api.call<Found[] | null>('/subscribers', { query: { q: asked ?? '', ...purpose } }),
    enabled: ok && asked !== null,
    retry: false,
  })
  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    setParams({ q: text.trim() })
  }
  return (
    <>
      <PageHeader title={t('ipdr.nav.subscribers')} subtitle={t('ipdr.subscribers.subtitle')} />
      <PurposeBar />
      <div className="ipdr-stack">
        <Card>
          <form className="gc-form" onSubmit={onSubmit}>
            <Input
              label={t('ipdr.subscribers.q')}
              hint={t('ipdr.subscribers.qHint')}
              value={text}
              onChange={(e) => setText(e.target.value)}
            />
            <div className="gc-form__actions">
              {!ok && <span className="gc-note">{t('ipdr.purpose.needed')}</span>}
              <Button type="submit" variant="primary" disabled={!ok}>
                {t(text.trim() ? 'ipdr.search.go' : 'ipdr.subscribers.listOnline')}
              </Button>
            </div>
          </form>
        </Card>
        {q.isError && <Alert tone="danger">{errorText(q.error)}</Alert>}
        {ok && asked !== null && !q.isError && (
          <Card flush>
            <DataTable
              caption={t('ipdr.nav.subscribers')}
              rows={q.data ?? []}
              loading={q.isLoading}
              rowKey={(f) => `${f.user}/${f.mac}/${f.address}/${f.device}`}
              emptyMessage={t('ipdr.subscribers.none')}
              columns={[
                {
                  id: 'user',
                  header: t('ipdr.l.user'),
                  accessor: (f) => f.user,
                  cell: (f) => (
                    <span>
                      <UserLink user={f.user} /> <ContactText contact={f.contact} />
                    </span>
                  ),
                },
                {
                  id: 'state',
                  header: t('ipdr.subscribers.lastSeen'),
                  accessor: (f) => f.last_seen,
                  cell: (f) =>
                    f.online ? (
                      <Badge tone="success">{t('ipdr.online')}</Badge>
                    ) : (
                      <span className="mono">{time(f.last_seen)}</span>
                    ),
                },
                { id: 'address', header: t('ipdr.l.address'), accessor: (f) => f.address },
                {
                  id: 'mac',
                  header: t('ipdr.l.device'),
                  accessor: (f) => `${f.mac} ${f.hostname}`.trim(),
                },
                {
                  id: 'via',
                  header: t('ipdr.l.via'),
                  accessor: (f) => `${f.device} · ${f.source}`,
                },
                {
                  id: 'n',
                  header: t('ipdr.subscribers.logins'),
                  accessor: (f) => f.logins,
                  cell: (f) => formatNumber(f.logins),
                  numeric: true,
                },
              ]}
            />
          </Card>
        )}
      </div>
    </>
  )
}
