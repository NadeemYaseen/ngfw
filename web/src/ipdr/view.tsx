/* eslint-disable react-refresh/only-export-components -- helpers shared by the portal's pages */
import { useState } from 'react'
import { Link } from 'react-router'
import { Alert, Badge, Button, DataTable } from '../design/components'
import type { BadgeTone, Column } from '../design/components'
import { formatBytes, formatNumber, t } from '../i18n'
import type { MessageKey } from '../i18n'
import { endpoint, protoName } from '../pages/explore/common'
import { errorText, useIPDR, useMe } from './client'
import { showTime } from './time'
import type { Answer, AnswerStatus, Candidate, Contact, Login, Request, Search } from './types'

export const STATUS_TONE: Record<AnswerStatus, BadgeTone> = {
  match: 'success',
  several: 'warning',
  address: 'warning',
  none: 'neutral',
  rejected: 'danger',
}

export const statusText = (s: AnswerStatus) => t(`ipdr.status.${s}` as MessageKey)

/** Times in the portal's zone. */
export function useTime() {
  const { time_zone } = useMe()
  return (ms: number | undefined) => showTime(ms, time_zone)
}

/** What a request asks, in a line. */
export function questionText(r: Request, time: (ms?: number) => string): string {
  const period = t('ipdr.q.period', { from: time(r.from), to: time(r.to) })
  const at = r.until
    ? t('ipdr.q.period', { from: time(r.at), to: time(r.until) })
    : t('ipdr.q.at', { at: time(r.at) })
  const ep = endpoint(r.address ?? '', r.port ?? 0) + (r.proto ? ` ${r.proto.toUpperCase()}` : '')
  switch (r.kind) {
    case 'public':
    case 'private':
      return `${ep}, ${at}`
    case 'destination':
      return `${t('ipdr.q.visitors', { server: ep })}, ${period}`
    case 'mac':
      return `${r.mac}, ${period}`
    case 'user':
      return `${r.user}, ${period}`
  }
}

export function subscriberLink(user: string, from?: number, to?: number): string {
  const q = new URLSearchParams({ user })
  if (from) q.set('from', String(from))
  if (to) q.set('to', String(to))
  return `/ipdr/subscriber?${q}`
}

export function UserLink({ user, from, to }: { user: string; from?: number; to?: number }) {
  if (!user) return <span className="gc-muted">{t('ipdr.noName')}</span>
  return (
    <Link className="mono" to={subscriberLink(user, from, to)}>
      {user}
    </Link>
  )
}

export function ContactText({ contact }: { contact?: Contact }) {
  if (!contact) return null
  const parts = [
    contact.name,
    contact.phone,
    contact.email,
    contact.address,
    contact.id,
    contact.note,
  ].filter(Boolean)
  return (
    <>
      {parts.join(' · ')} {contact.disabled && <Badge>{t('ipdr.contact.disabled')}</Badge>}
    </>
  )
}

const DAY = 86_400_000

function CandidateView({ c }: { c: Candidate }) {
  const time = useTime()
  const around = c.start || c.login?.start || 0
  const rows: Array<[MessageKey, React.ReactNode]> = [
    ['ipdr.c.customer', c.contact && <ContactText contact={c.contact} />],
    [
      'ipdr.c.inside',
      <span key="i" className="mono">
        {endpoint(c.inside, c.inside_port ?? 0)}
      </span>,
    ],
    [
      'ipdr.c.public',
      c.public && (
        <span className="mono">
          {endpoint(c.public, c.public_port ?? 0)}
          {c.first_port ? ` (${c.first_port}–${c.last_port})` : ''}
        </span>
      ),
    ],
    ['ipdr.c.device', (c.mac || c.hostname) && `${c.mac} ${c.hostname}`.trim()],
    [
      'ipdr.c.server',
      c.dst && (
        <span className="mono">
          {endpoint(c.dst, c.dst_port ?? 0)} {c.sni}
        </span>
      ),
    ],
    [
      'ipdr.c.record',
      `${time(c.start)} – ${c.end ? time(c.end) : t('ipdr.openEnd')}${c.proto ? ` · ${protoName(c.proto).toUpperCase()}` : ''}`,
    ],
    [
      'ipdr.c.login',
      c.login &&
        `${time(c.login.start)} – ${c.login.stop ? time(c.login.stop) : t('ipdr.online')} (${[c.login.source, c.login.nas, c.login.profile].filter(Boolean).join(', ')})`,
    ],
    ['ipdr.c.source', `${c.device} · ${t(`ipdr.method.${c.method}` as MessageKey)}`],
  ]
  return (
    <div className="ipdr-candidate">
      <h4>
        <UserLink user={c.user} from={around ? around - DAY : undefined} to={around + DAY} />
        <Badge tone={c.certainty === 'exact' ? 'success' : 'warning'}>
          {t(`ipdr.certainty.${c.certainty}` as MessageKey)}
        </Badge>
      </h4>
      <dl className="ipdr-who">
        {rows
          .filter(([, v]) => v)
          .map(([k, v]) => (
            <div key={k}>
              <dt>{t(k)}</dt>
              <dd>{v}</dd>
            </div>
          ))}
      </dl>
      {!!c.flags?.length && <Notes notes={c.flags} />}
    </div>
  )
}

export function Notes({ notes }: { notes: string[] | null | undefined }) {
  if (!notes?.length) return null
  return (
    <ul className="ipdr-notes gc-muted">
      {notes.map((n) => (
        <li key={n}>{n}</li>
      ))}
    </ul>
  )
}

export function LoginTable({ logins, caption }: { logins: Login[]; caption: string }) {
  const time = useTime()
  const columns: Column<Login>[] = [
    {
      id: 'start',
      header: t('ipdr.l.start'),
      accessor: (l) => l.start,
      cell: (l) => (
        <span className="mono">
          {l.start_exact ? '' : '≤ '}
          {time(l.start)}
        </span>
      ),
    },
    {
      id: 'stop',
      header: t('ipdr.l.stop'),
      accessor: (l) => l.stop || Number.MAX_SAFE_INTEGER,
      cell: (l) =>
        l.stop ? (
          <span className="mono">{time(l.stop)}</span>
        ) : (
          <Badge tone="success">{t('ipdr.online')}</Badge>
        ),
    },
    {
      id: 'user',
      header: t('ipdr.l.user'),
      accessor: (l) => l.user,
      cell: (l) => <UserLink user={l.user} />,
    },
    {
      id: 'address',
      header: t('ipdr.l.address'),
      accessor: (l) => l.address,
      cell: (l) => (
        <span className="mono">{[l.address, l.prefix6, l.pd6].filter(Boolean).join(' ')}</span>
      ),
    },
    {
      id: 'mac',
      header: t('ipdr.l.device'),
      accessor: (l) => l.mac,
      cell: (l) => (
        <span>
          <span className="mono">{l.mac}</span> {l.hostname}
        </span>
      ),
    },
    {
      id: 'via',
      header: t('ipdr.l.via'),
      accessor: (l) => [l.device, l.source, l.nas, l.nas_port].filter(Boolean).join(' · '),
    },
    {
      id: 'bytes',
      header: t('ipdr.l.traffic'),
      accessor: (l) => l.bytes_in + l.bytes_out,
      cell: (l) => (l.bytes_in + l.bytes_out ? formatBytes(l.bytes_in + l.bytes_out) : '—'),
      numeric: true,
    },
    { id: 'cause', header: t('ipdr.l.cause'), accessor: (l) => l.stop_cause || '' },
  ]
  return (
    <DataTable
      columns={columns}
      rows={logins}
      rowKey={(l) => `${l.device_id}/${l.source}/${l.login_id}/${l.start}/${l.address}`}
      caption={caption}
      emptyMessage={t('ipdr.l.none')}
      initialSort={{ column: 'start', dir: 'desc' }}
    />
  )
}

/** One question with its answer. */
export function AnswerView({ a, open }: { a: Answer; open: boolean }) {
  const time = useTime()
  const names = [...new Set(a.candidates.map((c) => c.user || c.inside))]
  return (
    <details className="ipdr-answer" open={open}>
      <summary>
        <Badge tone={STATUS_TONE[a.status]}>{statusText(a.status)}</Badge>
        <span>{questionText(a.request, time)}</span>
        {a.request.ref && <span className="gc-muted">{a.request.ref}</span>}
        {names.length > 0 && (
          <strong className="mono">
            {names.slice(0, 3).join(', ')}
            {names.length > 3 ? ` +${names.length - 3}` : ''}
          </strong>
        )}
      </summary>
      <div className="ipdr-answer__body ipdr-stack">
        {a.candidates.length > 0 && (
          <div>
            {a.candidates.map((c, i) => (
              <CandidateView key={i} c={c} />
            ))}
          </div>
        )}
        {!!a.logins?.length && <LoginTable logins={a.logins} caption={t('ipdr.l.title')} />}
        {!!a.destinations?.length && (
          <DataTable
            caption={t('ipdr.d.title')}
            rows={a.destinations}
            rowKey={(d) => `${d.device_id}/${d.user}/${d.inside}`}
            initialSort={{ column: 'conns', dir: 'desc' }}
            columns={[
              {
                id: 'user',
                header: t('ipdr.l.user'),
                accessor: (d) => d.user,
                cell: (d) => (
                  <span>
                    <UserLink user={d.user} from={a.request.from} to={a.request.to} />{' '}
                    <ContactText contact={d.contact} />
                  </span>
                ),
              },
              { id: 'inside', header: t('ipdr.c.inside'), accessor: (d) => d.inside },
              { id: 'mac', header: t('ipdr.l.device'), accessor: (d) => d.mac },
              {
                id: 'conns',
                header: t('ipdr.connections'),
                accessor: (d) => d.connections,
                cell: (d) => formatNumber(d.connections),
                numeric: true,
              },
              {
                id: 'bytes',
                header: t('ipdr.l.traffic'),
                accessor: (d) => d.bytes,
                cell: (d) => (d.bytes ? formatBytes(d.bytes) : '—'),
                numeric: true,
              },
              {
                id: 'first',
                header: t('ipdr.first'),
                accessor: (d) => d.first,
                cell: (d) => time(d.first),
              },
              {
                id: 'last',
                header: t('ipdr.last'),
                accessor: (d) => d.last,
                cell: (d) => time(d.last),
              },
              { id: 'device', header: t('ipdr.source'), accessor: (d) => d.device },
            ]}
          />
        )}
        <Notes notes={a.notes} />
        {a.searched.length > 0 && (
          <p className="gc-note" style={{ margin: 0 }}>
            {t('ipdr.searched', { list: a.searched.join(', ') })}
          </p>
        )}
      </div>
    </details>
  )
}

const SEARCH_TONE: Record<Search['status'], BadgeTone> = {
  running: 'info',
  done: 'success',
  failed: 'danger',
  cancelled: 'neutral',
}

export function SearchTable({ searches, loading }: { searches: Search[]; loading?: boolean }) {
  const time = useTime()
  return (
    <DataTable
      caption={t('ipdr.nav.searches')}
      rows={searches}
      loading={loading}
      rowKey={(s) => s.id}
      emptyMessage={t('ipdr.searches.none')}
      columns={[
        {
          id: 'created',
          header: t('ipdr.searches.when'),
          accessor: (s) => s.created,
          cell: (s) => <span className="mono">{time(s.created)}</span>,
        },
        {
          id: 'title',
          header: t('ipdr.searches.what'),
          accessor: (s) => s.title,
          cell: (s) =>
            s.kind === 'lookup' ? <Link to={`/ipdr/searches/${s.id}`}>{s.title}</Link> : s.title,
        },
        { id: 'by', header: t('ipdr.searches.who'), accessor: (s) => s.by },
        {
          id: 'why',
          header: t('ipdr.searches.why'),
          accessor: (s) => s.case || s.reason,
          cell: (s) =>
            s.case_id ? <Link to={`/ipdr/cases/${s.case_id}`}>{s.case}</Link> : s.reason,
        },
        {
          id: 'found',
          header: t('ipdr.searches.found'),
          accessor: (s) => s.found,
          cell: (s) =>
            s.kind === 'view' ? (
              '—'
            ) : s.status === 'done' ? (
              t('ipdr.searches.foundOf', { found: s.found, items: s.items })
            ) : (
              <Badge tone={SEARCH_TONE[s.status]}>
                {t(`ipdr.searchStatus.${s.status}` as MessageKey)}
              </Badge>
            ),
        },
      ]}
    />
  )
}

/** A button that downloads a file of the service and shows its failure. */
export function DownloadButton({
  path,
  children,
  variant,
}: {
  path: string
  children: React.ReactNode
  variant?: 'primary' | 'secondary'
}) {
  const api = useIPDR()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  return (
    <>
      <Button
        variant={variant}
        disabled={busy}
        onClick={() => {
          setBusy(true)
          setError('')
          api
            .download(path)
            .catch((e: unknown) => setError(errorText(e)))
            .finally(() => setBusy(false))
        }}
      >
        {children}
      </Button>
      {error && <Alert tone="danger">{error}</Alert>}
    </>
  )
}
