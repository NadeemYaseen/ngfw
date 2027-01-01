import { useInfiniteQuery, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { useSearchParams } from 'react-router'
import { TimeSeriesChart } from '../../design/charts/TimeSeriesChart'
import { TopNBarChart } from '../../design/charts/TopNBarChart'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Input,
  PageHeader,
  StatTile,
  Tabs,
} from '../../design/components'
import { countryName, formatBytes, formatNumber, t } from '../../i18n'
import { endpoint, protoName } from '../../pages/explore/common'
import { errorText, useIPDR, useMe } from '../client'
import { PurposeBar, usePurpose } from '../purpose'
import { fromInput, toInput } from '../time'
import type { Connection, Share, Subscriber as Data } from '../types'
import { ContactText, LoginTable, Notes, useTime } from '../view'

const PAGE = 200

/** Everything recorded of one subscriber in a period. */
export function Subscriber() {
  const api = useIPDR()
  const { purpose, ok } = usePurpose()
  const { time_zone: tz } = useMe()
  const time = useTime()
  const [params, setParams] = useSearchParams()
  const user = params.get('user') ?? ''
  const from = Number(params.get('from')) || undefined
  const to = Number(params.get('to')) || undefined
  const q = useQuery({
    queryKey: ['ipdr', 'subscriber', user, from, to, purpose],
    queryFn: () => api.call<Data>('/subscriber', { query: { user, from, to, ...purpose } }),
    enabled: ok && !!user,
    retry: false,
  })
  const d = q.data
  const shift = (k: 'from' | 'to', v: string) => {
    const ms = fromInput(v, tz)
    if (!ms) return
    const next = new URLSearchParams(params)
    next.set('from', String(k === 'from' ? ms : (d?.from ?? from ?? 0)))
    next.set('to', String(k === 'to' ? ms : (d?.to ?? to ?? 0)))
    setParams(next, { replace: true })
  }
  const shares = (title: string, rows: Share[] | null, name = (s: string) => s) => (
    <Card title={title}>
      {rows?.length ? (
        <TopNBarChart
          items={rows.slice(0, 10).map((r) => ({ label: name(r.label), value: r.connections }))}
          ariaLabel={title}
          valueFormatter={formatNumber}
          height={40 + 24 * Math.min(rows.length, 10)}
        />
      ) : (
        <p className="gc-empty">{t('ipdr.sub.noConnections')}</p>
      )}
    </Card>
  )
  return (
    <>
      <PageHeader
        title={user}
        subtitle={<ContactText contact={d?.contact} />}
        actions={d && (d.online ? <Badge tone="success">{t('ipdr.online')}</Badge> : undefined)}
      />
      <PurposeBar />
      {!ok && <Alert tone="info">{t('ipdr.purpose.needed')}</Alert>}
      {q.isError && <Alert tone="danger">{errorText(q.error)}</Alert>}
      {q.isLoading && ok && <p className="gc-empty">{t('common.loading')}</p>}
      {d && (
        <div className="ipdr-stack">
          <Card>
            <div className="gc-form__row">
              <Input
                key={`f${d.from}`}
                label={t('ipdr.from')}
                type="datetime-local"
                step={1}
                defaultValue={toInput(d.from, tz)}
                onBlur={(e) => shift('from', e.target.value)}
              />
              <Input
                key={`t${d.to}`}
                label={t('ipdr.to')}
                type="datetime-local"
                step={1}
                defaultValue={toInput(d.to, tz)}
                onBlur={(e) => shift('to', e.target.value)}
              />
              <StatTile label={t('ipdr.connections')} value={formatNumber(d.connections)} />
              <StatTile
                label={t('ipdr.subscribers.logins')}
                value={formatNumber(d.logins?.length ?? 0)}
              />
            </div>
            <Notes notes={d.notes} />
          </Card>
          <Tabs
            items={[
              {
                id: 'logins',
                label: t('ipdr.sub.logins'),
                content: (
                  <Card flush>
                    <LoginTable logins={d.logins ?? []} caption={t('ipdr.sub.logins')} />
                  </Card>
                ),
              },
              {
                id: 'use',
                label: t('ipdr.sub.use'),
                content: (
                  <div className="ipdr-stack">
                    <Card title={t('ipdr.sub.timeline')}>
                      <TimeSeriesChart
                        series={[
                          {
                            name: t('ipdr.connections'),
                            points: (d.timeline ?? []).map((p) => [p.ts, p.count]),
                          },
                        ]}
                        ariaLabel={t('ipdr.sub.timeline')}
                        height={200}
                        valueFormatter={formatNumber}
                      />
                    </Card>
                    <div className="gc-grid gc-grid--2" style={{ marginBottom: 0 }}>
                      {shares(t('ipdr.sub.destinations'), d.destinations)}
                      {shares(t('ipdr.sub.services'), d.services)}
                      {shares(t('ipdr.sub.countries'), d.countries, countryName)}
                    </div>
                  </div>
                ),
              },
              {
                id: 'public',
                label: t('ipdr.sub.public'),
                content: (
                  <Card flush>
                    <DataTable
                      caption={t('ipdr.sub.public')}
                      rows={d.public_use ?? []}
                      rowKey={(p) => p.public}
                      emptyMessage={t('ipdr.sub.noConnections')}
                      columns={[
                        { id: 'a', header: t('ipdr.c.public'), accessor: (p) => p.public },
                        {
                          id: 'ports',
                          header: t('ipdr.sub.ports'),
                          accessor: (p) => p.ports,
                          cell: (p) => formatNumber(p.ports),
                          numeric: true,
                        },
                        {
                          id: 'n',
                          header: t('ipdr.connections'),
                          accessor: (p) => p.connections,
                          cell: (p) => formatNumber(p.connections),
                          numeric: true,
                        },
                        {
                          id: 'first',
                          header: t('ipdr.first'),
                          accessor: (p) => p.first,
                          cell: (p) => time(p.first),
                        },
                        {
                          id: 'last',
                          header: t('ipdr.last'),
                          accessor: (p) => p.last,
                          cell: (p) => time(p.last),
                        },
                      ]}
                    />
                  </Card>
                ),
              },
              {
                id: 'connections',
                label: t('ipdr.connections'),
                content: <Connections user={user} from={d.from} to={d.to} />,
              },
            ]}
          />
        </div>
      )}
    </>
  )
}

function Connections({ user, from, to }: { user: string; from: number; to: number }) {
  const api = useIPDR()
  const time = useTime()
  const { purpose } = usePurpose()
  const [dst, setDst] = useState('')
  const [filter, setFilter] = useState('')
  const q = useInfiniteQuery({
    queryKey: ['ipdr', 'connections', user, from, to, filter, purpose],
    initialPageParam: 0,
    queryFn: ({ pageParam }) =>
      api.call<Connection[] | null>('/connections', {
        query: {
          user,
          from,
          to,
          dst: filter,
          before: pageParam || undefined,
          limit: PAGE,
          ...purpose,
        },
      }),
    getNextPageParam: (last) => (last?.length === PAGE ? last[PAGE - 1].ts : undefined),
    retry: false,
  })
  const rows = q.data?.pages.flatMap((p) => p ?? []) ?? []
  return (
    <div className="ipdr-stack">
      <Card>
        <form
          className="gc-form"
          onSubmit={(e) => {
            e.preventDefault()
            setFilter(dst.trim())
          }}
        >
          <Input
            label={t('ipdr.sub.dstFilter')}
            value={dst}
            onChange={(e) => setDst(e.target.value)}
          />
        </form>
      </Card>
      {q.isError && <Alert tone="danger">{errorText(q.error)}</Alert>}
      <Card flush>
        <DataTable
          caption={t('ipdr.connections')}
          rows={rows}
          loading={q.isLoading}
          rowKey={(c) =>
            `${c.ts}/${c.proto}/${c.inside}/${c.inside_port}/${c.dst}/${c.dst_port}/${c.public_port}`
          }
          emptyMessage={t('ipdr.sub.noConnections')}
          columns={[
            {
              id: 'ts',
              header: t('ipdr.searches.when'),
              accessor: (c) => c.ts,
              cell: (c) => <span className="mono">{time(c.ts)}</span>,
            },
            {
              id: 'inside',
              header: t('ipdr.c.inside'),
              accessor: (c) => endpoint(c.inside, c.inside_port),
            },
            {
              id: 'public',
              header: t('ipdr.c.public'),
              accessor: (c) => endpoint(c.public, c.public_port) || '—',
            },
            {
              id: 'dst',
              header: t('ipdr.c.server'),
              accessor: (c) => c.sni || c.dst,
              cell: (c) => (
                <span>
                  <span className="mono">
                    {protoName(c.proto).toUpperCase()} {endpoint(c.dst, c.dst_port)}
                  </span>{' '}
                  {c.sni}
                </span>
              ),
            },
            {
              id: 'net',
              header: t('ipdr.sub.network'),
              accessor: (c) =>
                [c.country && countryName(c.country), c.network || (c.asn ? `AS${c.asn}` : '')]
                  .filter(Boolean)
                  .join(' · '),
            },
            {
              id: 'bytes',
              header: t('ipdr.l.traffic'),
              accessor: (c) => c.bytes,
              cell: (c) => (c.bytes ? formatBytes(c.bytes) : '—'),
              numeric: true,
            },
          ]}
        />
      </Card>
      {q.hasNextPage && (
        <div>
          <Button disabled={q.isFetching} onClick={() => void q.fetchNextPage()}>
            {t('ipdr.more')}
          </Button>
        </div>
      )}
    </div>
  )
}
