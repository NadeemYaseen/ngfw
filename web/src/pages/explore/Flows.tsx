import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { analytics } from '../../api/endpoints'
import type { AnalyticsFlow } from '../../api/types'
import { Alert, Badge, Button, Card, DataTable, Input, Select } from '../../design/components'
import type { Column } from '../../design/components'
import { formatBytes, formatNumber, t } from '../../i18n'
import { errorMessage } from '../system/util'
import { endpoint, formatDateTimeMs, protoName, useFilters, WindowSelect } from './common'
import { SavedViews } from './SavedViews'

type Filters = ReturnType<typeof useFilters>

/** The filters of this view, also what a saved view stores. */
export const FLOW_FILTERS = [
  'window',
  'session',
  'ip',
  'port',
  'app',
  'zone',
  'verdict',
  'user',
  'q',
]

const VERDICTS = ['', 'allow', 'deny', 'reject'].map((v) => ({
  value: v,
  label: v || t('clients.anyVerdict'),
}))

/** TCP flags as letters (SYN, ACK, FIN, RST, PSH, URG). */
export function tcpFlags(f: number) {
  const names: Array<[number, string]> = [
    [0x02, 'S'],
    [0x10, 'A'],
    [0x01, 'F'],
    [0x04, 'R'],
    [0x08, 'P'],
    [0x20, 'U'],
  ]
  return names
    .filter(([b]) => f & b)
    .map(([, n]) => n)
    .join('')
}

/** Raw flow records (UI-06): each direction of a connection per export interval, with the
 *  interfaces, TCP flags and DPI fields sessions are built from. */
export function Flows({ filters: f }: { filters: Filters }) {
  const [before, setBefore] = useState<number | undefined>()
  const query = { ...f.query(FLOW_FILTERS), before }
  const q = useQuery({
    queryKey: ['analytics', 'flows', query],
    queryFn: () => analytics.flows(query),
    retry: false,
  })
  const reset = (patch: Record<string, string>) => {
    setBefore(undefined)
    f.set(patch)
  }
  const current = Object.fromEntries(
    FLOW_FILTERS.map((k) => [k, f.get(k)]).filter(([, v]) => v),
  ) as Record<string, string>
  const columns: Column<AnalyticsFlow>[] = [
    {
      id: 'ts',
      header: t('table.time'),
      accessor: (r) => r.ts,
      cell: (r) => <span className="mono">{formatDateTimeMs(r.ts)}</span>,
      width: 170,
    },
    {
      id: 'flow',
      header: t('threats.flow'),
      accessor: (r) => r.src,
      cell: (r) => (
        <span className="mono">
          {protoName(r.proto)} {endpoint(r.src, r.src_port)} → {endpoint(r.dst, r.dst_port)}
        </span>
      ),
    },
    {
      id: 'dir',
      header: t('flows.direction'),
      accessor: (r) => r.direction,
      cell: (r) => (
        <Badge tone={r.direction === 'fwd' ? 'info' : 'neutral'}>
          {t(`flows.dir.${r.direction}`)}
        </Badge>
      ),
    },
    {
      id: 'ifs',
      header: t('flows.interfaces'),
      accessor: (r) => `${r.in_if}>${r.out_if}`,
      cell: (r) => (
        <span className="mono">
          {r.in_if || '—'} → {r.out_if || '—'}
        </span>
      ),
    },
    {
      id: 'flags',
      header: t('flows.flags'),
      accessor: (r) => r.tcp_flags,
      cell: (r) => (r.proto === 6 ? <span className="mono">{tcpFlags(r.tcp_flags)}</span> : '—'),
    },
    {
      id: 'packets',
      header: t('flows.packets'),
      accessor: (r) => r.packets,
      numeric: true,
      cell: (r) => formatNumber(r.packets),
    },
    {
      id: 'bytes',
      header: t('table.bytes'),
      accessor: (r) => r.bytes,
      numeric: true,
      cell: (r) => formatBytes(r.bytes),
    },
    {
      id: 'app',
      header: t('table.app'),
      accessor: (r) => r.app,
      cell: (r) => (
        <span>
          {r.app || '—'}
          {r.sni && <span className="gc-note"> {r.sni}</span>}
          {r.ja4 && <span className="gc-note mono"> {r.ja4}</span>}
        </span>
      ),
    },
    {
      id: 'verdict',
      header: t('clients.verdict'),
      accessor: (r) => r.verdict,
      cell: (r) => (
        <span title={r.rule_name || r.rule_id}>
          <Badge tone={r.verdict === 'allow' ? 'success' : 'danger'}>{r.verdict}</Badge>
        </span>
      ),
    },
    {
      id: 'rule',
      header: t('clients.rule'),
      accessor: (r) => r.rule_name,
      cell: (r) => r.rule_name || '—',
    },
  ]
  return (
    <>
      <Card>
        <div className="gc-form__row">
          <WindowSelect value={f.get('window')} onChange={(v) => reset({ window: v })} />
          <Input
            label={t('threats.ip')}
            value={f.get('ip')}
            onChange={(e) => reset({ ip: e.target.value.trim() })}
          />
          <Input
            label={t('clients.port')}
            inputMode="numeric"
            value={f.get('port')}
            onChange={(e) => reset({ port: e.target.value.replace(/\D/g, '') })}
          />
          <Input
            label={t('table.app')}
            value={f.get('app')}
            onChange={(e) => reset({ app: e.target.value })}
          />
          <Input
            label={t('clients.user')}
            value={f.get('user')}
            onChange={(e) => reset({ user: e.target.value.trim() })}
          />
          <Select
            label={t('clients.verdict')}
            value={f.get('verdict')}
            onChange={(e) => reset({ verdict: e.target.value })}
            options={VERDICTS}
          />
          <Input
            label={t('flows.search')}
            value={f.get('q')}
            onChange={(e) => reset({ q: e.target.value })}
            placeholder={t('flows.searchHint')}
          />
          {f.get('session') && (
            <Button size="sm" onClick={() => reset({ session: '' })}>
              {t('flows.allSessions')}
            </Button>
          )}
        </div>
        <SavedViews
          view="flows"
          current={current}
          apply={(p) => reset(Object.fromEntries(FLOW_FILTERS.map((k) => [k, p[k] ?? ''])))}
        />
      </Card>
      {q.isError && (
        <Alert tone="info" title={t('dashboard.unavailableTitle')}>
          {errorMessage(q.error)}
        </Alert>
      )}
      <Card title={t('flows.title')} subtitle={t('flows.subtitle')} flush>
        <DataTable
          columns={columns}
          rows={q.data?.flows ?? []}
          rowKey={(r) => `${r.ts}-${r.direction}-${r.src}-${r.src_port}-${r.dst_port}`}
          caption={t('flows.title')}
          loading={q.isLoading}
          emptyMessage={t('flows.none')}
        />
      </Card>
      <div className="gc-form__actions" style={{ marginTop: 'var(--space-3)' }}>
        {before && <Button onClick={() => setBefore(undefined)}>{t('threats.newest')}</Button>}
        {q.data?.next_before && (
          <Button onClick={() => setBefore(q.data!.next_before)}>{t('audit.older')}</Button>
        )}
      </div>
    </>
  )
}
