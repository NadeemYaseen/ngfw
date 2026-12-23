import { useState } from 'react'
import { compact, ptr } from '../../api/appconfig'
import type { ApplianceConfig, Feed } from '../../api/appconfig'
import { useThreatFeeds } from '../../api/hooks'
import type { ThreatFeed } from '../../api/types'
import { Alert, Badge, Button, Card, DataTable, Dialog, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { useAuth } from '../../auth/AuthProvider'
import { problemsUnder, RowProblems, useCanEdit, useSave } from '../network/shared'
import type { WorkingConfig } from '../../api/hooks'

/** abuse.ch Feodo Tracker's botnet C2 list (CC0, licence register): the recommended preset. */
const FEODO = 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt'

/** IP feed names: a file name on the appliance (pkg/appconfig feedNameRe). */
const FEED_NAME_RE = /^[a-zA-Z0-9_.-]{1,64}$/
const DURATION_RE = /^(\d+(h|m))+$/

interface Row {
  index: number // in security.feeds
  feed: Feed
  status?: ThreatFeed
}

/** Threat-intelligence IP feeds (security.feeds of type ip, ADR-0088): used through address
 *  objects of type feed. */
export function ThreatFeeds({
  config,
  problems,
  usedBy,
}: {
  config: ApplianceConfig
  problems: WorkingConfig['problems']
  /** Address objects naming each feed. */
  usedBy: (feed: string) => string[]
}) {
  const canEdit = useCanEdit()
  const canRead = useAuth().can('analytics:read')
  const status = useThreatFeeds(canRead)
  const [adding, setAdding] = useState(false)
  const del = useSave()
  const feeds = config.security?.feeds ?? []
  const byName = new Map((status.data?.feeds ?? []).map((s) => [s.name, s]))
  const rows: Row[] = feeds
    .map((feed, index) => ({ index, feed, status: byName.get(feed.name) }))
    .filter((r) => r.feed.type === 'ip')
  const columns: Column<Row>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.feed.name,
      cell: (r) => <span className="mono">{r.feed.name}</span>,
    },
    {
      id: 'url',
      header: t('policy.feedUrl'),
      accessor: (r) => r.feed.url ?? '',
      cell: (r) =>
        r.feed.url ? (
          <span className="mono" style={{ wordBreak: 'break-all' }}>
            {r.feed.url}
          </span>
        ) : (
          <span className="gc-note">{t('policy.threatFeedFromUpdates')}</span>
        ),
    },
    {
      id: 'networks',
      header: t('policy.threatFeedNetworks'),
      numeric: true,
      accessor: (r) => r.status?.networks ?? 0,
      cell: (r) => (r.status ? formatNumber(r.status.networks) : '—'),
    },
    {
      id: 'used',
      header: t('policy.usedBy'),
      accessor: (r) => usedBy(r.feed.name).join(', '),
      cell: (r) => {
        const objs = usedBy(r.feed.name)
        return objs.length ? (
          <span className="mono">{objs.join(', ')}</span>
        ) : (
          <span className="gc-note">{t('policy.threatFeedUnused')}</span>
        )
      },
    },
    {
      id: 'state',
      header: t('policy.feedState'),
      accessor: (r) => r.status?.error ?? '',
      cell: (r) => {
        const s = r.status
        if (r.feed.disabled) return <Badge>{t('policy.feedDisabled')}</Badge>
        if (!s) return '—'
        if (s.error)
          return (
            <span title={s.error}>
              <Badge tone={s.networks > 0 ? 'warning' : 'danger'}>
                {s.networks > 0 ? t('policy.threatFeedStale') : t('policy.feedError')}
              </Badge>{' '}
              {s.error}
            </span>
          )
        if (!s.checked) return <Badge>{t('policy.feedPending')}</Badge>
        return (
          <span title={new Date(s.checked).toLocaleString()}>
            <Badge tone="success">{t('policy.feedOk')}</Badge>
            {s.updated &&
              ` ${t('policy.threatFeedChanged', { when: new Date(s.updated).toLocaleString() })}`}
          </span>
        )
      },
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems problems={problemsUnder(problems, ptr('security', 'feeds', r.index))} />
      ),
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) =>
        canEdit && (
          <Button
            size="sm"
            variant="danger"
            aria-label={t('network.deleteNamed', { name: r.feed.name })}
            disabled={usedBy(r.feed.name).length > 0}
            title={usedBy(r.feed.name).length > 0 ? t('policy.threatFeedInUse') : undefined}
            onClick={() =>
              del.save([
                { op: 'test', path: ptr('security', 'feeds', r.index, 'name'), value: r.feed.name },
                { op: 'remove', path: ptr('security', 'feeds', r.index) },
              ])
            }
          >
            {t('common.delete')}
          </Button>
        ),
    },
  ]
  return (
    <>
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      <Card
        title={t('policy.threatFeeds')}
        subtitle={t('policy.threatFeedsSub')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setAdding(true)}>
              {t('policy.addThreatFeed')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.feed.name}
          caption={t('policy.threatFeeds')}
          emptyMessage={t('policy.noThreatFeeds')}
        />
      </Card>
      {adding && (
        <ThreatFeedDialog
          names={feeds.map((f) => f.name)}
          config={config}
          onClose={() => setAdding(false)}
        />
      )}
    </>
  )
}

function ThreatFeedDialog({
  names,
  config,
  onClose,
}: {
  names: string[]
  config: ApplianceConfig
  onClose: () => void
}) {
  const first = !names.includes('feodo')
  const [name, setName] = useState(first ? 'feodo' : '')
  const [url, setUrl] = useState(first ? FEODO : '')
  const [interval, setInterval] = useState('')
  const { save, busy, error } = useSave(onClose)
  const dup = names.includes(name)
  const urlOk = url === '' || /^https:\/\/\S+$/.test(url)
  const ivOk = interval === '' || DURATION_RE.test(interval)
  const ok = FEED_NAME_RE.test(name) && !dup && urlOk && ivOk

  const submit = () => {
    const feed: Feed = compact({
      name,
      type: 'ip',
      url: url || undefined,
      interval: interval || undefined,
    })
    if (config.security?.feeds) save([{ op: 'add', path: '/security/feeds/-', value: feed }])
    else if (config.security) save([{ op: 'add', path: '/security/feeds', value: [feed] }])
    else save([{ op: 'add', path: '/security', value: { feeds: [feed] } }])
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={t('policy.addThreatFeed')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || !ok}>
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <Input
          label={t('network.name')}
          value={name}
          onChange={(e) => setName(e.target.value)}
          error={name && (!FEED_NAME_RE.test(name) || dup) ? t('policy.nameBad') : undefined}
        />
        <Input
          label={t('policy.feedUrl')}
          value={url}
          onChange={(e) => setUrl(e.target.value.trim())}
          hint={t('policy.threatFeedUrlHint')}
          error={!urlOk ? t('policy.feedUrlBad') : undefined}
        />
        <Input
          label={t('policy.feedInterval')}
          value={interval}
          onChange={(e) => setInterval(e.target.value.trim())}
          placeholder="1h"
          hint={t('policy.threatFeedIntervalHint')}
          error={!ivOk ? t('policy.feedIntervalBad') : undefined}
        />
      </div>
    </Dialog>
  )
}
