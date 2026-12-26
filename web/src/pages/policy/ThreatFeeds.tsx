import { useState } from 'react'
import { compact, ptr } from '../../api/appconfig'
import type { ApplianceConfig, Feed } from '../../api/appconfig'
import { useThreatFeeds, useURLCategories } from '../../api/hooks'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Dialog,
  Input,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { useAuth } from '../../auth/AuthProvider'
import { problemsUnder, RowProblems, useCanEdit, useSave } from '../network/shared'
import type { WorkingConfig } from '../../api/hooks'

/** abuse.ch Feodo Tracker's botnet C2 list (CC0, licence register): the recommended preset. */
const FEODO = 'https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt'

/** IP feed names: a file name on the appliance (pkg/appconfig feedNameRe). */
const FEED_NAME_RE = /^[a-zA-Z0-9_.-]{1,64}$/
/** Domain feed names: the web category feed-<name> (pkg/urlcat FeedNameRe, ADR-0148). */
const DOMAIN_FEED_NAME_RE = /^[a-z0-9][a-z0-9_-]{0,25}$/
const DURATION_RE = /^(\d+(h|m))+$/

/** A feed's state: an IP feed's from the threat feeds, a domain feed's from its web category. */
interface FeedState {
  entries: number
  checked?: string
  updated?: string
  error?: string
}

interface Row {
  index: number // in security.feeds
  feed: Feed
  status?: FeedState
}

/** Threat-intelligence feeds: IP feeds (ADR-0088) are used through address objects of type
 *  feed, domain feeds (ADR-0148) as the web category feed-<name> in app objects. */
export function ThreatFeeds({
  config,
  problems,
  usedBy,
}: {
  config: ApplianceConfig
  problems: WorkingConfig['problems']
  /** Address objects (IP feeds) or app objects (domain feeds) naming a feed. */
  usedBy: (feed: Feed) => string[]
}) {
  const canEdit = useCanEdit()
  const canRead = useAuth().can('analytics:read')
  const status = useThreatFeeds(canRead)
  const cats = useURLCategories(canRead)
  const [adding, setAdding] = useState(false)
  const del = useSave()
  const feeds = config.security?.feeds ?? []
  const ipState = new Map(
    (status.data?.feeds ?? []).map((s): [string, FeedState] => [
      s.name,
      { ...s, entries: s.networks },
    ]),
  )
  const catState = new Map(
    (cats.data?.in_use ?? []).map((c): [string, FeedState] => [
      c.name,
      { ...c, entries: c.domains },
    ]),
  )
  const rows: Row[] = feeds
    .map((feed, index) => ({
      index,
      feed,
      status: feed.type === 'domain' ? catState.get(`feed-${feed.name}`) : ipState.get(feed.name),
    }))
    .filter((r) => r.feed.type === 'ip' || r.feed.type === 'domain')
  const columns: Column<Row>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.feed.name,
      cell: (r) => <span className="mono">{r.feed.name}</span>,
    },
    {
      id: 'type',
      header: t('policy.feedType'),
      accessor: (r) => r.feed.type,
      cell: (r) =>
        r.feed.type === 'domain' ? (
          <span title={t('policy.domainFeedCategory', { category: `feed-${r.feed.name}` })}>
            {t('policy.feedTypeDomain')} <span className="mono">feed-{r.feed.name}</span>
          </span>
        ) : (
          t('policy.feedTypeIP')
        ),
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
      header: t('policy.threatFeedEntries'),
      numeric: true,
      accessor: (r) => r.status?.entries ?? 0,
      cell: (r) => (r.status ? formatNumber(r.status.entries) : '—'),
    },
    {
      id: 'used',
      header: t('policy.usedBy'),
      accessor: (r) => usedBy(r.feed).join(', '),
      cell: (r) => {
        const objs = usedBy(r.feed)
        return objs.length ? (
          <span className="mono">{objs.join(', ')}</span>
        ) : (
          <span className="gc-note">
            {r.feed.type === 'domain' ? t('policy.domainFeedUnused') : t('policy.threatFeedUnused')}
          </span>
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
              <Badge tone={s.entries > 0 ? 'warning' : 'danger'}>
                {s.entries > 0 ? t('policy.threatFeedStale') : t('policy.feedError')}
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
            disabled={usedBy(r.feed).length > 0}
            title={usedBy(r.feed).length > 0 ? t('policy.threatFeedInUse') : undefined}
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
  const [type, setType] = useState<'ip' | 'domain'>('ip')
  const [name, setName] = useState(first ? 'feodo' : '')
  const [url, setUrl] = useState(first ? FEODO : '')
  const [interval, setInterval] = useState('')
  const { save, busy, error } = useSave(onClose)
  const dup = names.includes(name)
  const domain = type === 'domain'
  // Domain feeds are not distributed by Central yet: they need a URL.
  const urlOk = (url === '' && !domain) || /^https:\/\/\S+$/.test(url)
  const ivOk = interval === '' || DURATION_RE.test(interval)
  const nameOk = (domain ? DOMAIN_FEED_NAME_RE : FEED_NAME_RE).test(name)
  const ok = nameOk && !dup && urlOk && ivOk

  const submit = () => {
    const feed: Feed = compact({
      name,
      type,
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
        <Select
          label={t('policy.feedType')}
          value={type}
          onChange={(e) => {
            const next = e.target.value as 'ip' | 'domain'
            setType(next)
            if (next === 'domain' && url === FEODO) {
              setName('')
              setUrl('')
            }
          }}
          options={[
            { value: 'ip', label: t('policy.feedTypeIP') },
            { value: 'domain', label: t('policy.feedTypeDomain') },
          ]}
        />
        <Input
          label={t('network.name')}
          value={name}
          onChange={(e) => setName(e.target.value)}
          hint={domain ? t('policy.domainFeedNameHint') : undefined}
          error={name && (!nameOk || dup) ? t('policy.nameBad') : undefined}
        />
        <Input
          label={t('policy.feedUrl')}
          value={url}
          onChange={(e) => setUrl(e.target.value.trim())}
          hint={domain ? t('policy.domainFeedUrlHint') : t('policy.threatFeedUrlHint')}
          error={url !== '' && !urlOk ? t('policy.feedUrlBad') : undefined}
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
