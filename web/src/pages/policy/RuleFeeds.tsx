import { useState } from 'react'
import { compact, ptr } from '../../api/appconfig'
import type { ApplianceConfig, Feed } from '../../api/appconfig'
import { useRulesets } from '../../api/hooks'
import type { Ruleset } from '../../api/types'
import { Alert, Badge, Button, Card, DataTable, Dialog, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { useAuth } from '../../auth/AuthProvider'
import { problemsUnder, RowProblems, useCanEdit, useSave } from '../network/shared'
import type { WorkingConfig } from '../../api/hooks'
import { NAME_RE } from './common'
import { CustomRules } from './CustomRules'

/** Feed names that are targets in the update repository (pkg/appconfig feedNameRe). */
const FEED_NAME_RE = /^[a-zA-Z0-9_.-]{1,64}$/

/** The ET Open ruleset for Suricata 7+ (rules.emergingthreats.net, BSD with some GPL-2.0 SIDs). */
const ET_OPEN = 'https://rules.emergingthreats.net/open/suricata-7.0.3/emerging.rules.tar.gz'

interface Row {
  index: number // in security.feeds
  feed: Feed
  status?: Ruleset
}

/** Rule feeds the ruleset manager fetches into gencore.rules (security.feeds, ADR-0037). */
export function RuleFeeds({
  config,
  problems,
}: {
  config: ApplianceConfig
  problems: WorkingConfig['problems']
}) {
  const canEdit = useCanEdit()
  const canRead = useAuth().can('analytics:read')
  const status = useRulesets(canRead)
  const [adding, setAdding] = useState(false)
  const del = useSave()
  const feeds = config.security?.feeds ?? []
  const byName = new Map((status.data?.feeds ?? []).map((s) => [s.name, s]))
  const rows: Row[] = feeds
    .map((feed, index) => ({ index, feed, status: byName.get(feed.name) }))
    .filter((r) => r.feed.type === 'suricata-rules')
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
      id: 'rules',
      header: t('policy.feedRules'),
      numeric: true,
      accessor: (r) => r.status?.rules ?? 0,
      cell: (r) => (r.status ? formatNumber(r.status.rules) : '—'),
    },
    {
      id: 'drops',
      header: t('policy.feedDrops'),
      numeric: true,
      accessor: (r) => r.status?.drops ?? 0,
      cell: (r) => (r.status ? formatNumber(r.status.drops) : '—'),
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
              <Badge tone="danger">{t('policy.feedError')}</Badge> {s.error}
            </span>
          )
        if (!s.last_success) return <Badge>{t('policy.feedPending')}</Badge>
        return (
          <span title={new Date(s.last_success).toLocaleString()}>
            <Badge tone="success">{t('policy.feedOk')}</Badge>
            {s.skipped > 0 && ` ${t('policy.feedSkipped', { n: formatNumber(s.skipped) })}`}
            {s.gpl_rules > 0 && ` ${t('policy.feedGPL', { n: formatNumber(s.gpl_rules) })}`}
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
        title={t('policy.ruleFeeds')}
        subtitle={t('policy.ruleFeedsSub')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setAdding(true)}>
              {t('policy.addFeed')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.feed.name}
          caption={t('policy.ruleFeeds')}
          emptyMessage={t('policy.noFeeds')}
        />
      </Card>
      <CustomRules config={config} problems={problems} status={status.data?.custom} />
      {adding && (
        <FeedDialog
          names={feeds.map((f) => f.name)}
          config={config}
          onClose={() => setAdding(false)}
        />
      )}
    </>
  )
}

const DURATION_RE = /^(\d+(h|m))+$/

function FeedDialog({
  names,
  config,
  onClose,
}: {
  names: string[]
  config: ApplianceConfig
  onClose: () => void
}) {
  const first = !names.includes('et-open')
  const [name, setName] = useState(first ? 'et-open' : '')
  const [url, setUrl] = useState(first ? ET_OPEN : '')
  const [interval, setInterval] = useState('')
  const { save, busy, error } = useSave(onClose)
  const dup = names.includes(name)
  // Empty: the feed comes signed with Gencore's updates (rulesets/<name>.tar.gz).
  const urlOk = url === '' || /^https:\/\/\S+$/.test(url)
  const ivOk = interval === '' || DURATION_RE.test(interval)
  const nameOk = url === '' ? FEED_NAME_RE.test(name) : NAME_RE.test(name)
  const ok = nameOk && !dup && urlOk && ivOk

  const submit = () => {
    const feed: Feed = compact({
      name,
      type: 'suricata-rules',
      url: url || undefined,
      interval: url ? interval || undefined : undefined,
    })
    if (config.security?.feeds) save([{ op: 'add', path: '/security/feeds/-', value: feed }])
    else if (config.security) save([{ op: 'add', path: '/security/feeds', value: [feed] }])
    else save([{ op: 'add', path: '/security', value: { feeds: [feed] } }])
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={t('policy.addFeed')}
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
          error={name && (!nameOk || dup) ? t('policy.nameBad') : undefined}
        />
        <Input
          label={t('policy.feedUrl')}
          value={url}
          onChange={(e) => setUrl(e.target.value.trim())}
          hint={t('policy.feedUrlHint')}
          error={url && !urlOk ? t('policy.feedUrlBad') : undefined}
        />
        {url !== '' && (
          <Input
            label={t('policy.feedInterval')}
            value={interval}
            onChange={(e) => setInterval(e.target.value.trim())}
            placeholder="24h"
            hint={t('policy.feedIntervalHint')}
            error={!ivOk ? t('policy.feedIntervalBad') : undefined}
          />
        )}
      </div>
    </Dialog>
  )
}
