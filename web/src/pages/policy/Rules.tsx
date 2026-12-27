import { useMemo, useState } from 'react'
import type React from 'react'
import { compact, ptr, splitList } from '../../api/appconfig'
import { useRuleHistory, useRuleHits } from '../../api/hooks'
import type { PatchOp } from '../../api/appconfig'
import { newID, priorities } from '../../api/policy'
import type { Action, LogMode, Policy, Priority, Rule } from '../../api/policy'
import {
  Alert,
  Badge,
  Button,
  Card,
  CheckList,
  Checkbox,
  DataTable,
  Dialog,
  Input,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { formatNumber, formatTime, t } from '../../i18n'
import { useLibraryObjects, usePolicyAccess } from './source'
import { problemsUnder, RowProblems, useCanEdit, useSave } from '../network/shared'
import { ActionBadge, ACTIONS, LOG_MODES, Names, SaveLabel, usePolicy } from './common'

interface Row {
  index: number
  rule: Rule
}

const guard = (r: Row): PatchOp => ({
  op: 'test',
  path: ptr('policy', 'rules', r.index, 'id'),
  value: r.rule.id,
})

function matches(r: Rule, q: string): boolean {
  const hay = [
    r.name,
    r.description,
    ...r.from,
    ...r.to,
    ...(r.src ?? []),
    ...(r.dst ?? []),
    ...(r.services ?? []),
    ...(r.apps ?? []),
    ...(r.tags ?? []),
    r.action,
  ]
    .filter(Boolean)
    .join(' ')
    .toLowerCase()
  return hay.includes(q.toLowerCase())
}

export function Rules() {
  const data = usePolicy()
  const canEdit = useCanEdit()
  const [query, setQuery] = useState('')
  const [editing, setEditing] = useState<{ row: Row | null; insertAt: number } | null>(null)
  const ops = useSave()
  const canReadHits = usePolicyAccess('analytics:read')
  const hits = useRuleHits(canReadHits)
  const hitsByID = useMemo(
    () => new Map((hits.data?.rules ?? []).map((h) => [h.id, h])),
    [hits.data],
  )
  const history = useRuleHistory(canReadHits)
  const historyByID = useMemo(
    () => new Map((history.data?.rules ?? []).map((h) => [h.rule_id, h])),
    [history.data],
  )
  const policy = data?.policy
  const problems = data?.problems ?? []
  const rows = useMemo<Row[]>(
    () => (policy?.rules ?? []).map((rule, index) => ({ index, rule })),
    [policy],
  )
  const visible = query ? rows.filter((r) => matches(r.rule, query)) : rows
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [drag, setDrag] = useState<{ from: number; over: number | null } | null>(null)
  const [tagging, setTagging] = useState(false)
  if (!data || !policy) return null
  const last = rows.length - 1
  // Selection is by rule id, so it survives reordering; rules gone from the policy drop out.
  const chosen = rows.filter((r) => selected.has(r.rule.id))
  const select = (ids: string[], on: boolean) =>
    setSelected((cur) => {
      const next = new Set(cur)
      for (const id of ids) {
        if (on) next.add(id)
        else next.delete(id)
      }
      return next
    })
  const allVisible = visible.length > 0 && visible.every((r) => selected.has(r.rule.id))
  // Bulk edits: every guard first (indexes as they are now), then the changes. Removals go
  // from the end so earlier indexes stay valid.
  const bulk = (change: (r: Row) => PatchOp[], descending = false) => {
    const list = [...chosen].sort((a, b) => (descending ? b.index - a.index : a.index - b.index))
    ops.save([...list.map(guard), ...list.flatMap(change)])
    if (descending) setSelected(new Set())
  }
  const setEnabled = (on: boolean) =>
    bulk((r) =>
      r.rule.enabled === on
        ? []
        : [{ op: 'replace', path: ptr('policy', 'rules', r.index, 'enabled'), value: on }],
    )
  const removeChosen = () =>
    bulk((r) => [{ op: 'remove', path: ptr('policy', 'rules', r.index) }], true)
  const addTag = (tag: string) =>
    bulk((r) =>
      (r.rule.tags ?? []).includes(tag)
        ? []
        : r.rule.tags
          ? [{ op: 'add', path: ptr('policy', 'rules', r.index, 'tags', '-'), value: tag }]
          : [{ op: 'add', path: ptr('policy', 'rules', r.index, 'tags'), value: [tag] }],
    )
  // Dragging reorders like the arrows, but only on the full list: a filtered list hides the
  // rules in between.
  const canDrag = canEdit && !query && !ops.busy
  const rowProps = (r: Row) => {
    const cls = [
      canDrag ? 'is-draggable' : '',
      selected.has(r.rule.id) ? 'is-selected' : '',
      drag?.from === r.index ? 'is-dragging' : '',
      drag && drag.over === r.index && drag.from !== r.index ? 'is-drop-target' : '',
      drag && drag.over === r.index && drag.from < r.index ? 'is-drop-after' : '',
    ]
      .filter(Boolean)
      .join(' ')
    if (!canDrag) return { className: cls }
    return {
      className: cls,
      draggable: true,
      onDragStart: (e: React.DragEvent) => {
        e.dataTransfer.effectAllowed = 'move'
        e.dataTransfer.setData('text/plain', r.rule.id)
        setDrag({ from: r.index, over: null })
      },
      onDragOver: (e: React.DragEvent) => {
        if (!drag) return
        e.preventDefault()
        e.dataTransfer.dropEffect = 'move'
        if (drag.over !== r.index) setDrag({ ...drag, over: r.index })
      },
      onDrop: (e: React.DragEvent) => {
        e.preventDefault()
        const from = rows[drag?.from ?? -1]
        setDrag(null)
        if (from && from.index !== r.index) move(from, r.index)
      },
      onDragEnd: () => setDrag(null),
    }
  }

  const move = (r: Row, to: number) =>
    ops.save([
      guard(r),
      { op: 'move', from: ptr('policy', 'rules', r.index), path: ptr('policy', 'rules', to) },
    ])
  const toggle = (r: Row) =>
    ops.save([
      guard(r),
      { op: 'replace', path: ptr('policy', 'rules', r.index, 'enabled'), value: !r.rule.enabled },
    ])
  const remove = (r: Row) =>
    ops.save([guard(r), { op: 'remove', path: ptr('policy', 'rules', r.index) }])
  const duplicate = (r: Row) =>
    ops.save([
      guard(r),
      {
        op: 'add',
        path: ptr('policy', 'rules', r.index + 1),
        value: {
          ...r.rule,
          id: newID(),
          name: t('policy.copyOf', { name: r.rule.name }).slice(0, 128),
        },
      },
    ])

  const columns: Column<Row>[] = [
    ...(canEdit
      ? [
          {
            id: 'sel',
            header: (
              <input
                type="checkbox"
                checked={allVisible}
                onChange={(e) =>
                  select(
                    visible.map((r) => r.rule.id),
                    e.target.checked,
                  )
                }
                aria-label={t('policy.selectAll')}
              />
            ),
            accessor: () => '',
            width: 32,
            cell: (r: Row) => (
              <input
                type="checkbox"
                checked={selected.has(r.rule.id)}
                onChange={(e) => select([r.rule.id], e.target.checked)}
                aria-label={t('policy.selectNamed', { name: r.rule.name })}
              />
            ),
          } satisfies Column<Row>,
        ]
      : []),
    {
      id: 'pos',
      header: '#',
      accessor: (r) => r.index + 1,
      numeric: true,
      width: 48,
      cell: (r) => (
        <span title={canDrag ? t('policy.dragHint') : undefined}>
          {canDrag && (
            <span aria-hidden="true" style={{ color: 'var(--color-text-muted)', marginRight: 4 }}>
              ⠿
            </span>
          )}
          {r.index + 1}
        </span>
      ),
    },
    {
      id: 'on',
      header: t('policy.on'),
      accessor: (r) => (r.rule.enabled ? 1 : 0),
      width: 56,
      cell: (r) => (
        <input
          type="checkbox"
          checked={r.rule.enabled}
          disabled={!canEdit || ops.busy}
          onChange={() => toggle(r)}
          aria-label={t(r.rule.enabled ? 'policy.disableNamed' : 'policy.enableNamed', {
            name: r.rule.name,
          })}
        />
      ),
    },
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.rule.name,
      cell: (r) => (
        <span>
          {r.rule.name}
          {!r.rule.enabled && (
            <>
              {' '}
              <Badge>{t('policy.off')}</Badge>
            </>
          )}
          {(r.rule.tags ?? []).map((tag) => (
            <span key={tag}>
              {' '}
              <Badge tone="info">{tag}</Badge>
            </span>
          ))}
        </span>
      ),
    },
    {
      id: 'zones',
      header: t('policy.fromTo'),
      accessor: (r) => `${r.rule.from.join(',')}>${r.rule.to.join(',')}`,
      cell: (r) => (
        <span className="mono">
          {r.rule.from.join(', ')} → {r.rule.to.join(', ')}
        </span>
      ),
    },
    {
      id: 'src',
      header: t('policy.source'),
      accessor: (r) => (r.rule.src ?? []).join(','),
      cell: (r) => <Names list={r.rule.src} />,
    },
    {
      id: 'dst',
      header: t('policy.destination'),
      accessor: (r) => (r.rule.dst ?? []).join(','),
      cell: (r) => <Names list={r.rule.dst} />,
    },
    {
      id: 'svc',
      header: t('policy.services'),
      accessor: (r) => (r.rule.services ?? []).join(','),
      cell: (r) => <Names list={r.rule.services} />,
    },
    {
      id: 'apps',
      header: t('policy.apps'),
      accessor: (r) => (r.rule.apps ?? []).join(','),
      cell: (r) => <Names list={r.rule.apps} />,
    },
    ...(hits.data
      ? [
          {
            id: 'hits',
            header: t('policy.hits'),
            numeric: true,
            width: 80,
            accessor: (r: Row) => hitsByID.get(r.rule.id)?.packets ?? 0,
            cell: (r: Row) => {
              if (!r.rule.enabled) return '—'
              const h = hitsByID.get(r.rule.id)
              const blocked = h?.app_blocked ?? 0
              return (
                <>
                  {formatNumber(h?.packets ?? 0)}
                  {blocked > 0 && (
                    <div
                      title={t('policy.appBlockedHint')}
                      style={{ fontSize: 'var(--text-xs)', color: 'var(--color-text-muted)' }}
                    >
                      {t('policy.appBlocked', { n: formatNumber(blocked) })}
                    </div>
                  )}
                </>
              )
            },
          } satisfies Column<Row>,
        ]
      : []),
    ...(history.data
      ? [
          {
            id: 'history',
            header: t('policy.history'),
            numeric: true,
            width: 120,
            accessor: (r: Row) => {
              const h = historyByID.get(r.rule.id)
              return (h?.connections ?? 0) + (h?.denied ?? 0)
            },
            cell: (r: Row) => {
              const h = historyByID.get(r.rule.id)
              if (!h) return <span className="gc-note">{t('policy.historyNever')}</span>
              return (
                <>
                  {formatNumber(h.connections + h.denied)}
                  <div style={{ fontSize: 'var(--text-xs)', color: 'var(--color-text-muted)' }}>
                    {t('policy.historyLast', { at: formatTime(h.last_hit) })}
                  </div>
                </>
              )
            },
          } satisfies Column<Row>,
        ]
      : []),
    {
      id: 'action',
      header: t('table.action'),
      accessor: (r) => r.rule.action,
      cell: (r) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          <ActionBadge action={r.rule.action} />
          {r.rule.ips_profile && <Badge tone="info">IPS</Badge>}
          {r.rule.capture_profile && <Badge tone="info">PCAP</Badge>}
          {(r.rule.bandwidth_profile || r.rule.rate_limit_kbps) && (
            <Badge tone="info">{t('policy.limitedBadge')}</Badge>
          )}
          {r.rule.log && r.rule.log !== 'none' && <Badge>log</Badge>}
          <RowProblems problems={problemsUnder(problems, ptr('policy', 'rules', r.index))} />
        </span>
      ),
    },
    {
      id: 'ops',
      header: '',
      accessor: () => '',
      cell: (r) =>
        canEdit && (
          <span className="gc-toolbar" style={{ marginBottom: 0 }}>
            <Button
              size="sm"
              variant="ghost"
              disabled={!!query || r.index === 0 || ops.busy}
              onClick={() => move(r, r.index - 1)}
              aria-label={t('policy.moveUp', { name: r.rule.name })}
            >
              ↑
            </Button>
            <Button
              size="sm"
              variant="ghost"
              disabled={!!query || r.index === last || ops.busy}
              onClick={() => move(r, r.index + 1)}
              aria-label={t('policy.moveDown', { name: r.rule.name })}
            >
              ↓
            </Button>
            <Button
              size="sm"
              onClick={() => setEditing({ row: r, insertAt: r.index })}
              aria-label={t('network.editNamed', { name: r.rule.name })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => duplicate(r)}
              aria-label={t('policy.duplicateNamed', { name: r.rule.name })}
            >
              {t('policy.duplicate')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              onClick={() => remove(r)}
              aria-label={t('network.deleteNamed', { name: r.rule.name })}
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]

  return (
    <div className="gc-stack">
      {ops.error && <Alert tone="danger">{ops.error}</Alert>}
      <Card
        title={t('policy.rules')}
        subtitle={t('policy.rulesSub', { action: policy.defaults.inter_zone_action })}
        actions={
          canEdit && (
            <Button
              size="sm"
              variant="primary"
              onClick={() => setEditing({ row: null, insertAt: rows.length })}
            >
              {t('policy.addRule')}
            </Button>
          )
        }
      >
        <div className="gc-toolbar">
          <Input
            label={t('policy.search')}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={t('policy.searchHint')}
          />
          {query && (
            <span className="gc-note">
              {t('policy.filtered', { shown: visible.length, total: rows.length })}
            </span>
          )}
        </div>
        {canEdit && chosen.length > 0 && (
          <div className="gc-toolbar" role="group" aria-label={t('policy.bulkActions')}>
            <span className="gc-note">{t('policy.selectedN', { n: chosen.length })}</span>
            <Button size="sm" disabled={ops.busy} onClick={() => setEnabled(true)}>
              {t('policy.enable')}
            </Button>
            <Button size="sm" disabled={ops.busy} onClick={() => setEnabled(false)}>
              {t('policy.disable')}
            </Button>
            <Button size="sm" disabled={ops.busy} onClick={() => setTagging(true)}>
              {t('policy.addTag')}
            </Button>
            <Button size="sm" variant="danger" disabled={ops.busy} onClick={removeChosen}>
              {t('policy.deleteN', { n: chosen.length })}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
              {t('policy.clearSelection')}
            </Button>
          </div>
        )}
        <DataTable
          columns={columns}
          rows={visible}
          rowKey={(r) => r.rule.id}
          caption={t('policy.rules')}
          emptyMessage={query ? t('policy.noMatch') : t('policy.noRules')}
          rowProps={rowProps}
        />
        {canEdit && !query && rows.length > 1 && <p className="gc-note">{t('policy.dragNote')}</p>}
        {history.data && <p className="gc-note">{t('policy.historyHint')}</p>}
        {hits.data && (
          <p className="gc-note">
            {t('policy.hitsNote', {
              default: formatNumber(hitsByID.get('default')?.packets ?? 0),
              at: new Date(hits.data.at).toLocaleTimeString(),
            })}
            {hitsByID.has('protection') &&
              ' ' +
                t('policy.protectionHits', {
                  n: formatNumber(hitsByID.get('protection')?.packets ?? 0),
                })}
          </p>
        )}
      </Card>
      {tagging && (
        <TagDialog
          onClose={() => setTagging(false)}
          onSave={(tag) => {
            setTagging(false)
            addTag(tag)
          }}
        />
      )}
      {editing && (
        <RuleDialog
          policy={policy}
          profiles={profiles(data.config)}
          row={editing.row}
          insertAt={editing.insertAt}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

function profiles(cfg: {
  security?: { ips_profiles?: Array<{ name: string }>; capture_profiles?: Array<{ name: string }> }
}) {
  return {
    ips: (cfg.security?.ips_profiles ?? []).map((p) => p.name),
    capture: (cfg.security?.capture_profiles ?? []).map((p) => p.name),
  }
}

function RuleDialog({
  policy,
  profiles,
  row,
  insertAt,
  onClose,
}: {
  policy: Policy
  profiles: { ips: string[]; capture: string[] }
  row: Row | null
  insertAt: number
  onClose: () => void
}) {
  const r = row?.rule
  const [name, setName] = useState(r?.name ?? '')
  const [enabled, setEnabled] = useState(r?.enabled ?? true)
  const [from, setFrom] = useState<string[]>(r?.from ?? [])
  const [to, setTo] = useState<string[]>(r?.to ?? [])
  const [src, setSrc] = useState<string[]>(r?.src ?? [])
  const [dst, setDst] = useState<string[]>(r?.dst ?? [])
  const [services, setServices] = useState<string[]>(r?.services ?? [])
  const [apps, setApps] = useState<string[]>(r?.apps ?? [])
  const [schedule, setSchedule] = useState(r?.schedule ?? '')
  const [users, setUsers] = useState((r?.users ?? []).join(', '))
  const [action, setAction] = useState<Action>(r?.action ?? 'allow')
  const [log, setLog] = useState<LogMode>(r?.log ?? 'none')
  const [ips, setIps] = useState(r?.ips_profile ?? '')
  const [capture, setCapture] = useState(r?.capture_profile ?? '')
  // A rule's rate_limit_kbps (the shorthand) shows as its own choice until a profile replaces it.
  const legacyRate = r?.rate_limit_kbps ? `rate:${r.rate_limit_kbps}` : ''
  const [bandwidth, setBandwidth] = useState(r?.bandwidth_profile ?? legacyRate)
  const [dscp, setDscp] = useState(r?.dscp !== undefined ? String(r.dscp) : '')
  const [priority, setPriority] = useState<Priority | ''>(r?.priority ?? '')
  const [description, setDescription] = useState(r?.description ?? '')
  const [tags, setTags] = useState((r?.tags ?? []).join(', '))
  const { save, busy, error } = useSave(onClose)

  const zones = [
    { value: 'any', label: t('policy.any') },
    ...policy.zones.map((z) => ({ value: z.name })),
  ]
  // A package's own objects, then those of its libraries it does not override (ADR-0161).
  const lib = useLibraryObjects()
  const withLib = (own: string[], extra: string[]) => [
    ...own,
    ...extra.filter((n) => !own.includes(n)),
  ]
  const addr = withLib(
    (policy.address_objects ?? []).map((o) => o.name),
    lib.address,
  ).map((value) => ({ value }))
  const svc = withLib(
    (policy.service_objects ?? []).map((o) => o.name),
    lib.service,
  ).map((value) => ({ value }))
  const appObjs = withLib(
    (policy.app_objects ?? []).map((o) => o.name),
    lib.app,
  ).map((value) => ({ value }))
  const sched = withLib(
    (policy.schedules ?? []).map((s) => s.name),
    lib.schedule,
  ).map((value) => ({ value, label: value }))
  const dscpNum = dscp === '' ? undefined : Number(dscp)
  const dscpBad =
    dscpNum !== undefined && (!Number.isInteger(dscpNum) || dscpNum < 0 || dscpNum > 63)
  const ok = name.trim().length > 0 && from.length > 0 && to.length > 0 && !dscpBad

  const submit = () => {
    const rule: Rule = compact({
      id: r?.id ?? newID(),
      name: name.trim(),
      enabled,
      from,
      to,
      src,
      dst,
      services,
      apps,
      users: splitList(users),
      schedule: schedule || undefined,
      action,
      log: log === 'none' ? undefined : log,
      ips_profile: action === 'allow' ? ips || undefined : undefined,
      capture_profile: capture || undefined,
      rate_limit_kbps:
        action === 'allow' && bandwidth === legacyRate && legacyRate
          ? r?.rate_limit_kbps
          : undefined,
      bandwidth_profile:
        action === 'allow' && bandwidth && !bandwidth.startsWith('rate:') ? bandwidth : undefined,
      dscp: action === 'allow' ? dscpNum : undefined,
      priority: action === 'allow' ? priority || undefined : undefined,
      description: description.trim() || undefined,
      tags: splitList(tags),
    })
    if (row) {
      save([guard(row), { op: 'replace', path: ptr('policy', 'rules', row.index), value: rule }])
    } else {
      save([{ op: 'add', path: ptr('policy', 'rules', insertAt), value: rule }])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.rule.name }) : t('policy.addRule')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || !ok}>
            <SaveLabel />
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <div className="gc-form__row">
          <Input
            label={t('network.name')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={128}
          />
          <Select
            label={t('table.action')}
            value={action}
            onChange={(e) => setAction(e.target.value as Action)}
            options={ACTIONS}
          />
        </div>
        <Checkbox
          label={t('policy.enabled')}
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
        <div className="gc-form__row">
          <CheckList
            label={t('policy.fromZones')}
            options={zones}
            value={from}
            onChange={setFrom}
            hint={t('policy.zoneRequired')}
          />
          <CheckList
            label={t('policy.toZones')}
            options={zones}
            value={to}
            onChange={setTo}
            hint={t('policy.zoneRequired')}
          />
        </div>
        <div className="gc-form__row">
          <CheckList
            label={t('policy.source')}
            options={addr}
            value={src}
            onChange={setSrc}
            emptyLabel={t('policy.any')}
          />
          <CheckList
            label={t('policy.destination')}
            options={addr}
            value={dst}
            onChange={setDst}
            emptyLabel={t('policy.any')}
          />
        </div>
        <div className="gc-form__row">
          <CheckList
            label={t('policy.services')}
            options={svc}
            value={services}
            onChange={setServices}
            emptyLabel={t('policy.any')}
          />
          <CheckList
            label={t('policy.apps')}
            options={appObjs}
            value={apps}
            onChange={setApps}
            emptyLabel={t('policy.any')}
          />
        </div>
        <Input
          label={t('policy.users')}
          hint={t('policy.usersHint')}
          value={users}
          onChange={(e) => setUsers(e.target.value)}
          placeholder="staff, alice"
        />
        <div className="gc-form__row">
          <Select
            label={t('policy.schedule')}
            value={schedule}
            onChange={(e) => setSchedule(e.target.value)}
            options={[{ value: '', label: t('policy.always') }, ...sched]}
          />
          <Select
            label={t('policy.logging')}
            value={log}
            onChange={(e) => setLog(e.target.value as LogMode)}
            options={LOG_MODES}
            hint={action === 'allow' ? t('policy.logAllowHint') : t('policy.logDenyHint')}
          />
        </div>
        <div className="gc-form__row">
          <Select
            label={t('policy.ipsProfile')}
            value={ips}
            onChange={(e) => setIps(e.target.value)}
            disabled={action !== 'allow'}
            options={[
              { value: '', label: t('policy.noInspection') },
              ...profiles.ips.map((p) => ({ value: p, label: p })),
            ]}
          />
          <Select
            label={t('policy.captureProfile')}
            value={capture}
            onChange={(e) => setCapture(e.target.value)}
            options={[
              { value: '', label: t('policy.noCapture') },
              ...profiles.capture.map((p) => ({ value: p, label: p })),
            ]}
          />
        </div>
        <div className="gc-form__row">
          <Select
            label={t('policy.bandwidth')}
            value={bandwidth}
            onChange={(e) => setBandwidth(e.target.value)}
            disabled={action !== 'allow'}
            hint={t('policy.bandwidthHint')}
            options={[
              { value: '', label: t('policy.unlimited') },
              ...(legacyRate
                ? [
                    {
                      value: legacyRate,
                      label: t('policy.rateEachWay', { kbps: r?.rate_limit_kbps ?? 0 }),
                    },
                  ]
                : []),
              ...(policy.bandwidth_profiles ?? []).map((p) => ({ value: p.name, label: p.name })),
            ]}
          />
          <Input
            label={t('policy.dscp')}
            inputMode="numeric"
            value={dscp}
            placeholder={t('policy.dscpNone')}
            onChange={(e) => setDscp(e.target.value.replace(/\D/g, ''))}
            disabled={action !== 'allow'}
            hint={t('policy.dscpHint')}
            error={dscpBad ? t('policy.dscpRange') : undefined}
          />
          <Select
            label={t('policy.priority')}
            value={priority}
            onChange={(e) => setPriority(e.target.value as Priority | '')}
            disabled={action !== 'allow'}
            hint={t('policy.priorityHint')}
            options={[
              { value: '', label: t('policy.priorityByDscp') },
              ...priorities.map((p) => ({ value: p, label: t(`shaper.class.${p}`) })),
            ]}
          />
        </div>
        <Input
          label={t('network.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          maxLength={256}
        />
        <Input
          label={t('policy.tags')}
          value={tags}
          onChange={(e) => setTags(e.target.value)}
          hint={t('policy.tagsHint')}
        />
      </div>
    </Dialog>
  )
}

function TagDialog({ onClose, onSave }: { onClose: () => void; onSave: (tag: string) => void }) {
  const [tag, setTag] = useState('')
  const ok = /^[A-Za-z0-9_.:-]{1,32}$/.test(tag.trim())
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('policy.addTag')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" disabled={!ok} onClick={() => onSave(tag.trim())}>
            {t('policy.addTag')}
          </Button>
        </>
      }
    >
      <Input
        label={t('policy.tag')}
        value={tag}
        onChange={(e) => setTag(e.target.value)}
        hint={t('policy.tagHint')}
        error={tag && !ok ? t('policy.tagHint') : undefined}
      />
    </Dialog>
  )
}
