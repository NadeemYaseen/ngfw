import { useState } from 'react'
import { compact, ptr, splitList } from '../../api/appconfig'
import type { AlertBlock, IPSProfile, L2Guard, Suppression } from '../../api/appconfig'
import type { Policy } from '../../api/policy'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  DataTable,
  Dialog,
  Input,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { problemsUnder, RowProblems, useCanEdit, useSave } from '../network/shared'
import { NAME_RE, usePolicy } from './common'
import { CaptureProfiles } from './CaptureProfiles'
import { RuleFeeds } from './RuleFeeds'

/** Rules that inspect with a profile: enabled or not, they keep the name referenced. */
function usedBy(policy: Policy, name: string): number {
  return policy.rules.filter((r) => r.ips_profile === name).length
}

const SEVERITIES = [0, 1, 2, 3, 4]
const BLOCK_ADDRESSES = ['none', 'source', 'destination', 'both'] as const
const ADDR_LABEL = {
  none: 'policy.ipsBlockAddrNone',
  source: 'policy.ipsBlockAddrSource',
  destination: 'policy.ipsBlockAddrDestination',
  both: 'policy.ipsBlockAddrBoth',
} as const

/** "severity ≤ 2, source for 60 min", or empty when the profile does not block. */
function blockSummary(b?: AlertBlock): string {
  if (!b?.on_severity) return ''
  const addr = b.address && b.address !== 'none' ? b.address : ''
  return addr
    ? t('policy.ipsBlockSummaryAddr', {
        n: b.on_severity,
        addr: t(ADDR_LABEL[addr]),
        m: b.address_minutes || 60,
      })
    : t('policy.ipsBlockSummary', { n: b.on_severity })
}

/** An IPv4/IPv6 address or CIDR network, loosely: the agent validates it exactly. */
const NET_RE = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]*)(\/\d{1,3})?$/

type OverrideKey = 'disable_sids' | 'enable_sids' | 'drop_sids' | 'alert_sids'
const OVERRIDES = [
  ['disable_sids', 'policy.ipsDisableSids', 'policy.ipsDisableSidsHint'],
  ['enable_sids', 'policy.ipsEnableSids', 'policy.ipsEnableSidsHint'],
  ['drop_sids', 'policy.ipsDropSids', 'policy.ipsDropSidsHint'],
  ['alert_sids', 'policy.ipsAlertSids', 'policy.ipsAlertSidsHint'],
] as const

/** Policy › Profiles: the IPS profiles rules select (security.ips_profiles; ADR-0033, ADR-0035). */
export function Profiles() {
  const data = usePolicy()
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<{ index: number; p: IPSProfile } | 'new' | null>(null)
  const del = useSave()
  if (!data) return null
  const { policy, config, problems } = data
  const list = config.security?.ips_profiles ?? []
  const rows = list.map((p, index) => ({ index, p }))
  const columns: Column<(typeof rows)[number]>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.p.name,
      sortable: true,
      cell: (r) => <span className="mono">{r.p.name}</span>,
    },
    {
      id: 'mode',
      header: t('policy.ipsMode'),
      accessor: (r) => r.p.mode,
      cell: (r) =>
        r.p.mode === 'ips' ? (
          <Badge tone="danger">{t('policy.ipsModeIps')}</Badge>
        ) : (
          <Badge tone="info">{t('policy.ipsModeIds')}</Badge>
        ),
    },
    {
      id: 'cats',
      header: t('policy.ipsCategories'),
      accessor: (r) => (r.p.categories ?? []).join(', ') || t('policy.ipsAllCategories'),
    },
    {
      id: 'suppress',
      header: t('policy.ipsSuppress'),
      accessor: (r) => (r.p.suppress ?? []).length,
      numeric: true,
    },
    {
      id: 'block',
      header: t('policy.ipsBlockColumn'),
      accessor: (r) => blockSummary(r.p.block) || '—',
    },
    {
      id: 'bypass',
      header: t('policy.ipsBypassColumn'),
      accessor: (r) =>
        [
          r.p.bypass_after_mb ? t('policy.ipsBypassAfter', { n: r.p.bypass_after_mb }) : '',
          ...(r.p.bypass_apps ?? []),
        ]
          .filter(Boolean)
          .join(', ') || '—',
    },
    {
      id: 'refs',
      header: t('policy.usedBy'),
      accessor: (r) => usedBy(policy, r.p.name),
      numeric: true,
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems problems={problemsUnder(problems, ptr('security', 'ips_profiles', r.index))} />
      ),
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) => {
        const refs = usedBy(policy, r.p.name)
        return (
          canEdit && (
            <span className="gc-toolbar" style={{ marginBottom: 0 }}>
              <Button
                size="sm"
                onClick={() => setEditing(r)}
                aria-label={t('network.editNamed', { name: r.p.name })}
              >
                {t('network.edit')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                disabled={refs > 0}
                title={refs > 0 ? t('policy.inUse', { n: refs }) : undefined}
                aria-label={t('network.deleteNamed', { name: r.p.name })}
                onClick={() =>
                  del.save([
                    {
                      op: 'test',
                      path: ptr('security', 'ips_profiles', r.index, 'name'),
                      value: r.p.name,
                    },
                    { op: 'remove', path: ptr('security', 'ips_profiles', r.index) },
                  ])
                }
              >
                {t('common.delete')}
              </Button>
            </span>
          )
        )
      },
    },
  ]
  return (
    <div className="gc-stack">
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      <Card
        title={t('policy.ipsProfiles')}
        subtitle={t('policy.ipsProfilesSub')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('policy.addIpsProfile')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.p.name}
          caption={t('policy.ipsProfiles')}
          emptyMessage={t('policy.noIpsProfiles')}
        />
      </Card>
      <RuleFeeds config={config} problems={problems} />
      <CaptureProfiles policy={policy} config={config} problems={problems} canEdit={canEdit} />
      <Card title={t('policy.ipsFailure')}>
        {(
          [
            ['ips_fail_closed', 'policy.ipsFailClosed', 'policy.ipsFailClosedHint'],
            ['ips_fail_open_busy', 'policy.ipsFailOpenBusy', 'policy.ipsFailOpenBusyHint'],
          ] as const
        ).map(([key, label, hint]) => (
          <Checkbox
            key={key}
            label={t(label)}
            hint={t(hint)}
            checked={!!config.security?.[key]}
            disabled={!canEdit || del.busy}
            onChange={(e) =>
              del.save([
                config.security
                  ? {
                      op: config.security[key] === undefined ? 'add' : 'replace',
                      path: `/security/${key}`,
                      value: e.target.checked,
                    }
                  : { op: 'add', path: '/security', value: { [key]: e.target.checked } },
              ])
            }
          />
        ))}
        <BlockExceptions
          value={config.security?.block_exceptions ?? []}
          hasSecurity={!!config.security}
          canEdit={canEdit}
        />
      </Card>
      <Suppressions value={config.security?.suppressions ?? []} canEdit={canEdit} />
      <L2GuardCard
        value={config.security?.l2_guard}
        hasSecurity={!!config.security}
        canEdit={canEdit}
      />
      {editing && (
        <ProfileDialog
          current={editing === 'new' ? null : editing}
          names={list.map((p) => p.name)}
          hasSecurity={!!config.security}
          hasList={!!config.security?.ips_profiles}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

/** Parses "2210044, 2013028" into SIDs; null when an entry is not a positive integer. */
function parseSIDs(s: string): number[] | null {
  const out: number[] = []
  for (const part of splitList(s)) {
    if (!/^\d{1,10}$/.test(part) || Number(part) < 1 || Number(part) > 0xffffffff) return null
    out.push(Number(part))
  }
  return [...new Set(out)]
}

function ProfileDialog({
  current,
  names,
  hasSecurity,
  hasList,
  onClose,
}: {
  current: { index: number; p: IPSProfile } | null
  names: string[]
  hasSecurity: boolean
  hasList: boolean
  onClose: () => void
}) {
  const p = current?.p
  const [name, setName] = useState(p?.name ?? '')
  const [mode, setMode] = useState<IPSProfile['mode']>(p?.mode ?? 'ids')
  const [cats, setCats] = useState((p?.categories ?? []).join(', '))
  const [suppress, setSuppress] = useState((p?.suppress ?? []).join(', '))
  // Per-SID overrides of the managed rule feeds (suricata-update order, ADR-0037 addendum).
  const [overrides, setOverrides] = useState<Record<OverrideKey, string>>({
    disable_sids: (p?.disable_sids ?? []).join(', '),
    enable_sids: (p?.enable_sids ?? []).join(', '),
    drop_sids: (p?.drop_sids ?? []).join(', '),
    alert_sids: (p?.alert_sids ?? []).join(', '),
  })
  const parsed = Object.fromEntries(OVERRIDES.map(([k]) => [k, parseSIDs(overrides[k])])) as Record<
    OverrideKey,
    number[] | null
  >
  const [severity, setSeverity] = useState(p?.drop_on_severity ?? 0)
  const [blockSev, setBlockSev] = useState(p?.block?.on_severity ?? 0)
  const [blockCats, setBlockCats] = useState((p?.block?.categories ?? []).join(', '))
  const [blockAddr, setBlockAddr] = useState<(typeof BLOCK_ADDRESSES)[number]>(
    p?.block?.address || 'none',
  )
  const [blockMin, setBlockMin] = useState(String(p?.block?.address_minutes || 60))
  // Flow bypass (ADR-0090): off unless set.
  const [bypassMB, setBypassMB] = useState(p?.bypass_after_mb ? String(p.bypass_after_mb) : '')
  const [bypassApps, setBypassApps] = useState((p?.bypass_apps ?? []).join(', '))
  const bypassMBOk = bypassMB === '' || (/^\d{1,6}$/.test(bypassMB) && +bypassMB <= 100000)
  const minutesOk = /^\d{1,5}$/.test(blockMin) && +blockMin >= 1 && +blockMin <= 10080
  const { save, busy, error } = useSave(onClose)
  const dup = !current && names.includes(name)
  const sids = parseSIDs(suppress)
  const ok =
    NAME_RE.test(name) &&
    !dup &&
    sids !== null &&
    OVERRIDES.every(([k]) => parsed[k] !== null) &&
    (blockSev === 0 || blockAddr === 'none' || minutesOk) &&
    bypassMBOk

  const blockPolicy = (): AlertBlock => {
    const catList = splitList(blockCats)
    return compact({
      on_severity: blockSev,
      categories: catList.length ? catList : undefined,
      address: blockAddr === 'none' ? undefined : blockAddr,
      address_minutes: blockAddr !== 'none' && +blockMin !== 60 ? +blockMin : undefined,
    })
  }

  const submit = () => {
    const catList = splitList(cats)
    const obj: IPSProfile = compact({
      name,
      mode,
      categories: catList.length ? catList : undefined,
      drop_on_severity: mode === 'ips' && severity > 0 ? severity : undefined,
      suppress: sids && sids.length ? sids : undefined,
      block: blockSev > 0 ? blockPolicy() : undefined,
      bypass_after_mb: bypassMB !== '' && +bypassMB > 0 ? +bypassMB : undefined,
      bypass_apps: splitList(bypassApps).length ? splitList(bypassApps) : undefined,
      ...Object.fromEntries(
        OVERRIDES.filter(([k]) => (k !== 'drop_sids' || mode === 'ips') && parsed[k]?.length).map(
          ([k]) => [k, parsed[k]],
        ),
      ),
    })
    if (current) {
      save([
        {
          op: 'test',
          path: ptr('security', 'ips_profiles', current.index, 'name'),
          value: current.p.name,
        },
        { op: 'replace', path: ptr('security', 'ips_profiles', current.index), value: obj },
      ])
    } else if (hasList) {
      save([{ op: 'add', path: '/security/ips_profiles/-', value: obj }])
    } else if (hasSecurity) {
      save([{ op: 'add', path: '/security/ips_profiles', value: [obj] }])
    } else {
      save([{ op: 'add', path: '/security', value: { ips_profiles: [obj] } }])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? t('network.editNamed', { name: current.p.name }) : t('policy.addIpsProfile')}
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
          disabled={!!current}
          error={!current && name && (!NAME_RE.test(name) || dup) ? t('policy.nameBad') : undefined}
        />
        <Select
          label={t('policy.ipsMode')}
          value={mode}
          onChange={(e) => setMode(e.target.value as IPSProfile['mode'])}
          options={[
            { value: 'ids', label: t('policy.ipsModeIdsLong') },
            { value: 'ips', label: t('policy.ipsModeIpsLong') },
          ]}
          hint={mode === 'ips' ? t('policy.ipsModeIpsHint') : t('policy.ipsModeIdsHint')}
        />
        <Input
          label={t('policy.ipsCategories')}
          value={cats}
          onChange={(e) => setCats(e.target.value)}
          placeholder="emerging-malware, emerging-exploit"
          hint={t('policy.ipsCategoriesHint')}
        />
        <Input
          label={t('policy.ipsSuppress')}
          value={suppress}
          onChange={(e) => setSuppress(e.target.value)}
          placeholder="2210044, 2013028"
          hint={t('policy.ipsSuppressHint')}
          error={sids === null ? t('policy.ipsSuppressBad') : undefined}
        />
        {OVERRIDES.filter(([k]) => k !== 'drop_sids' || mode === 'ips').map(([k, label, hint]) => (
          <Input
            key={k}
            label={t(label)}
            value={overrides[k]}
            onChange={(e) => setOverrides({ ...overrides, [k]: e.target.value })}
            placeholder="2010935, 2019401"
            hint={t(hint)}
            error={parsed[k] === null ? t('policy.ipsSuppressBad') : undefined}
          />
        ))}
        {mode === 'ips' && (
          <Select
            label={t('policy.ipsDropOnSeverity')}
            value={String(severity)}
            onChange={(e) => setSeverity(Number(e.target.value))}
            options={SEVERITIES.map((s) => ({
              value: String(s),
              label: s === 0 ? t('policy.ipsDropRulesOnly') : t('policy.ipsSeverityUpTo', { n: s }),
            }))}
            hint={t('policy.ipsDropOnSeverityHint')}
          />
        )}
        <Select
          label={t('policy.ipsBlock')}
          value={String(blockSev)}
          onChange={(e) => setBlockSev(Number(e.target.value))}
          options={SEVERITIES.map((s) => ({
            value: String(s),
            label: s === 0 ? t('policy.ipsBlockOff') : t('policy.ipsBlockUpTo', { n: s }),
          }))}
          hint={t('policy.ipsBlockHint')}
        />
        {blockSev > 0 && (
          <>
            <Input
              label={t('policy.ipsBlockCategories')}
              value={blockCats}
              onChange={(e) => setBlockCats(e.target.value)}
              placeholder="A Network Trojan was detected"
              hint={t('policy.ipsBlockCategoriesHint')}
            />
            <Select
              label={t('policy.ipsBlockAddress')}
              value={blockAddr}
              onChange={(e) => setBlockAddr(e.target.value as (typeof BLOCK_ADDRESSES)[number])}
              options={BLOCK_ADDRESSES.map((a) => ({ value: a, label: t(ADDR_LABEL[a]) }))}
              hint={t('policy.ipsBlockAddressHint')}
            />
            {blockAddr !== 'none' && (
              <Input
                label={t('policy.ipsBlockMinutes')}
                value={blockMin}
                inputMode="numeric"
                onChange={(e) => setBlockMin(e.target.value.trim())}
                error={minutesOk ? undefined : t('policy.ipsBlockMinutesBad')}
              />
            )}
          </>
        )}
        <Input
          label={t('policy.ipsBypassMB')}
          value={bypassMB}
          inputMode="numeric"
          placeholder={t('policy.ipsBypassNever')}
          onChange={(e) => setBypassMB(e.target.value.trim())}
          hint={t('policy.ipsBypassMBHint')}
          error={bypassMBOk ? undefined : t('policy.ipsBypassMBBad')}
        />
        <Input
          label={t('policy.ipsBypassApps')}
          value={bypassApps}
          onChange={(e) => setBypassApps(e.target.value)}
          placeholder="YouTube, Netflix, cat:SoftwareUpdate"
          hint={t('policy.ipsBypassAppsHint')}
        />
      </div>
    </Dialog>
  )
}

/** security.block_exceptions: networks alert-driven blocking never blocks (ADR-0054). */
function BlockExceptions({
  value,
  hasSecurity,
  canEdit,
}: {
  value: string[]
  hasSecurity: boolean
  canEdit: boolean
}) {
  const [text, setText] = useState(value.join(', '))
  const { save, busy, error } = useSave()
  const list = splitList(text)
  const bad = list.some((e) => !NET_RE.test(e))
  const changed = list.join(',') !== value.join(',')
  const submit = () =>
    save([
      hasSecurity
        ? list.length
          ? {
              op: value.length ? 'replace' : 'add',
              path: '/security/block_exceptions',
              value: list,
            }
          : { op: 'remove', path: '/security/block_exceptions' }
        : { op: 'add', path: '/security', value: { block_exceptions: list } },
    ])
  return (
    <div className="gc-form" style={{ marginTop: 'var(--space-4)' }}>
      {error && <Alert tone="danger">{error}</Alert>}
      <Input
        label={t('policy.blockExceptions')}
        value={text}
        onChange={(e) => setText(e.target.value)}
        placeholder="10.0.0.0/8, 192.0.2.10"
        hint={t('policy.blockExceptionsHint')}
        error={bad ? t('policy.blockExceptionsBad') : undefined}
        disabled={!canEdit || busy}
      />
      {canEdit && (
        <div className="gc-form__actions">
          <Button size="sm" variant="primary" onClick={submit} disabled={busy || bad || !changed}>
            {t('network.saveToCandidate')}
          </Button>
        </div>
      )}
    </div>
  )
}

const ADDR_RE = /^(\d{1,3}(\.\d{1,3}){3}|[0-9a-fA-F:]*:[0-9a-fA-F:.]*)$/

/** security.l2_guard: ARP-spoofing, address-conflict and loop alerts (FW-14, ADR-0103). */
function L2GuardCard({
  value,
  hasSecurity,
  canEdit,
}: {
  value: L2Guard | undefined
  hasSecurity: boolean
  canEdit: boolean
}) {
  const [on, setOn] = useState(!value?.disabled)
  const [storm, setStorm] = useState(value?.storm_pps ? String(value.storm_pps) : '')
  const [moves, setMoves] = useState(value?.mac_moves ? String(value.mac_moves) : '')
  const [prot, setProt] = useState((value?.protected ?? []).join(', '))
  const { save, busy, error } = useSave()
  const protList = splitList(prot)
  const stormOk = storm === '' || (/^\d+$/.test(storm) && +storm >= 100 && +storm <= 10000000)
  const movesOk = moves === '' || (/^\d+$/.test(moves) && +moves >= 1 && +moves <= 1000000)
  const protOk = protList.every((a) => ADDR_RE.test(a))
  const next = compact({
    disabled: on ? undefined : true,
    storm_pps: storm ? +storm : undefined,
    mac_moves: moves ? +moves : undefined,
    protected: protList.length ? protList : undefined,
  }) as L2Guard
  const changed = JSON.stringify(next) !== JSON.stringify(compact({ ...(value ?? {}) }))
  const submit = () =>
    save([
      hasSecurity
        ? Object.keys(next).length
          ? { op: value ? 'replace' : 'add', path: '/security/l2_guard', value: next }
          : { op: 'remove', path: '/security/l2_guard' }
        : { op: 'add', path: '/security', value: { l2_guard: next } },
    ])
  return (
    <Card title={t('policy.l2Guard')} subtitle={t('policy.l2GuardHint')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <Checkbox
          label={t('policy.l2GuardOn')}
          checked={on}
          disabled={!canEdit || busy}
          onChange={(e) => setOn(e.target.checked)}
        />
        <div className="gc-form__row">
          <Input
            label={t('policy.l2StormPPS')}
            value={storm}
            inputMode="numeric"
            placeholder="2000"
            onChange={(e) => setStorm(e.target.value.trim())}
            error={stormOk ? undefined : t('policy.l2StormPPSBad')}
            disabled={!canEdit || busy || !on}
          />
          <Input
            label={t('policy.l2MACMoves')}
            value={moves}
            inputMode="numeric"
            placeholder="20"
            onChange={(e) => setMoves(e.target.value.trim())}
            error={movesOk ? undefined : t('policy.l2MACMovesBad')}
            disabled={!canEdit || busy || !on}
          />
        </div>
        <Input
          label={t('policy.l2Protected')}
          value={prot}
          placeholder="192.168.1.10, 192.168.1.11"
          hint={t('policy.l2ProtectedHint')}
          onChange={(e) => setProt(e.target.value)}
          error={protOk ? undefined : t('policy.l2ProtectedBad')}
          disabled={!canEdit || busy || !on}
        />
        {canEdit && (
          <div className="gc-form__actions">
            <Button
              size="sm"
              variant="primary"
              onClick={submit}
              disabled={busy || !changed || !stormOk || !movesOk || !protOk}
            >
              {t('network.saveToCandidate')}
            </Button>
          </div>
        )}
      </div>
    </Card>
  )
}

/** security.suppressions: signatures silenced everywhere or for some hosts (ADR-0105). */
function Suppressions({ value, canEdit }: { value: Suppression[]; canEdit: boolean }) {
  const { save, busy, error } = useSave()
  const rows = value.map((s, i) => ({ ...s, i }))
  const columns: Column<Suppression & { i: number }>[] = [
    {
      id: 'sid',
      header: 'SID',
      accessor: (s) => s.sid,
      cell: (s) => <span className="mono">{s.gid && s.gid > 1 ? `${s.gid}:${s.sid}` : s.sid}</span>,
    },
    {
      id: 'scope',
      header: t('policy.suppressScope'),
      accessor: (s) => s.track ?? '',
      cell: (s) =>
        s.track ? (
          <span>
            {t(
              s.track === 'by_src'
                ? 'tune.bySrc'
                : s.track === 'by_dst'
                  ? 'tune.byDst'
                  : 'tune.byEither',
            )}
            : <span className="mono">{(s.ips ?? []).join(', ')}</span>
          </span>
        ) : (
          t('tune.everywhere')
        ),
    },
    {
      id: 'note',
      header: t('tune.note'),
      accessor: (s) => s.note ?? '',
      cell: (s) => s.note || '—',
    },
    ...(canEdit
      ? [
          {
            id: 'remove',
            header: '',
            accessor: (s: Suppression & { i: number }) => s.i,
            cell: (s: Suppression & { i: number }) => (
              <Button
                size="sm"
                variant="ghost"
                disabled={busy}
                onClick={() => save([{ op: 'remove', path: `/security/suppressions/${s.i}` }])}
                aria-label={t('policy.suppressRemove', { sid: String(s.sid) })}
              >
                {t('common.delete')}
              </Button>
            ),
          },
        ]
      : []),
  ]
  return (
    <Card title={t('policy.suppressions')} subtitle={t('policy.suppressionsHint')} flush>
      {error && <Alert tone="danger">{error}</Alert>}
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(s) => String(s.i)}
        caption={t('policy.suppressions')}
        emptyMessage={t('policy.suppressionsNone')}
      />
    </Card>
  )
}
