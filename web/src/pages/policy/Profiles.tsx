import { useState } from 'react'
import { compact, ptr, splitList } from '../../api/appconfig'
import type { IPSProfile } from '../../api/appconfig'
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
import { RuleFeeds } from './RuleFeeds'

/** Rules that inspect with a profile: enabled or not, they keep the name referenced. */
function usedBy(policy: Policy, name: string): number {
  return policy.rules.filter((r) => r.ips_profile === name).length
}

const SEVERITIES = [0, 1, 2, 3, 4]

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
      </Card>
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
  const { save, busy, error } = useSave(onClose)
  const dup = !current && names.includes(name)
  const sids = parseSIDs(suppress)
  const ok =
    NAME_RE.test(name) && !dup && sids !== null && OVERRIDES.every(([k]) => parsed[k] !== null)

  const submit = () => {
    const catList = splitList(cats)
    const obj: IPSProfile = compact({
      name,
      mode,
      categories: catList.length ? catList : undefined,
      drop_on_severity: mode === 'ips' && severity > 0 ? severity : undefined,
      suppress: sids && sids.length ? sids : undefined,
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
      </div>
    </Dialog>
  )
}
