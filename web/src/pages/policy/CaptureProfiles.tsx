import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { compact, ptr } from '../../api/appconfig'
import { secrets } from '../../api/endpoints'
import type { ApplianceConfig, CaptureProfile } from '../../api/appconfig'
import type { Problem } from '../../api/types'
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
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { problemsUnder, RowProblems, useSave } from '../network/shared'

/** Rules that capture with a profile: enabled or not, they keep the name referenced. */
function usedBy(policy: Policy, name: string): number {
  return policy.rules.filter((r) => r.capture_profile === name).length
}

const MAX_PROFILES = 64
const NAME_RE = /^[a-zA-Z0-9_-]{1,32}$/ // security.capture_profiles[].name

/** Policy › Profiles: capture profiles rules select (security.capture_profiles; ADR-0060). */
export function CaptureProfiles({
  policy,
  config,
  problems,
  canEdit,
}: {
  policy: Policy
  config: ApplianceConfig
  problems: Problem[]
  canEdit: boolean
}) {
  const [editing, setEditing] = useState<{ index: number; p: CaptureProfile } | 'new' | null>(null)
  const del = useSave()
  const list = config.security?.capture_profiles ?? []
  const rows = list.map((p, index) => ({ index, p }))
  const columns: Column<(typeof rows)[number]>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.p.name,
      sortable: true,
      cell: (r) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          <span className="mono">{r.p.name}</span>
          <RowProblems
            problems={problemsUnder(problems, ptr('security', 'capture_profiles', r.index))}
          />
        </span>
      ),
    },
    {
      id: 'mode',
      header: t('capture.mode'),
      accessor: (r) => (r.p.on_alert_only ? 1 : 0),
      cell: (r) =>
        r.p.on_alert_only ? (
          <Badge tone="warning">{t('capture.onAlert')}</Badge>
        ) : (
          <Badge tone="info">{t('capture.always')}</Badge>
        ),
    },
    {
      id: 'snaplen',
      header: t('capture.snaplen'),
      accessor: (r) => r.p.snaplen ?? 1600,
      numeric: true,
    },
    {
      id: 'limit',
      header: t('capture.perDay'),
      accessor: (r) => r.p.max_mb_per_day ?? 0,
      cell: (r) => (r.p.max_mb_per_day ? `${r.p.max_mb_per_day} MB` : t('capture.noLimit')),
    },
    {
      id: 'refs',
      header: t('policy.usedBy'),
      accessor: (r) => usedBy(policy, r.p.name),
      numeric: true,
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
                      path: ptr('security', 'capture_profiles', r.index, 'name'),
                      value: r.p.name,
                    },
                    { op: 'remove', path: ptr('security', 'capture_profiles', r.index) },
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
    <Card
      title={t('capture.profiles')}
      subtitle={t('capture.profilesSub')}
      actions={
        canEdit &&
        list.length < MAX_PROFILES && (
          <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
            {t('capture.addProfile')}
          </Button>
        )
      }
    >
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r) => r.p.name}
        caption={t('capture.profiles')}
        emptyMessage={t('capture.noProfiles')}
      />
      <DiskShare
        value={config.security?.capture_disk_percent}
        hasSecurity={!!config.security}
        canEdit={canEdit}
      />
      <Encryption
        value={!!config.security?.capture_encrypt}
        hasSecurity={!!config.security}
        canEdit={canEdit}
      />
      <p className="gc-note">{t('capture.note')}</p>
      {editing && (
        <ProfileDialog
          current={editing === 'new' ? null : editing}
          names={list.map((p) => p.name)}
          hasSecurity={!!config.security}
          hasList={!!config.security?.capture_profiles}
          onClose={() => setEditing(null)}
        />
      )}
    </Card>
  )
}

function DiskShare({
  value,
  hasSecurity,
  canEdit,
}: {
  value?: number
  hasSecurity: boolean
  canEdit: boolean
}) {
  const [v, setV] = useState(value === undefined ? '' : String(value))
  const { save, busy, error } = useSave()
  const n = Number(v)
  const bad = v !== '' && (!Number.isInteger(n) || n < 1 || n > 80)
  const changed = v !== (value === undefined ? '' : String(value))
  const submit = () => {
    if (v === '') {
      save([{ op: 'remove', path: '/security/capture_disk_percent' }])
    } else if (!hasSecurity) {
      save([{ op: 'add', path: '/security', value: { capture_disk_percent: n } }])
    } else {
      save([
        {
          op: value === undefined ? 'add' : 'replace',
          path: '/security/capture_disk_percent',
          value: n,
        },
      ])
    }
  }
  return (
    <div className="gc-form" style={{ marginTop: 'var(--space-3)' }}>
      {error && <Alert tone="danger">{error}</Alert>}
      <div className="gc-form__row" style={{ alignItems: 'flex-end' }}>
        <Input
          label={t('capture.diskPercent')}
          inputMode="numeric"
          value={v}
          placeholder="20"
          hint={t('capture.diskPercentHint')}
          onChange={(e) => setV(e.target.value.replace(/\D/g, ''))}
          error={bad ? t('capture.diskPercentBad') : undefined}
          disabled={!canEdit}
        />
        {canEdit && (
          <Button onClick={submit} disabled={busy || bad || !changed}>
            {t('network.saveToCandidate')}
          </Button>
        )}
      </div>
    </div>
  )
}

/** security.capture_encrypt (SEC-05, ADR-0124) and how the appliance keeps its key. */
function Encryption({
  value,
  hasSecurity,
  canEdit,
}: {
  value: boolean
  hasSecurity: boolean
  canEdit: boolean
}) {
  const [on, setOn] = useState(value)
  const { save, busy, error } = useSave()
  const keys = useQuery({ queryKey: ['secrets', 'list'], queryFn: secrets.list, retry: false })
  const protection = keys.data?.protection
  const submit = () => {
    if (!on) {
      save([{ op: 'remove', path: '/security/capture_encrypt' }])
    } else if (!hasSecurity) {
      save([{ op: 'add', path: '/security', value: { capture_encrypt: true } }])
    } else {
      save([{ op: 'add', path: '/security/capture_encrypt', value: true }])
    }
  }
  return (
    <div className="gc-form" style={{ marginTop: 'var(--space-3)' }}>
      {error && <Alert tone="danger">{error}</Alert>}
      <div className="gc-form__row" style={{ alignItems: 'flex-end' }}>
        <Checkbox
          label={t('capture.encryptLabel')}
          hint={t('capture.encryptHint')}
          checked={on}
          onChange={(e) => setOn(e.target.checked)}
          disabled={!canEdit}
        />
        {canEdit && (
          <Button onClick={submit} disabled={busy || on === value}>
            {t('network.saveToCandidate')}
          </Button>
        )}
      </div>
      {protection && (
        <p className="gc-note" data-testid="key-protection">
          {protection.protection === 'tpm' ? (
            <Badge tone="success">{t('capture.keyTpm')}</Badge>
          ) : (
            <Badge tone="warning">{t('capture.keyFile')}</Badge>
          )}{' '}
          {protection.protection === 'tpm'
            ? t('capture.keyTpmHint')
            : t('capture.keyFileHint', { detail: protection.detail ?? '' })}
        </p>
      )}
    </div>
  )
}

function ProfileDialog({
  current,
  names,
  hasSecurity,
  hasList,
  onClose,
}: {
  current: { index: number; p: CaptureProfile } | null
  names: string[]
  hasSecurity: boolean
  hasList: boolean
  onClose: () => void
}) {
  const p = current?.p
  const [name, setName] = useState(p?.name ?? '')
  const [onAlert, setOnAlert] = useState(!!p?.on_alert_only)
  const [snaplen, setSnaplen] = useState(p?.snaplen ? String(p.snaplen) : '')
  const [perDay, setPerDay] = useState(p?.max_mb_per_day ? String(p.max_mb_per_day) : '')
  const { save, busy, error } = useSave(onClose)

  const nameBad = !NAME_RE.test(name) || (name !== p?.name && names.includes(name))
  const snap = Number(snaplen)
  const snapBad = snaplen !== '' && (!Number.isInteger(snap) || snap < 64 || snap > 65535)
  const mb = Number(perDay)
  const mbBad = perDay !== '' && (!Number.isInteger(mb) || mb < 0 || mb > 1_000_000)

  const submit = () => {
    const obj: CaptureProfile = compact({
      name,
      on_alert_only: onAlert || undefined,
      snaplen: snaplen === '' ? undefined : snap,
      max_mb_per_day: perDay === '' || mb === 0 ? undefined : mb,
    })
    if (current) {
      save([
        {
          op: 'test',
          path: ptr('security', 'capture_profiles', current.index, 'name'),
          value: p!.name,
        },
        { op: 'replace', path: ptr('security', 'capture_profiles', current.index), value: obj },
      ])
    } else if (hasList) {
      save([{ op: 'add', path: '/security/capture_profiles/-', value: obj }])
    } else if (hasSecurity) {
      save([{ op: 'add', path: '/security/capture_profiles', value: [obj] }])
    } else {
      save([{ op: 'add', path: '/security', value: { capture_profiles: [obj] } }])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? t('network.editNamed', { name: p!.name }) : t('capture.addProfile')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || nameBad || snapBad || mbBad}>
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
          error={name !== '' && nameBad ? t('capture.nameBad') : undefined}
        />
        <Checkbox
          label={t('capture.onAlertLabel')}
          hint={t('capture.onAlertHint')}
          checked={onAlert}
          onChange={(e) => setOnAlert(e.target.checked)}
        />
        <div className="gc-form__row">
          <Input
            label={t('capture.snaplen')}
            inputMode="numeric"
            value={snaplen}
            placeholder="1600"
            hint={t('capture.snaplenHint')}
            onChange={(e) => setSnaplen(e.target.value.replace(/\D/g, ''))}
            error={snapBad ? t('capture.snaplenBad') : undefined}
          />
          <Input
            label={t('capture.perDayLabel')}
            inputMode="numeric"
            value={perDay}
            placeholder={t('capture.noLimit')}
            onChange={(e) => setPerDay(e.target.value.replace(/\D/g, ''))}
            error={mbBad ? t('capture.perDayBad') : undefined}
          />
        </div>
      </div>
    </Dialog>
  )
}
