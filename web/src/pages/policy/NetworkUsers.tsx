import { useState } from 'react'
import { compact, networkUserSecretId, ptr } from '../../api/appconfig'
import type { ApplianceConfig, NetworkGroup, NetworkUser, PatchOp } from '../../api/appconfig'
import { secrets } from '../../api/endpoints'
import type { Problem } from '../../api/types'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  CheckList,
  DataTable,
  Dialog,
  Input,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { problemsUnder, RowProblems, useSave } from '../network/shared'
import { inPrefix, randomPassword, v4 } from '../network/vpnutil'
import { errorMessage, formatDateTime } from '../system/util'

const USER_RE = /^[A-Za-z0-9._@-]{1,64}$/
const GROUP_RE = /^[A-Za-z0-9._-]{1,64}$/
const SERVICES = ['vpn', 'pppoe', 'portal'] as const
const SERVICE_LABEL = {
  vpn: 'netusers.serviceVpn',
  pppoe: 'netusers.servicePppoe',
  portal: 'netusers.servicePortal',
} as const

/** The user's state now: disabled, expired or active. */
function userState(u: NetworkUser, now = Date.now()): 'disabled' | 'expired' | 'active' {
  if (u.disabled) return 'disabled'
  if (u.expires && Date.parse(u.expires) <= now) return 'expired'
  return 'active'
}

/** Where a group is used: by users, and by the consumers that admit it. */
function groupUse(cfg: ApplianceConfig, name: string): number {
  const l = name.toLowerCase()
  const users = (cfg.identity?.users ?? []).filter((u) =>
    (u.groups ?? []).some((g) => g.toLowerCase() === l),
  ).length
  const ra = (cfg.vpn?.ipsec_remote_access?.directory_groups ?? []).some(
    (g) => g.toLowerCase() === l,
  )
  return users + (ra ? 1 : 0)
}

/** identity.users and identity.groups: the network user directory (ADR-0091). */
export function NetworkUsers({
  cfg,
  canEdit,
  problems,
}: {
  cfg: ApplianceConfig
  canEdit: boolean
  problems: Problem[]
}) {
  const users = (cfg.identity?.users ?? []).map((u, index) => ({ u, index }))
  const groups = (cfg.identity?.groups ?? []).map((g, index) => ({ g, index }))
  const [editing, setEditing] = useState<{ u?: NetworkUser; index?: number } | null>(null)
  const [addingGroup, setAddingGroup] = useState(false)
  const [shown, setShown] = useState<{ name: string; password: string } | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const op = useSave()

  const test = (index: number, name: string): PatchOp => ({
    op: 'test',
    path: ptr('identity', 'users', index, 'name'),
    value: name,
  })
  const newPassword = async (index: number, u: NetworkUser) => {
    setErr(null)
    const pw = randomPassword()
    try {
      const id = networkUserSecretId(u.name)
      await secrets.set(id, pw)
      // Reference the secret again so the commit reloads the password and ends old sessions.
      op.save([
        test(index, u.name),
        {
          op: 'replace',
          path: ptr('identity', 'users', index, 'password'),
          value: `secret://${id}`,
        },
      ])
      setShown({ name: u.name, password: pw })
    } catch (e) {
      setErr(errorMessage(e))
    }
  }

  const userCols: Column<(typeof users)[number]>[] = [
    {
      id: 'name',
      header: t('netusers.name'),
      accessor: (r) => r.u.name,
      sortable: true,
      cell: (r) => <strong>{r.u.name}</strong>,
    },
    {
      id: 'groups',
      header: t('users.groups'),
      accessor: (r) => (r.u.groups ?? []).join(', '),
      cell: (r) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          {(r.u.groups ?? []).map((g) => (
            <Badge key={g}>{g}</Badge>
          ))}
        </span>
      ),
    },
    {
      id: 'services',
      header: t('netusers.services'),
      accessor: (r) =>
        r.u.services?.length
          ? r.u.services
              .map((s) =>
                s in SERVICE_LABEL ? t(SERVICE_LABEL[s as keyof typeof SERVICE_LABEL]) : s,
              )
              .join(', ')
          : t('netusers.allServices'),
    },
    {
      id: 'state',
      header: t('vpn.state'),
      accessor: (r) => userState(r.u),
      cell: (r) => {
        const s = userState(r.u)
        return (
          <Badge tone={s === 'active' ? 'success' : s === 'expired' ? 'warning' : 'neutral'}>
            {t(`netusers.state.${s}`)}
          </Badge>
        )
      },
    },
    {
      id: 'expires',
      header: t('netusers.expires'),
      accessor: (r) => r.u.expires ?? '',
      cell: (r) => (r.u.expires ? formatDateTime(r.u.expires) : '—'),
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems problems={problemsUnder(problems, ptr('identity', 'users', r.index))} />
      ),
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) =>
        canEdit && (
          <span className="gc-actions">
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setEditing({ u: r.u, index: r.index })}
            >
              {t('network.edit')}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => void newPassword(r.index, r.u)}>
              {t('vpn.ra.newPassword')}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={() =>
                op.save([
                  test(r.index, r.u.name),
                  r.u.disabled
                    ? { op: 'remove', path: ptr('identity', 'users', r.index, 'disabled') }
                    : {
                        op: 'add',
                        path: ptr('identity', 'users', r.index, 'disabled'),
                        value: true,
                      },
                ])
              }
            >
              {r.u.disabled ? t('netusers.enable') : t('netusers.disable')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              aria-label={t('network.deleteNamed', { name: r.u.name })}
              onClick={() =>
                op.save([
                  test(r.index, r.u.name),
                  { op: 'remove', path: ptr('identity', 'users', r.index) },
                ])
              }
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]

  const groupCols: Column<(typeof groups)[number]>[] = [
    {
      id: 'name',
      header: t('netusers.group'),
      accessor: (r) => r.g.name,
      sortable: true,
      cell: (r) => <strong>{r.g.name}</strong>,
    },
    { id: 'desc', header: t('network.description'), accessor: (r) => r.g.description ?? '' },
    {
      id: 'members',
      header: t('netusers.members'),
      numeric: true,
      accessor: (r) =>
        users.filter((x) =>
          (x.u.groups ?? []).some((g) => g.toLowerCase() === r.g.name.toLowerCase()),
        ).length,
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) => {
        const used = groupUse(cfg, r.g.name)
        return (
          canEdit && (
            <Button
              size="sm"
              variant="danger"
              aria-label={t('network.deleteNamed', { name: r.g.name })}
              disabled={used > 0}
              title={used > 0 ? t('netusers.groupInUse') : undefined}
              onClick={() =>
                op.save([
                  { op: 'test', path: ptr('identity', 'groups', r.index, 'name'), value: r.g.name },
                  { op: 'remove', path: ptr('identity', 'groups', r.index) },
                ])
              }
            >
              {t('common.delete')}
            </Button>
          )
        )
      },
    },
  ]

  return (
    <>
      <Card
        title={t('netusers.title')}
        subtitle={t('netusers.subtitle')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing({})}>
              {t('netusers.add')}
            </Button>
          )
        }
      >
        {(op.error || err) && <Alert tone="danger">{op.error ?? err}</Alert>}
        <DataTable
          columns={userCols}
          rows={users}
          rowKey={(r) => r.u.name}
          caption={t('netusers.title')}
          emptyMessage={t('netusers.none')}
        />
      </Card>
      <Card
        title={t('netusers.groups')}
        subtitle={t('netusers.groupsSub')}
        actions={
          canEdit && (
            <Button size="sm" onClick={() => setAddingGroup(true)}>
              {t('netusers.addGroup')}
            </Button>
          )
        }
      >
        <DataTable
          columns={groupCols}
          rows={groups}
          rowKey={(r) => r.g.name}
          caption={t('netusers.groups')}
          emptyMessage={t('netusers.noGroups')}
        />
      </Card>
      {editing && (
        <UserDialog
          cfg={cfg}
          current={editing.u ? { u: editing.u, index: editing.index ?? 0 } : undefined}
          onClose={() => setEditing(null)}
        />
      )}
      {addingGroup && <GroupDialog cfg={cfg} onClose={() => setAddingGroup(false)} />}
      {shown && (
        <Dialog
          open
          onClose={() => setShown(null)}
          title={t('vpn.ra.passwordFor', { name: shown.name })}
          closeLabel={t('common.close')}
          actions={
            <Button variant="primary" onClick={() => setShown(null)}>
              {t('common.close')}
            </Button>
          }
        >
          <p className="gc-note">{t('vpn.ra.passwordOnce')}</p>
          <p className="mono" data-testid="netuser-password">
            {shown.password}
          </p>
          <p className="gc-note">{t('vpn.ra.passwordCommit')}</p>
        </Dialog>
      )}
    </>
  )
}

/** Converts an RFC 3339 time to the value of a datetime-local input (local time). */
function toLocalInput(iso?: string): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return ''
  const p = (n: number) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`
}

function UserDialog({
  cfg,
  current,
  onClose,
}: {
  cfg: ApplianceConfig
  current?: { u: NetworkUser; index: number }
  onClose: () => void
}) {
  const p = current?.u
  const existing = cfg.identity?.users ?? []
  const [name, setName] = useState(p?.name ?? '')
  const [password, setPassword] = useState('')
  const [groups, setGroups] = useState<string[]>(p?.groups ?? [])
  const [services, setServices] = useState<string[]>(p?.services ?? [])
  const [expires, setExpires] = useState(toLocalInput(p?.expires))
  const [disabled, setDisabled] = useState(!!p?.disabled)
  const [description, setDescription] = useState(p?.description ?? '')
  const [pppoeProfile, setPppoeProfile] = useState(p?.pppoe_profile ?? '')
  const [pppoeAddress, setPppoeAddress] = useState(p?.pppoe_address ?? '')
  const [storing, setStoring] = useState(false)
  const [secretError, setSecretError] = useState<string | null>(null)
  const { save, busy, error } = useSave(onClose)
  const nameOk = USER_RE.test(name)
  const id = networkUserSecretId(name)
  const dup =
    !current &&
    existing.some(
      (u) => u.name.toLowerCase() === name.toLowerCase() || u.password === `secret://${id}`,
    )
  const raDup = (cfg.vpn?.ipsec_remote_access?.users ?? []).some(
    (u) => u.name.toLowerCase() === name.toLowerCase(),
  )
  const pwOk = current ? password === '' || password.length >= 8 : password.length >= 8
  const expiresOk = expires === '' || !Number.isNaN(new Date(expires).getTime())
  // PPPoE server fields (ADR-0092): a static address lies in the chosen profile's pool.
  const pppoeSrv = cfg.network?.pppoe_server
  const profileName = pppoeProfile || pppoeSrv?.default_profile
  const pool = pppoeSrv?.profiles.find((x) => x.name === profileName)?.pool
  const addrOk =
    pppoeAddress === '' || (v4(pppoeAddress) !== null && (!pool || inPrefix(pppoeAddress, pool)))
  const ok = nameOk && !dup && !raDup && pwOk && expiresOk && addrOk

  const submit = async () => {
    setSecretError(null)
    if (password) {
      setStoring(true)
      try {
        await secrets.set(id, password)
      } catch (e) {
        setSecretError(errorMessage(e))
        setStoring(false)
        return
      }
      setStoring(false)
    }
    const user: NetworkUser = compact({
      name,
      password: `secret://${id}`,
      groups: groups.length ? groups : undefined,
      services: services.length && services.length < SERVICES.length ? services : undefined,
      expires: expires ? new Date(expires).toISOString().replace(/\.\d{3}Z$/, 'Z') : undefined,
      disabled: disabled || undefined,
      description: description.trim() || undefined,
      pppoe_profile: pppoeProfile || undefined,
      pppoe_address: pppoeAddress || undefined,
    })
    if (current) {
      save([
        {
          op: 'test',
          path: ptr('identity', 'users', current.index, 'name'),
          value: current.u.name,
        },
        { op: 'replace', path: ptr('identity', 'users', current.index), value: user },
      ])
    } else if (cfg.identity?.users) {
      save([{ op: 'add', path: '/identity/users/-', value: user }])
    } else if (cfg.identity) {
      save([{ op: 'add', path: '/identity/users', value: [user] }])
    } else {
      save([{ op: 'add', path: '/identity', value: { users: [user] } }])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? t('network.editNamed', { name: current.u.name }) : t('netusers.add')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={() => void submit()} disabled={busy || storing || !ok}>
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {(error || secretError) && <Alert tone="danger">{error ?? secretError}</Alert>}
        <Input
          label={t('netusers.name')}
          value={name}
          onChange={(e) => setName(e.target.value.trim())}
          disabled={!!current}
          error={
            name && !nameOk
              ? t('netusers.nameBad')
              : dup
                ? t('network.duplicate', { name })
                : raDup
                  ? t('netusers.raDuplicate')
                  : undefined
          }
        />
        <div className="gc-toolbar" style={{ alignItems: 'flex-end' }}>
          <Input
            label={current ? t('netusers.newPassword') : t('netusers.password')}
            hint={t('netusers.passwordHint')}
            value={password}
            autoComplete="new-password"
            onChange={(e) => setPassword(e.target.value)}
            error={pwOk ? undefined : t('netusers.passwordBad')}
          />
          <Button size="sm" variant="ghost" onClick={() => setPassword(randomPassword())}>
            {t('netusers.generate')}
          </Button>
        </div>
        <CheckList
          label={t('users.groups')}
          options={(cfg.identity?.groups ?? []).map((g) => ({ value: g.name, label: g.name }))}
          value={groups}
          onChange={setGroups}
          emptyLabel={t('netusers.noGroupsYet')}
        />
        <CheckList
          label={t('netusers.services')}
          hint={t('netusers.servicesHint')}
          options={SERVICES.map((s) => ({ value: s, label: t(SERVICE_LABEL[s]) }))}
          value={services}
          onChange={setServices}
        />
        {(pppoeSrv || p?.pppoe_profile || p?.pppoe_address) && (
          <div className="gc-form__row">
            <Select
              label={t('netusers.pppoeProfile')}
              value={pppoeProfile}
              onChange={(e) => setPppoeProfile(e.target.value)}
              options={[
                {
                  value: '',
                  label: t('netusers.pppoeProfileDefault', {
                    name: pppoeSrv?.default_profile ?? '—',
                  }),
                },
                ...(pppoeSrv?.profiles ?? []).map((x) => ({ value: x.name, label: x.name })),
              ]}
            />
            <Input
              label={t('netusers.pppoeAddress')}
              hint={t('netusers.pppoeAddressHint')}
              value={pppoeAddress}
              onChange={(e) => setPppoeAddress(e.target.value.trim())}
              error={addrOk ? undefined : t('netusers.pppoeAddressBad')}
            />
          </div>
        )}
        <Input
          label={t('netusers.expires')}
          hint={t('netusers.expiresHint')}
          type="datetime-local"
          value={expires}
          onChange={(e) => setExpires(e.target.value)}
        />
        <Checkbox
          label={t('netusers.disabled')}
          checked={disabled}
          onChange={(e) => setDisabled(e.target.checked)}
        />
        <Input
          label={t('network.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          maxLength={128}
        />
      </div>
    </Dialog>
  )
}

function GroupDialog({ cfg, onClose }: { cfg: ApplianceConfig; onClose: () => void }) {
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const { save, busy, error } = useSave(onClose)
  const existing = cfg.identity?.groups ?? []
  const dup = existing.some((g) => g.name.toLowerCase() === name.toLowerCase())
  const ok = GROUP_RE.test(name) && !dup
  const submit = () => {
    const g: NetworkGroup = compact({ name, description: description.trim() || undefined })
    save([
      cfg.identity?.groups
        ? { op: 'add', path: '/identity/groups/-', value: g }
        : cfg.identity
          ? { op: 'add', path: '/identity/groups', value: [g] }
          : { op: 'add', path: '/identity', value: { groups: [g] } },
    ])
  }
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('netusers.addGroup')}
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
          label={t('netusers.group')}
          value={name}
          onChange={(e) => setName(e.target.value.trim())}
          error={
            name && !GROUP_RE.test(name)
              ? t('netusers.groupBad')
              : dup
                ? t('network.duplicate', { name })
                : undefined
          }
        />
        <Input
          label={t('network.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          maxLength={128}
        />
      </div>
    </Dialog>
  )
}
