import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../../api/client'
import { compact, ptr } from '../../api/appconfig'
import type {
  ApplianceConfig,
  Network,
  PatchOp,
  PPPoEProfile,
  PPPoEServer,
} from '../../api/appconfig'
import { secrets } from '../../api/endpoints'
import type { Problem } from '../../api/types'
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
import { t } from '../../i18n'
import { errorMessage } from '../system/util'
import { problemsUnder, RowProblems, useSave } from './shared'
import { inPrefix, poolOk, v4 } from './vpnutil'

/** GET /api/v1/network/pppoe-server (ADR-0092). */
interface ServerStatus {
  state: 'running' | 'disabled' | 'off'
  sessions: Array<{
    interface: string
    user: string
    mac: string
    address: string
    profile: string
    session_id: number
    since: string
  }>
  errors?: Record<string, string>
}

const NAME = /^[a-zA-Z][a-zA-Z0-9_-]{0,11}$/
const WORD = /^[A-Za-z0-9._-]{0,64}$/
const PROFILE = /^[A-Za-z0-9._-]{1,64}$/
const AUTH = ['pap', 'chap', 'mschapv2'] as const
const AUTH_DEFAULT = ['chap', 'mschapv2']
const AUTH_LABEL = {
  pap: 'pppoes.authPap',
  chap: 'pppoes.authChap',
  mschapv2: 'pppoes.authMschapv2',
} as const

/** Interfaces subscribers can dial in on: routed data-plane interfaces, VLANs and bonds. */
function servedCandidates(net: Network): string[] {
  const taken = new Set([
    ...(net.bonds ?? []).flatMap((b) => b.members),
    ...(net.bridges ?? []).flatMap((b) => b.members),
    ...(net.pppoe ?? []).map((p) => p.source),
  ])
  return [
    ...(net.interfaces ?? []).filter((i) => !i.management),
    ...(net.vlans ?? []).filter((v) => !v.management),
    ...(net.bonds ?? []),
  ]
    .map((i) => i.name)
    .filter((n) => !taken.has(n))
}

/** The PPPoE server: settings, profiles and the live sessions (DP-17, ADR-0092). */
export function PPPoEServerCard({
  cfg,
  net,
  problems,
  canEdit,
  existing,
}: {
  cfg: ApplianceConfig
  net: Network
  problems: Problem[]
  canEdit: boolean
  existing: string[]
}) {
  const srv = net.pppoe_server
  const [settings, setSettings] = useState(false)
  const [profile, setProfile] = useState<{ p?: PPPoEProfile; index?: number } | null>(null)
  const [actionErr, setActionErr] = useState<string | null>(null)
  const qc = useQueryClient()
  const live = useQuery({
    queryKey: ['network', 'pppoe-server'],
    queryFn: () => api<ServerStatus>('/api/v1/network/pppoe-server'),
    enabled: !!srv,
    refetchInterval: 5_000,
    retry: false,
  })
  const del = useSave()
  const removeServer = () =>
    del.save([
      { op: 'test', path: '/network/pppoe_server/name', value: srv?.name },
      { op: 'remove', path: '/network/pppoe_server' },
    ])
  const disconnect = async (iface: string) => {
    setActionErr(null)
    try {
      await secrets.pppoeServerDisconnect(iface)
      await qc.invalidateQueries({ queryKey: ['network', 'pppoe-server'] })
    } catch (e) {
      setActionErr(errorMessage(e))
    }
  }

  if (!srv) {
    return (
      <Card
        title={t('pppoes.title')}
        subtitle={t('pppoes.subtitle')}
        actions={
          canEdit && (
            <Button size="sm" onClick={() => setSettings(true)}>
              {t('pppoes.setup')}
            </Button>
          )
        }
      >
        <p className="gc-note">{t('pppoes.none')}</p>
        {settings && (
          <ServerDialog
            cfg={cfg}
            net={net}
            existing={existing}
            onClose={() => setSettings(false)}
          />
        )}
      </Card>
    )
  }

  type PRow = { p: PPPoEProfile; index: number }
  const profiles: PRow[] = srv.profiles.map((p, index) => ({ p, index }))
  const rate = (k?: number) => (k ? t('pppoes.kbps', { n: String(k) }) : '—')
  const profileCols: Column<PRow>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.p.name,
      cell: (r) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          <span className="mono">{r.p.name}</span>
          {r.p.name === srv.default_profile && <Badge>{t('pppoes.default')}</Badge>}
          <RowProblems
            problems={problemsUnder(problems, ptr('network', 'pppoe_server', 'profiles', r.index))}
          />
        </span>
      ),
    },
    {
      id: 'pool',
      header: t('pppoes.pool'),
      accessor: (r) => r.p.pool,
      cell: (r) => <span className="mono">{r.p.pool}</span>,
    },
    { id: 'down', header: t('pppoes.download'), accessor: (r) => rate(r.p.download_kbps) },
    { id: 'up', header: t('pppoes.upload'), accessor: (r) => rate(r.p.upload_kbps) },
    {
      id: 'dns',
      header: t('pppoes.dns'),
      accessor: (r) => (r.p.dns ?? []).join(', '),
      cell: (r) => <span className="mono">{(r.p.dns ?? [srv.address]).join(', ')}</span>,
    },
    {
      id: 'actions',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) =>
        canEdit && (
          <span className="gc-toolbar" style={{ marginBottom: 0 }}>
            <Button
              size="sm"
              onClick={() => setProfile(r)}
              aria-label={t('network.editNamed', { name: r.p.name })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              disabled={r.p.name === srv.default_profile}
              onClick={() =>
                del.save([
                  {
                    op: 'test',
                    path: ptr('network', 'pppoe_server', 'profiles', r.index, 'name'),
                    value: r.p.name,
                  },
                  { op: 'remove', path: ptr('network', 'pppoe_server', 'profiles', r.index) },
                ])
              }
              aria-label={t('network.deleteNamed', { name: r.p.name })}
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]

  type SRow = ServerStatus['sessions'][number]
  const sessionCols: Column<SRow>[] = [
    { id: 'user', header: t('pppoes.user'), accessor: (r) => r.user },
    {
      id: 'address',
      header: t('pppoes.sessionAddress'),
      accessor: (r) => r.address,
      cell: (r) => <span className="mono">{r.address}</span>,
    },
    {
      id: 'mac',
      header: t('pppoes.mac'),
      accessor: (r) => r.mac,
      cell: (r) => <span className="mono">{r.mac}</span>,
    },
    { id: 'profile', header: t('pppoes.profile'), accessor: (r) => r.profile },
    {
      id: 'since',
      header: t('pppoes.since'),
      accessor: (r) => r.since,
      cell: (r) => new Date(r.since).toLocaleString(),
    },
    {
      id: 'actions',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) =>
        canEdit && (
          <Button
            size="sm"
            variant="ghost"
            onClick={() => void disconnect(r.interface)}
            aria-label={t('pppoes.disconnectNamed', { name: r.user })}
          >
            {t('pppoes.disconnect')}
          </Button>
        ),
    },
  ]
  const state = srv.disabled ? 'disabled' : (live.data?.state ?? 'running')

  return (
    <>
      <Card
        title={t('pppoes.title')}
        subtitle={t('pppoes.subtitle')}
        actions={
          canEdit && (
            <span className="gc-toolbar" style={{ marginBottom: 0 }}>
              <Button size="sm" onClick={() => setSettings(true)}>
                {t('pppoes.settings')}
              </Button>
              <Button size="sm" onClick={() => setProfile({})}>
                {t('pppoes.addProfile')}
              </Button>
              <Button size="sm" variant="danger" onClick={removeServer}>
                {t('pppoes.remove')}
              </Button>
            </span>
          )
        }
      >
        {del.error && <Alert tone="danger">{del.error}</Alert>}
        {Object.entries(live.data?.errors ?? {}).map(([k, v]) => (
          <Alert key={k} tone="warning">
            {k}: {v}
          </Alert>
        ))}
        <p className="gc-toolbar">
          {state === 'disabled' ? (
            <Badge>{t('pppoe.disabled')}</Badge>
          ) : (
            <Badge tone="success">{t('pppoes.running')}</Badge>
          )}
          <span>
            {t('pppoes.summary', {
              name: srv.name,
              address: srv.address,
              interfaces: srv.interfaces.join(', '),
            })}
          </span>
          <RowProblems
            problems={problems.filter(
              (p) =>
                p.path.startsWith('/network/pppoe_server') &&
                !p.path.startsWith('/network/pppoe_server/profiles'),
            )}
          />
        </p>
        <DataTable
          columns={profileCols}
          rows={profiles}
          rowKey={(r) => String(r.index)}
          caption={t('pppoes.profiles')}
          emptyMessage={t('pppoes.noProfiles')}
        />
        {settings && (
          <ServerDialog
            cfg={cfg}
            net={net}
            srv={srv}
            existing={existing}
            onClose={() => setSettings(false)}
          />
        )}
        {profile && (
          <ProfileDialog
            srv={srv}
            current={profile.p ? { p: profile.p, index: profile.index ?? 0 } : undefined}
            onClose={() => setProfile(null)}
          />
        )}
      </Card>
      <Card
        title={t('pppoes.sessions', { n: String(live.data?.sessions.length ?? 0) })}
        subtitle={t('pppoes.sessionsSub')}
      >
        {actionErr && <Alert tone="danger">{actionErr}</Alert>}
        <DataTable
          columns={sessionCols}
          rows={live.data?.sessions ?? []}
          rowKey={(r) => r.interface}
          caption={t('pppoes.sessionsCaption')}
          loading={live.isLoading}
          emptyMessage={t('pppoes.noSessions')}
        />
      </Card>
    </>
  )
}

function ServerDialog({
  cfg,
  net,
  srv,
  existing,
  onClose,
}: {
  cfg: ApplianceConfig
  net: Network
  srv?: PPPoEServer
  existing: string[]
  onClose: () => void
}) {
  const [name, setName] = useState(srv?.name ?? 'subs')
  const [ifaces, setIfaces] = useState<string[]>(srv?.interfaces ?? [])
  const [address, setAddress] = useState(srv?.address ?? '')
  const [groups, setGroups] = useState<string[]>(srv?.directory_groups ?? ['*'])
  const [auth, setAuth] = useState<string[]>(srv?.auth ?? AUTH_DEFAULT)
  const [service, setService] = useState(srv?.service_name ?? '')
  const [ac, setAc] = useState(srv?.ac_name ?? '')
  const [mtu, setMtu] = useState(srv?.mtu ? String(srv.mtu) : '')
  const [max, setMax] = useState(srv?.max_sessions ? String(srv.max_sessions) : '')
  const [def, setDef] = useState(srv?.default_profile ?? 'default')
  const [pool, setPool] = useState('')
  const [disabled, setDisabled] = useState(!!srv?.disabled)
  const { save, busy, error } = useSave(onClose)

  const nameBad = !NAME.test(name)
  const dup = name !== srv?.name && existing.includes(name)
  const addrBad = v4(address) === null
  const mtuN = Number(mtu)
  const mtuBad = mtu !== '' && (!Number.isInteger(mtuN) || mtuN < 1280 || mtuN > 1492)
  const maxN = Number(max)
  const maxBad = max !== '' && (!Number.isInteger(maxN) || maxN < 1 || maxN > 8000)
  // A new server starts with its default profile: a name and a pool.
  const poolBad = !srv && (!poolOk(pool) || (!addrBad && inPrefix(address, pool)))
  const defBad = !PROFILE.test(def)
  const invalid =
    nameBad ||
    dup ||
    addrBad ||
    mtuBad ||
    maxBad ||
    poolBad ||
    defBad ||
    ifaces.length === 0 ||
    groups.length === 0 ||
    auth.length === 0 ||
    !WORD.test(service) ||
    !WORD.test(ac)

  const submit = () => {
    const value: PPPoEServer = compact({
      name,
      disabled: disabled || undefined,
      interfaces: ifaces,
      address,
      service_name: service || undefined,
      ac_name: ac || undefined,
      auth:
        auth.length === AUTH_DEFAULT.length && AUTH_DEFAULT.every((a) => auth.includes(a))
          ? undefined
          : AUTH.filter((a) => auth.includes(a)),
      mtu: mtu ? mtuN : undefined,
      max_sessions: max ? maxN : undefined,
      directory_groups: groups,
      profiles: srv?.profiles ?? [{ name: def, pool }],
      default_profile: def,
    })
    save(
      srv
        ? [
            { op: 'test', path: '/network/pppoe_server/name', value: srv.name },
            { op: 'replace', path: '/network/pppoe_server', value },
          ]
        : [{ op: 'add', path: '/network/pppoe_server', value }],
    )
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={srv ? t('pppoes.settings') : t('pppoes.setup')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || invalid}>
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <div className="gc-form__row">
          <Input
            label={t('network.name')}
            hint={t('pppoes.nameHint')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            error={
              nameBad ? t('pppoe.nameBad') : dup ? t('network.duplicate', { name }) : undefined
            }
          />
          <Input
            label={t('pppoes.address')}
            hint={t('pppoes.addressHint')}
            value={address}
            placeholder="100.64.255.1"
            onChange={(e) => setAddress(e.target.value.trim())}
            error={address && addrBad ? t('pppoes.addressBad') : undefined}
          />
        </div>
        <CheckList
          label={t('pppoes.interfaces')}
          hint={t('pppoes.interfacesHint')}
          options={servedCandidates(net).map((n) => ({ value: n, label: n }))}
          value={ifaces}
          onChange={setIfaces}
        />
        <CheckList
          label={t('vpn.ra.directoryGroups')}
          hint={t('pppoes.groupsHint')}
          options={[
            { value: '*', label: t('vpn.ra.allDirectoryUsers') },
            ...(cfg.identity?.groups ?? []).map((g) => ({ value: g.name, label: g.name })),
          ]}
          value={groups}
          onChange={setGroups}
        />
        <CheckList
          label={t('pppoes.auth')}
          hint={t('pppoes.authHint')}
          options={AUTH.map((a) => ({ value: a, label: t(AUTH_LABEL[a]) }))}
          value={auth}
          onChange={setAuth}
        />
        {srv ? (
          <Select
            label={t('pppoes.defaultProfile')}
            value={def}
            onChange={(e) => setDef(e.target.value)}
            options={srv.profiles.map((p) => ({ value: p.name, label: p.name }))}
          />
        ) : (
          <div className="gc-form__row">
            <Input
              label={t('pppoes.defaultProfile')}
              value={def}
              onChange={(e) => setDef(e.target.value.trim())}
              error={defBad ? t('pppoes.profileNameBad') : undefined}
            />
            <Input
              label={t('pppoes.pool')}
              hint={t('pppoes.poolHint')}
              value={pool}
              placeholder="100.64.0.0/20"
              onChange={(e) => setPool(e.target.value.trim())}
              error={pool && poolBad ? t('pppoes.poolBad') : undefined}
            />
          </div>
        )}
        <div className="gc-form__row">
          <Input
            label={t('pppoe.service')}
            hint={t('pppoes.serviceHint')}
            value={service}
            onChange={(e) => setService(e.target.value)}
            error={WORD.test(service) ? undefined : t('pppoes.wordBad')}
          />
          <Input
            label={t('pppoe.ac')}
            hint={t('pppoes.acHint')}
            value={ac}
            onChange={(e) => setAc(e.target.value)}
            error={WORD.test(ac) ? undefined : t('pppoes.wordBad')}
          />
        </div>
        <div className="gc-form__row">
          <Input
            label="MTU"
            inputMode="numeric"
            value={mtu}
            placeholder="1492"
            onChange={(e) => setMtu(e.target.value)}
            error={mtuBad ? t('pppoes.mtuBad') : undefined}
          />
          <Input
            label={t('pppoes.maxSessions')}
            inputMode="numeric"
            value={max}
            placeholder="1000"
            onChange={(e) => setMax(e.target.value)}
            error={maxBad ? t('pppoes.maxBad') : undefined}
          />
        </div>
        <Checkbox
          label={t('pppoes.disable')}
          checked={disabled}
          onChange={(e) => setDisabled(e.target.checked)}
        />
        <p className="gc-note">{t('pppoes.note')}</p>
      </div>
    </Dialog>
  )
}

function ProfileDialog({
  srv,
  current,
  onClose,
}: {
  srv: PPPoEServer
  current?: { p: PPPoEProfile; index: number }
  onClose: () => void
}) {
  const p = current?.p
  const [name, setName] = useState(p?.name ?? '')
  const [pool, setPool] = useState(p?.pool ?? '')
  const [dns, setDns] = useState((p?.dns ?? []).join(', '))
  const [down, setDown] = useState(p?.download_kbps ? String(p.download_kbps) : '')
  const [up, setUp] = useState(p?.upload_kbps ? String(p.upload_kbps) : '')
  const [description, setDescription] = useState(p?.description ?? '')
  const { save, busy, error } = useSave(onClose)

  const nameBad = !PROFILE.test(name)
  const dup = srv.profiles.some((x, i) => x.name === name && i !== current?.index)
  const poolBad = !poolOk(pool) || inPrefix(srv.address, pool)
  const dnsList = dns
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  const dnsBad = dnsList.length > 2 || dnsList.some((d) => v4(d) === null)
  const rateBad = (v: string) => v !== '' && !(Number.isInteger(Number(v)) && Number(v) > 0)
  const invalid = nameBad || dup || poolBad || dnsBad || rateBad(down) || rateBad(up)

  const submit = () => {
    const value: PPPoEProfile = compact({
      name,
      pool,
      dns: dnsList.length ? dnsList : undefined,
      download_kbps: down ? Number(down) : undefined,
      upload_kbps: up ? Number(up) : undefined,
      description: description.trim() || undefined,
    })
    const ops: PatchOp[] = current
      ? [
          {
            op: 'test',
            path: ptr('network', 'pppoe_server', 'profiles', current.index, 'name'),
            value: current.p.name,
          },
          {
            op: 'replace',
            path: ptr('network', 'pppoe_server', 'profiles', current.index),
            value,
          },
        ]
      : [{ op: 'add', path: '/network/pppoe_server/profiles/-', value }]
    // Renaming the default profile keeps it the default.
    if (current && current.p.name === srv.default_profile && name !== current.p.name) {
      ops.push({ op: 'replace', path: '/network/pppoe_server/default_profile', value: name })
    }
    save(ops)
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? t('network.editNamed', { name: current.p.name }) : t('pppoes.addProfile')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || invalid}>
            {t('network.saveToCandidate')}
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
            onChange={(e) => setName(e.target.value.trim())}
            error={
              name && nameBad
                ? t('pppoes.profileNameBad')
                : dup
                  ? t('network.duplicate', { name })
                  : undefined
            }
          />
          <Input
            label={t('pppoes.pool')}
            hint={t('pppoes.poolHint')}
            value={pool}
            placeholder="100.64.0.0/20"
            onChange={(e) => setPool(e.target.value.trim())}
            error={pool && poolBad ? t('pppoes.poolBad') : undefined}
          />
        </div>
        <div className="gc-form__row">
          <Input
            label={t('pppoes.download')}
            hint={t('pppoes.rateHint')}
            inputMode="numeric"
            value={down}
            onChange={(e) => setDown(e.target.value.trim())}
            error={rateBad(down) ? t('pppoes.rateBad') : undefined}
          />
          <Input
            label={t('pppoes.upload')}
            hint={t('pppoes.rateHint')}
            inputMode="numeric"
            value={up}
            onChange={(e) => setUp(e.target.value.trim())}
            error={rateBad(up) ? t('pppoes.rateBad') : undefined}
          />
        </div>
        <Input
          label={t('pppoes.dns')}
          hint={t('pppoes.dnsHint')}
          value={dns}
          placeholder={srv.address}
          onChange={(e) => setDns(e.target.value)}
          error={dnsBad ? t('pppoes.dnsBad') : undefined}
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
