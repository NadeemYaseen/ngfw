import { useState } from 'react'
import { compact, ptr } from '../../api/appconfig'
import type { ApplianceConfig, IPsecRemoteAccess, PatchOp, VPNUser } from '../../api/appconfig'
import { secrets } from '../../api/endpoints'
import type { Problem } from '../../api/types'
import {
  Alert,
  Badge,
  Button,
  Card,
  CheckList,
  DataTable,
  Dialog,
  Input,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from '../system/util'
import { problemsUnder, RowProblems, useSave } from './shared'
import {
  allowsZone,
  defaultPool,
  downloadCert,
  freeIPsecInterface,
  inPrefix,
  internetZones,
  networkOf,
  poolGateway,
  randomPassword,
  userSecretId,
  v4,
} from './vpnutil'

/** A connected remote-access client, from /vpn/status. */
export interface RAClient {
  user: string
  address: string
  remote: string
  established_seconds: number
}

const RA = ptr('vpn', 'ipsec_remote_access')

/** Where clients connect: the address on the default route's interface, else the hostname. */
function defaultServerName(cfg: ApplianceConfig): string {
  const def = (cfg.network.static_routes ?? []).find((r) => r.prefix === '0.0.0.0/0')
  for (const i of cfg.network.interfaces ?? [])
    for (const a of i.addresses ?? [])
      if (def?.next_hop && inPrefix(def.next_hop, a)) return a.split('/')[0]
  return ''
}

function defaultDNS(cfg: ApplianceConfig): string {
  const ups = (cfg.network.dns?.resolver?.upstreams ?? [])
    .map((u) => u.split('@')[0].split('#')[0].trim())
    .filter((u) => v4(u) !== null)
  return (ups.length ? ups : ['1.1.1.1', '9.9.9.9']).slice(0, 2).join(', ')
}

function list(s: string): string[] {
  return s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean)
}

function formatAge(secs: number): string {
  if (secs < 60) return `${Math.max(0, Math.round(secs))} s`
  if (secs < 3600) return `${Math.round(secs / 60)} min`
  if (secs < 86400) return `${Math.round(secs / 3600)} h`
  return `${Math.round(secs / 86400)} d`
}

/** Network › VPN: the IKEv2 remote-access server (DP-19, ADR-0077). */
export function RemoteAccessCard({
  cfg,
  canEdit,
  problems,
  clients,
  engineProblems,
}: {
  cfg: ApplianceConfig
  canEdit: boolean
  problems: Problem[]
  clients: RAClient[]
  engineProblems: string[]
}) {
  const ra = cfg.vpn?.ipsec_remote_access
  const [editing, setEditing] = useState(false)
  const [addingUser, setAddingUser] = useState(false)
  const [groupsOpen, setGroupsOpen] = useState(false)
  const [password, setPassword] = useState<VPNUser | null>(null)
  const [busyErr, setBusyErr] = useState<string | null>(null)
  const op = useSave()
  const raProblems = problemsUnder(problems, RA)

  const downloadCA = async () => {
    setBusyErr(null)
    try {
      downloadCert('gencore-vpn-ca.crt', (await secrets.ipsecCA()).pem)
    } catch (e) {
      setBusyErr(errorMessage(e))
    }
  }
  const disconnect = async (user: string) => {
    setBusyErr(null)
    try {
      await secrets.ipsecDisconnect(user)
    } catch (e) {
      setBusyErr(errorMessage(e))
    }
  }

  if (!ra) {
    return (
      <Card
        title={t('vpn.ra.title')}
        subtitle={t('vpn.ra.subtitle')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing(true)}>
              {t('vpn.ra.setUp')}
            </Button>
          )
        }
      >
        <p className="gc-note">{t('vpn.ra.none')}</p>
        {editing && <SetupDialog cfg={cfg} onClose={() => setEditing(false)} />}
      </Card>
    )
  }

  const connected = new Map<string, RAClient[]>()
  for (const c of clients) connected.set(c.user, [...(connected.get(c.user) ?? []), c])
  const rows = (ra.users ?? []).map((u, index) => ({ u, index }))
  const userOps = (index: number, u: VPNUser): PatchOp[] => [
    { op: 'test', path: ptr('vpn', 'ipsec_remote_access', 'users', index, 'name'), value: u.name },
  ]
  const columns: Column<{ u: VPNUser; index: number }>[] = [
    { id: 'name', header: t('vpn.ra.user'), accessor: (r) => r.u.name },
    {
      id: 'state',
      header: t('vpn.state'),
      accessor: (r) => (connected.has(r.u.name) ? 1 : 0),
      cell: (r) => {
        if (r.u.disabled) return <Badge tone="neutral">{t('vpn.ra.disabled')}</Badge>
        const cs = connected.get(r.u.name)
        if (!cs) return <Badge tone="neutral">{t('vpn.notConnected')}</Badge>
        return (
          <span>
            <Badge tone="success">{t('vpn.connected')}</Badge>{' '}
            {cs.map((c) => (
              <span key={c.address} className="mono">
                {t('vpn.ra.clientAt', {
                  address: c.address,
                  remote: c.remote,
                  since: formatAge(c.established_seconds),
                })}{' '}
              </span>
            ))}
          </span>
        )
      },
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems
          problems={problemsUnder(problems, ptr('vpn', 'ipsec_remote_access', 'users', r.index))}
        />
      ),
    },
    {
      id: 'actions',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) =>
        canEdit && (
          <span className="gc-actions">
            {connected.has(r.u.name) && (
              <Button size="sm" variant="ghost" onClick={() => disconnect(r.u.name)}>
                {t('vpn.ra.disconnect')}
              </Button>
            )}
            <Button
              size="sm"
              variant="ghost"
              onClick={async () => {
                const pw = randomPassword()
                try {
                  const id = userSecretId(r.u.name)
                  await secrets.set(id, pw)
                  // Reference the secret again so the commit reloads the user's password.
                  op.save([
                    ...userOps(r.index, r.u),
                    {
                      op: 'replace',
                      path: ptr('vpn', 'ipsec_remote_access', 'users', r.index, 'password'),
                      value: `secret://${id}`,
                    },
                  ])
                  setPassword({ ...r.u, password: pw })
                } catch (e) {
                  setBusyErr(errorMessage(e))
                }
              }}
            >
              {t('vpn.ra.newPassword')}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={() =>
                op.save([
                  ...userOps(r.index, r.u),
                  r.u.disabled
                    ? {
                        op: 'remove',
                        path: ptr('vpn', 'ipsec_remote_access', 'users', r.index, 'disabled'),
                      }
                    : {
                        op: 'add',
                        path: ptr('vpn', 'ipsec_remote_access', 'users', r.index, 'disabled'),
                        value: true,
                      },
                ])
              }
            >
              {r.u.disabled ? t('vpn.ra.enable') : t('vpn.ra.disable')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              disabled={(ra.users ?? []).length === 1 && !ra.directory_groups?.length}
              title={
                (ra.users ?? []).length === 1 && !ra.directory_groups?.length
                  ? t('vpn.ra.lastUser')
                  : undefined
              }
              aria-label={t('network.deleteNamed', { name: r.u.name })}
              onClick={() =>
                op.save([
                  ...userOps(r.index, r.u),
                  { op: 'remove', path: ptr('vpn', 'ipsec_remote_access', 'users', r.index) },
                ])
              }
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]

  const removeAll = () => {
    const ops: PatchOp[] = [
      { op: 'test', path: ptr('vpn', 'ipsec_remote_access', 'interface'), value: ra.interface },
      { op: 'remove', path: RA },
    ]
    ;(cfg.policy?.zones ?? []).forEach((z, zi) => {
      const k = (z.interfaces ?? []).indexOf(ra.interface)
      if (k >= 0) ops.push({ op: 'remove', path: ptr('policy', 'zones', zi, 'interfaces', k) })
    })
    op.save(ops)
  }

  const zone = (cfg.policy?.zones ?? []).find((z) => (z.interfaces ?? []).includes(ra.interface))
  // The resolver serves the clients on the tunnel address when it listens there (DP-15).
  const gateway = poolGateway(ra.pool)
  const resolverOnTunnel = (cfg.network.dns?.resolver?.listen_interfaces ?? []).includes(
    ra.interface,
  )
  const wan = internetZones(cfg)
  const noInternet =
    !ra.networks?.length &&
    zone &&
    wan.length > 0 &&
    !wan.some((w) => allowsZone(cfg, zone.name, w))

  return (
    <Card
      title={t('vpn.ra.title')}
      subtitle={t('vpn.ra.subtitle')}
      actions={
        <span className="gc-actions">
          <Button size="sm" variant="ghost" onClick={downloadCA}>
            {t('vpn.ra.downloadCA')}
          </Button>
          {canEdit && (
            <>
              <Button size="sm" variant="ghost" onClick={() => setEditing(true)}>
                {t('vpn.ra.edit')}
              </Button>
              <Button
                size="sm"
                variant="ghost"
                onClick={() =>
                  op.save(
                    ra.disabled
                      ? [{ op: 'remove', path: `${RA}/disabled` }]
                      : [{ op: 'add', path: `${RA}/disabled`, value: true }],
                  )
                }
              >
                {ra.disabled ? t('vpn.ra.enable') : t('vpn.ra.disable')}
              </Button>
              <Button size="sm" variant="danger" onClick={removeAll}>
                {t('common.delete')}
              </Button>
            </>
          )}
        </span>
      }
    >
      {(op.error || busyErr) && <Alert tone="danger">{op.error || busyErr}</Alert>}
      {engineProblems.length > 0 && !ra.disabled && (
        <Alert tone="warning">{engineProblems.join('; ')}</Alert>
      )}
      <RowProblems problems={raProblems.filter((p) => !p.path.startsWith(`${RA}/users/`))} />
      {gateway && resolverOnTunnel && !(ra.dns ?? []).includes(gateway) && (
        <Alert tone="info">
          {t('vpn.ra.useResolver', { address: gateway })}{' '}
          {canEdit && (
            <Button
              size="sm"
              onClick={() =>
                op.save([{ op: ra.dns ? 'replace' : 'add', path: `${RA}/dns`, value: [gateway] }])
              }
            >
              {t('vpn.ra.useResolverButton')}
            </Button>
          )}
        </Alert>
      )}
      {noInternet && zone && (
        <Alert tone="warning">
          {t('vpn.fullTunnelNoRule', { vpn: zone.name, wan: wan.join(', ') })}
        </Alert>
      )}
      <dl className="gc-kv">
        <dt>{t('vpn.ra.serverName')}</dt>
        <dd className="mono">{ra.server_name}</dd>
        <dt>{t('vpn.ra.pool')}</dt>
        <dd className="mono">
          {ra.pool} ({ra.interface}
          {zone ? `, ${t('vpn.zone')} ${zone.name}` : ''})
        </dd>
        <dt>{t('vpn.ra.dns')}</dt>
        <dd className="mono">{(ra.dns ?? []).join(', ') || '—'}</dd>
        <dt>{t('vpn.ra.networks')}</dt>
        <dd className="mono">
          {ra.networks?.length ? ra.networks.join(', ') : t('vpn.ra.allTraffic')}
        </dd>
        <dt>{t('vpn.ra.directoryGroups')}</dt>
        <dd>
          {ra.directory_groups?.length
            ? ra.directory_groups
                .map((g) => (g === '*' ? t('vpn.ra.allDirectoryUsers') : g))
                .join(', ')
            : '—'}{' '}
          {canEdit && (
            <Button size="sm" variant="ghost" onClick={() => setGroupsOpen(true)}>
              {t('common.edit')}
            </Button>
          )}
        </dd>
        {ra.disabled && (
          <>
            <dt>{t('vpn.state')}</dt>
            <dd>
              <Badge tone="neutral">{t('vpn.ra.disabled')}</Badge>
            </dd>
          </>
        )}
      </dl>
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r) => r.u.name}
        caption={t('vpn.ra.users')}
        emptyMessage={t('vpn.ra.noUsers')}
      />
      {groupsOpen && (
        <DirectoryGroupsDialog cfg={cfg} ra={ra} onClose={() => setGroupsOpen(false)} />
      )}
      {canEdit && (
        <Button size="sm" onClick={() => setAddingUser(true)}>
          {t('vpn.ra.addUser')}
        </Button>
      )}
      <details className="gc-note">
        <summary>{t('vpn.ra.howTo')}</summary>
        <ol>
          <li>{t('vpn.ra.howToCA')}</li>
          <li>{t('vpn.ra.howToWindows', { server: ra.server_name })}</li>
          <li>{t('vpn.ra.howToApple', { server: ra.server_name })}</li>
          <li>{t('vpn.ra.howToAndroid', { server: ra.server_name })}</li>
        </ol>
      </details>
      {editing && <SetupDialog cfg={cfg} ra={ra} onClose={() => setEditing(false)} />}
      {addingUser && (
        <UserDialog
          ra={ra}
          onClose={() => setAddingUser(false)}
          onAdded={(u) => {
            setAddingUser(false)
            setPassword(u)
          }}
        />
      )}
      {password && (
        <Dialog
          open
          onClose={() => setPassword(null)}
          title={t('vpn.ra.passwordFor', { name: password.name })}
          closeLabel={t('common.close')}
          actions={
            <Button variant="primary" onClick={() => setPassword(null)}>
              {t('common.close')}
            </Button>
          }
        >
          <p className="gc-note">{t('vpn.ra.passwordOnce')}</p>
          <p className="mono" data-testid="ra-password">
            {password.password}
          </p>
          <p className="gc-note">{t('vpn.ra.passwordCommit')}</p>
        </Dialog>
      )}
    </Card>
  )
}

function UserDialog({
  ra,
  onClose,
  onAdded,
}: {
  ra: IPsecRemoteAccess
  onClose: () => void
  onAdded: (u: VPNUser) => void
}) {
  const [name, setName] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const { save, error } = useSave()
  const nameOk = /^[A-Za-z0-9._@-]{1,64}$/.test(name)
  // Two names may map to one secret id (bob@x, bob_x): each user needs a password of its own.
  const taken = (ra.users ?? []).some(
    (u) => u.name === name || u.password === `secret://${userSecretId(name)}`,
  )
  const submit = async () => {
    setBusy(true)
    setErr(null)
    try {
      const pw = randomPassword()
      const id = userSecretId(name)
      await secrets.set(id, pw)
      const user = { name, password: `secret://${id}` }
      save([
        ra.users
          ? { op: 'add', path: `${RA}/users/-`, value: user }
          : { op: 'add', path: `${RA}/users`, value: [user] },
      ])
      onAdded({ name, password: pw })
    } catch (e) {
      setErr(errorMessage(e))
    }
    setBusy(false)
  }
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('vpn.ra.addUser')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || !nameOk || taken}>
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {(err || error) && <Alert tone="danger">{err || error}</Alert>}
        <Input
          label={t('vpn.ra.user')}
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder="alice"
          error={
            taken ? t('vpn.ra.userTaken') : name && !nameOk ? t('vpn.ra.userInvalid') : undefined
          }
          hint={t('vpn.ra.userHint')}
        />
      </div>
    </Dialog>
  )
}

function SetupDialog({
  cfg,
  ra,
  onClose,
}: {
  cfg: ApplianceConfig
  ra?: IPsecRemoteAccess
  onClose: () => void
}) {
  const iface = ra?.interface ?? freeIPsecInterface(cfg)
  const [server, setServer] = useState(ra?.server_name ?? defaultServerName(cfg))
  const [pool, setPool] = useState(ra?.pool ?? defaultPool(cfg))
  const [dns, setDns] = useState((ra?.dns ?? list(defaultDNS(cfg))).join(', '))
  const [networks, setNetworks] = useState((ra?.networks ?? []).join(', '))
  const [user, setUser] = useState('')
  const zones = cfg.policy?.zones ?? []
  const [zone, setZone] = useState(zones.some((z) => z.name === 'vpn') ? 'vpn' : 'new:vpn')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [created, setCreated] = useState<VPNUser | null>(null)
  const { save, error } = useSave(ra ? onClose : undefined)
  const poolOk = networkOf(pool.trim()) !== null && pool.trim().includes('/')
  const userOk = ra !== undefined || /^[A-Za-z0-9._@-]{1,64}$/.test(user)

  const submit = async () => {
    setBusy(true)
    setErr(null)
    try {
      const fields = {
        server_name: server.trim(),
        pool: networkOf(pool.trim()) ?? pool.trim(),
        dns: list(dns),
        networks: list(networks),
      }
      if (ra) {
        const value = compact({ ...ra, ...fields })
        save([
          { op: 'test', path: `${RA}/interface`, value: ra.interface },
          { op: 'replace', path: RA, value },
        ])
        return
      }
      const pw = randomPassword()
      const id = userSecretId(user)
      await secrets.set(id, pw)
      const value: IPsecRemoteAccess = compact({
        interface: iface,
        ...fields,
        users: [{ name: user, password: `secret://${id}` }],
      })
      const ops: PatchOp[] = [
        cfg.vpn
          ? { op: 'add', path: RA, value }
          : { op: 'add', path: '/vpn', value: { ipsec_remote_access: value } },
      ]
      if (cfg.policy && zone.startsWith('new:')) {
        ops.push({
          op: 'add',
          path: '/policy/zones/-',
          value: { name: zone.slice(4), interfaces: [iface] },
        })
      } else if (cfg.policy && zone) {
        const zi = zones.findIndex((z) => z.name === zone)
        if (zi >= 0)
          ops.push(
            zones[zi].interfaces
              ? { op: 'add', path: ptr('policy', 'zones', zi, 'interfaces', '-'), value: iface }
              : { op: 'add', path: ptr('policy', 'zones', zi, 'interfaces'), value: [iface] },
          )
      }
      save(ops)
      setCreated({ name: user, password: pw })
    } catch (e) {
      setErr(errorMessage(e))
    }
    setBusy(false)
  }

  if (created && !error) {
    return (
      <Dialog
        open
        onClose={onClose}
        title={t('vpn.ra.passwordFor', { name: created.name })}
        closeLabel={t('common.close')}
        actions={
          <Button variant="primary" onClick={onClose}>
            {t('common.close')}
          </Button>
        }
      >
        <p className="gc-note">{t('vpn.ra.passwordOnce')}</p>
        <p className="mono" data-testid="ra-password">
          {created.password}
        </p>
        <p className="gc-note">{t('vpn.ra.passwordCommit')}</p>
      </Dialog>
    )
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={ra ? t('vpn.ra.edit') : t('vpn.ra.setUp')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || !server.trim() || !poolOk || !userOk}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {(err || error) && <Alert tone="danger">{err || error}</Alert>}
        <Input
          label={t('vpn.ra.serverName')}
          value={server}
          onChange={(e) => setServer(e.target.value)}
          placeholder="vpn.example.com"
          hint={t('vpn.ra.serverNameHint')}
        />
        <div className="gc-form__row">
          <Input
            label={t('vpn.ra.pool')}
            value={pool}
            onChange={(e) => setPool(e.target.value)}
            error={pool && !poolOk ? t('vpn.ra.poolInvalid') : undefined}
            hint={t('vpn.ra.poolHint')}
          />
          <Input
            label={t('vpn.ra.dns')}
            value={dns}
            onChange={(e) => setDns(e.target.value)}
            hint={t('vpn.ra.dnsHint')}
          />
        </div>
        <Input
          label={t('vpn.ra.networks')}
          value={networks}
          onChange={(e) => setNetworks(e.target.value)}
          placeholder={t('vpn.ra.allTraffic')}
          hint={t('vpn.ra.networksHint')}
        />
        {!ra && (
          <>
            <Input
              label={t('vpn.ra.firstUser')}
              value={user}
              onChange={(e) => setUser(e.target.value)}
              placeholder="alice"
              hint={t('vpn.ra.userHint')}
            />
            {cfg.policy && (
              <Select
                label={t('vpn.zone')}
                value={zone}
                onChange={(e) => setZone(e.target.value)}
                options={[
                  ...(zones.some((z) => z.name === 'vpn')
                    ? []
                    : [{ value: 'new:vpn', label: t('vpn.newZone') }]),
                  ...zones.map((z) => ({ value: z.name, label: z.name })),
                  { value: '', label: t('vpn.noZone') },
                ]}
              />
            )}
            <p className="gc-note">{t('vpn.ra.setupNote', { iface })}</p>
          </>
        )}
      </div>
    </Dialog>
  )
}

/** Which directory groups may connect (ADR-0091). */
function DirectoryGroupsDialog({
  cfg,
  ra,
  onClose,
}: {
  cfg: ApplianceConfig
  ra: IPsecRemoteAccess
  onClose: () => void
}) {
  const groups = cfg.identity?.groups ?? []
  const [value, setValue] = useState<string[]>(ra.directory_groups ?? [])
  const { save, busy, error } = useSave(onClose)
  const noUsers = !(ra.users ?? []).length && value.length === 0
  const submit = () =>
    save([
      value.length
        ? { op: ra.directory_groups ? 'replace' : 'add', path: `${RA}/directory_groups`, value }
        : { op: 'remove', path: `${RA}/directory_groups` },
    ])
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('vpn.ra.directoryGroups')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || noUsers || (!ra.directory_groups && value.length === 0)}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {noUsers && <Alert tone="warning">{t('vpn.ra.needUsers')}</Alert>}
        <CheckList
          label={t('vpn.ra.directoryGroups')}
          hint={t('vpn.ra.directoryGroupsHint')}
          options={[
            { value: '*', label: t('vpn.ra.allDirectoryUsers') },
            ...groups.map((g) => ({ value: g.name, label: g.name })),
          ]}
          value={value}
          onChange={setValue}
        />
      </div>
    </Dialog>
  )
}
