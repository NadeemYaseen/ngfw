import { useQuery } from '@tanstack/react-query'
import qrcode from 'qrcode-generator'
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { compact, ptr } from '../../api/appconfig'
import type {
  ApplianceConfig,
  IPsecConnection,
  PatchOp,
  WireGuardInterface,
  WireGuardPeer,
} from '../../api/appconfig'
import { ApiError } from '../../api/client'
import { newID } from '../../api/policy'
import { secrets } from '../../api/endpoints'
import { useWorkingConfig } from '../../api/hooks'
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
  Textarea,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from '../system/util'
import { problemsUnder, RowProblems, useCanEdit, useSave } from './shared'
import { RemoteAccessCard } from './IPsecRemoteAccess'
import { OpenVPNCard } from './OpenVPN'
import {
  allowsZone,
  downloadCert,
  freeIPsecInterface,
  inPrefix,
  internetZones,
  isIPAddress,
  networkOf,
  str4,
  v4,
} from './vpnutil'

/** Network › VPN: WireGuard tunnels with their peers and client configurations (DP-07, ADR-0040),
 * IPsec site-to-site connections and the IPsec remote-access server (DP-19, ADR-0077). */
export function Vpn() {
  const working = useWorkingConfig()
  const canEdit = useCanEdit()
  const [adding, setAdding] = useState(false)
  const cfg = working.data?.config
  const tunnels = cfg?.vpn?.wireguard ?? []
  const problems = working.data?.problems ?? []
  const status = useQuery({
    queryKey: ['vpn', 'status'],
    queryFn: () => secrets.vpnStatus(),
    refetchInterval: 10_000,
    retry: false,
  })
  return (
    <div className="gc-stack">
      <Card
        title={t('vpn.wireguard')}
        subtitle={t('vpn.subtitle')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setAdding(true)}>
              {t('vpn.addTunnel')}
            </Button>
          )
        }
      >
        {tunnels.length === 0 && !working.isLoading && <p className="gc-note">{t('vpn.none')}</p>}
        <p className="gc-note">
          {t('vpn.policyHint')} <Link to="/policy">{t('vpn.policyLink')}</Link>
        </p>
      </Card>
      {cfg &&
        tunnels.map((tun, index) => (
          <TunnelCard
            key={tun.name}
            cfg={cfg}
            tunnel={tun}
            index={index}
            canEdit={canEdit}
            problems={problemsUnder(problems, ptr('vpn', 'wireguard', index))}
            peerStatus={
              new Map(
                (status.data?.wireguard ?? [])
                  .filter((p) => p.interface === tun.name)
                  .map((p) => [p.public_key, p]),
              )
            }
          />
        ))}
      {adding && cfg && <TunnelDialog cfg={cfg} onClose={() => setAdding(false)} />}
      {cfg && (
        <IPsecCard
          cfg={cfg}
          canEdit={canEdit}
          up={new Set((status.data?.ipsec ?? []).filter((c) => c.up).map((c) => c.name))}
          problems={problems}
        />
      )}
      {cfg && (
        <RemoteAccessCard
          cfg={cfg}
          canEdit={canEdit}
          problems={problems}
          clients={status.data?.ipsec_clients ?? []}
          engineProblems={status.data?.ipsec_problems ?? []}
        />
      )}
      {cfg && <OpenVPNCard cfg={cfg} canEdit={canEdit} problems={problems} />}
    </div>
  )
}

function TunnelCard({
  cfg,
  tunnel,
  index,
  canEdit,
  problems,
  peerStatus,
}: {
  cfg: ApplianceConfig
  tunnel: WireGuardInterface
  index: number
  canEdit: boolean
  problems: ReturnType<typeof problemsUnder>
  peerStatus: Map<string, PeerStatus>
}) {
  const established = (key: string) => peerStatus.get(key)?.established ?? false
  const [editing, setEditing] = useState<{ peer: WireGuardPeer; k: number } | null>(null)
  const keyId = secretId(tunnel.private_key)
  const pub = useQuery({
    queryKey: ['secrets', 'wireguard', keyId],
    queryFn: () => secrets.wireguardPublic(keyId!),
    enabled: !!keyId,
    retry: false,
  })
  const [dialog, setDialog] = useState<'client' | 'site' | null>(null)
  const del = useSave()
  const peers = (tunnel.peers ?? []).map((peer, k) => ({ peer, k }))
  const removePeer = (k: number) =>
    del.save([
      {
        op: 'test',
        path: ptr('vpn', 'wireguard', index, 'peers', k, 'public_key'),
        value: tunnel.peers![k].public_key,
      },
      { op: 'remove', path: ptr('vpn', 'wireguard', index, 'peers', k) },
    ])
  const columns: Column<{ peer: WireGuardPeer; k: number }>[] = [
    { id: 'name', header: t('vpn.peerName'), accessor: (r) => r.peer.name ?? '' },
    {
      id: 'allowed',
      header: t('vpn.allowedIPs'),
      accessor: (r) => r.peer.allowed_ips.join(', '),
      cell: (r) => <span className="mono">{r.peer.allowed_ips.join(', ')}</span>,
    },
    {
      id: 'endpoint',
      header: t('vpn.endpoint'),
      accessor: (r) => r.peer.endpoint ?? '',
      cell: (r) =>
        r.peer.endpoint ? (
          <span className="mono">{r.peer.endpoint}</span>
        ) : (
          <Badge tone="info">{t('vpn.roaming')}</Badge>
        ),
    },
    {
      id: 'state',
      header: t('vpn.state'),
      accessor: (r) => (established(r.peer.public_key) ? 1 : 0),
      cell: (r) => {
        const hs = peerStatus.get(r.peer.public_key)?.latest_handshake_seconds
        return (
          <>
            {established(r.peer.public_key) ? (
              <Badge tone="success">{t('vpn.connected')}</Badge>
            ) : (
              <Badge tone="neutral">{t('vpn.notConnected')}</Badge>
            )}
            {hs !== undefined && (
              <span className="gc-note"> {t('vpn.lastHandshake', { ago: formatAgo(hs) })}</span>
            )}
          </>
        )
      },
    },
    {
      id: 'key',
      header: t('vpn.publicKey'),
      accessor: (r) => r.peer.public_key,
      cell: (r) => <span className="mono">{r.peer.public_key.slice(0, 12)}…</span>,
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
              aria-label={t('network.editNamed', { name: r.peer.name || r.peer.public_key })}
              onClick={() => setEditing(r)}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              aria-label={t('network.deleteNamed', { name: r.peer.name || r.peer.public_key })}
              onClick={() => removePeer(r.k)}
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]
  return (
    <Card
      title={`${tunnel.name} · UDP ${tunnel.listen_port}`}
      subtitle={(tunnel.addresses ?? []).join(', ')}
      actions={
        canEdit && (
          <span className="gc-toolbar" style={{ marginBottom: 0 }}>
            <Button size="sm" variant="primary" onClick={() => setDialog('client')}>
              {t('vpn.addClient')}
            </Button>
            <Button size="sm" onClick={() => setDialog('site')}>
              {t('vpn.addSite')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              aria-label={t('network.deleteNamed', { name: tunnel.name })}
              onClick={() => del.save(removeTunnelOps(cfg, tunnel, index))}
            >
              {t('common.delete')}
            </Button>
          </span>
        )
      }
    >
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      <RowProblems problems={problems} />
      <p className="gc-note">
        {t('vpn.serverKey')}{' '}
        <span className="mono">
          {pub.data?.public_key ?? (pub.isError ? t('vpn.keyMissing') : '…')}
        </span>
      </p>
      <DataTable
        columns={columns}
        rows={peers}
        rowKey={(r) => r.peer.public_key}
        caption={t('vpn.peers')}
        emptyMessage={t('vpn.noPeers')}
      />
      {dialog === 'client' && (
        <ClientDialog
          cfg={cfg}
          tunnel={tunnel}
          index={index}
          serverKey={pub.data?.public_key ?? ''}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog === 'site' && (
        <SiteDialog tunnel={tunnel} index={index} onClose={() => setDialog(null)} />
      )}
      {editing && (
        <SiteDialog
          key={editing.peer.public_key}
          tunnel={tunnel}
          index={index}
          edit={editing}
          onClose={() => setEditing(null)}
        />
      )}
    </Card>
  )
}

interface PeerStatus {
  established: boolean
  latest_handshake_seconds?: number
}

/** "25 s", "4 min", "3 h", "2 d". */
function formatAgo(secs: number): string {
  if (secs < 60) return `${Math.max(0, Math.round(secs))} s`
  if (secs < 3600) return `${Math.round(secs / 60)} min`
  if (secs < 86400) return `${Math.round(secs / 3600)} h`
  return `${Math.round(secs / 86400)} d`
}

/** Removes a tunnel and its zone membership (zones may not name a missing interface). */
function removeTunnelOps(cfg: ApplianceConfig, tun: WireGuardInterface, index: number): PatchOp[] {
  const ops: PatchOp[] = [
    { op: 'test', path: ptr('vpn', 'wireguard', index, 'name'), value: tun.name },
    { op: 'remove', path: ptr('vpn', 'wireguard', index) },
  ]
  ;(cfg.policy?.zones ?? []).forEach((z, zi) => {
    const k = (z.interfaces ?? []).indexOf(tun.name)
    if (k >= 0) ops.push({ op: 'remove', path: ptr('policy', 'zones', zi, 'interfaces', k) })
  })
  return ops
}

function secretId(ref: string | undefined): string | undefined {
  return ref?.startsWith('secret://') ? ref.slice('secret://'.length) : undefined
}

function TunnelDialog({ cfg, onClose }: { cfg: ApplianceConfig; onClose: () => void }) {
  const used = new Set((cfg.vpn?.wireguard ?? []).map((w) => w.name))
  let n = 0
  while (used.has(`wg${n}`)) n++
  const [name, setName] = useState(`wg${n}`)
  const [port, setPort] = useState(String(51820 + n))
  const [address, setAddress] = useState(`10.${99 - n}.9.1/24`)
  const [source, setSource] = useState('')
  const zones = cfg.policy?.zones ?? []
  const [zone, setZone] = useState(zones.some((z) => z.name === 'vpn') ? 'vpn' : 'new:vpn')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const { save, error } = useSave(onClose)
  const portNum = Number(port)
  const portBad = !Number.isInteger(portNum) || portNum < 1 || portNum > 65535

  const submit = async () => {
    setBusy(true)
    setErr(null)
    const keyId = `${name}-key`
    try {
      // The appliance's private key is generated and kept in the secret store; only its
      // reference goes into the configuration.
      await secrets.wireguardGenerate(keyId)
    } catch (e) {
      if (!(e instanceof ApiError && e.code === 'secrets.exists')) {
        setErr(errorMessage(e))
        setBusy(false)
        return
      }
    }
    const tun: WireGuardInterface = compact({
      name,
      listen_port: portNum,
      private_key: `secret://${keyId}`,
      addresses: address.trim() ? [address.trim()] : undefined,
      source: source.trim() || undefined,
      peers: [],
    })
    const ops: PatchOp[] = []
    if (!cfg.vpn) ops.push({ op: 'add', path: '/vpn', value: { wireguard: [tun] } })
    else if (!cfg.vpn.wireguard) ops.push({ op: 'add', path: '/vpn/wireguard', value: [tun] })
    else ops.push({ op: 'add', path: '/vpn/wireguard/-', value: tun })
    if (cfg.policy && zone.startsWith('new:')) {
      ops.push({
        op: 'add',
        path: '/policy/zones/-',
        value: { name: zone.slice(4), interfaces: [name] },
      })
    } else if (cfg.policy && zone) {
      const zi = zones.findIndex((z) => z.name === zone)
      if (zi >= 0) {
        ops.push(
          zones[zi].interfaces
            ? { op: 'add', path: ptr('policy', 'zones', zi, 'interfaces', '-'), value: name }
            : { op: 'add', path: ptr('policy', 'zones', zi, 'interfaces'), value: [name] },
        )
      }
    }
    save(ops)
    setBusy(false)
  }

  const zoneOptions = [
    ...(zones.some((z) => z.name === 'vpn') ? [] : [{ value: 'new:vpn', label: t('vpn.newZone') }]),
    ...zones.map((z) => ({ value: z.name, label: z.name })),
    { value: '', label: t('vpn.noZone') },
  ]
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('vpn.addTunnel')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || !/^wg[0-9]{1,3}$/.test(name) || portBad}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {(err || error) && <Alert tone="danger">{err || error}</Alert>}
        <div className="gc-form__row">
          <Input label={t('vpn.name')} value={name} onChange={(e) => setName(e.target.value)} />
          <Input
            label={t('vpn.listenPort')}
            inputMode="numeric"
            value={port}
            onChange={(e) => setPort(e.target.value)}
            error={portBad ? t('vpn.portRange') : undefined}
          />
        </div>
        <Input
          label={t('vpn.tunnelAddress')}
          value={address}
          onChange={(e) => setAddress(e.target.value)}
          hint={t('vpn.tunnelAddressHint')}
        />
        <Input
          label={t('vpn.source')}
          value={source}
          onChange={(e) => setSource(e.target.value)}
          hint={t('vpn.sourceHint')}
        />
        {cfg.policy && (
          <Select
            label={t('vpn.zone')}
            value={zone}
            onChange={(e) => setZone(e.target.value)}
            options={zoneOptions}
          />
        )}
        <p className="gc-note">{t('vpn.keyNote')}</p>
      </div>
    </Dialog>
  )
}

/** Data-plane networks a client should reach: every interface subnet except the Internet side
 * (the default route's interface, and the one holding the tunnel's public address). */
function insideNetworks(
  cfg: ApplianceConfig,
  tun: WireGuardInterface,
  publicAddr: string,
): string[] {
  const out = new Set<string>()
  const defaultVia = (cfg.network.static_routes ?? []).find((r) => r.prefix === '0.0.0.0/0')
  const ifs = [...(cfg.network.interfaces ?? []), ...(cfg.network.vlans ?? [])]
  for (const i of ifs) {
    if (i.management || i.dhcp_client) continue
    for (const a of i.addresses ?? []) {
      const net = networkOf(a)
      if (!net || (defaultVia?.next_hop && inPrefix(defaultVia.next_hop, a))) continue
      if (publicAddr && inPrefix(publicAddr, a)) continue
      out.add(net)
    }
  }
  for (const a of tun.addresses ?? []) {
    const net = networkOf(a)
    if (net) out.add(net)
  }
  return [...out]
}

/** The next tunnel address no peer and not the appliance uses. */
function nextClientAddress(tun: WireGuardInterface): string {
  const own = tun.addresses?.[0]
  if (!own) return ''
  const [a, b] = own.split('/')
  const base = v4(a)
  const bits = Number(b)
  if (base === null || bits > 30) return ''
  const used = new Set<number>([base])
  for (const p of tun.peers ?? [])
    for (const ip of p.allowed_ips) {
      const n = v4(ip.split('/')[0])
      if (n !== null) used.add(n)
    }
  const mask = (0xffffffff << (32 - bits)) >>> 0
  const first = ((base & mask) >>> 0) + 1
  const last = (((base & mask) >>> 0) | (~mask >>> 0)) - 1
  for (let n = first; n <= last; n++) if (!used.has(n)) return str4(n)
  return ''
}

/** DNS servers for a full-tunnel client: the appliance's tunnel address when the resolver
 * listens on the tunnel (DP-15, ADR-0075); else the resolver's upstreams, else public ones. */
function fullTunnelDNS(cfg: ApplianceConfig, tun: WireGuardInterface): string {
  const own = (tun.addresses ?? []).map((a) => a.split('/')[0]).find((a) => v4(a) !== null)
  if (own && (cfg.network.dns?.resolver?.listen_interfaces ?? []).includes(tun.name)) return own
  const ups = (cfg.network.dns?.resolver?.upstreams ?? [])
    .map((u) => u.split('@')[0].split('#')[0].trim())
    .filter((u) => v4(u) !== null)
  return (ups.length ? ups : ['1.1.1.1', '9.9.9.9']).join(', ')
}

function defaultEndpointHost(cfg: ApplianceConfig, tun: WireGuardInterface): string {
  if (tun.source) return tun.source
  const def = (cfg.network.static_routes ?? []).find((r) => r.prefix === '0.0.0.0/0')
  for (const i of cfg.network.interfaces ?? [])
    for (const a of i.addresses ?? [])
      if (def?.next_hop && inPrefix(def.next_hop, a)) return a.split('/')[0]
  return ''
}

function ClientDialog({
  cfg,
  tunnel,
  index,
  serverKey,
  onClose,
}: {
  cfg: ApplianceConfig
  tunnel: WireGuardInterface
  index: number
  serverKey: string
  onClose: () => void
}) {
  const [name, setName] = useState('')
  const [address, setAddress] = useState(nextClientAddress(tunnel))
  const [host, setHost] = useState(defaultEndpointHost(cfg, tunnel))
  const [fullTunnel, setFullTunnel] = useState(false)
  const [routes, setRoutes] = useState(
    insideNetworks(cfg, tunnel, defaultEndpointHost(cfg, tunnel)).join(', '),
  )
  const [dns, setDns] = useState('')
  const tunnelZone = (cfg.policy?.zones ?? []).find((z) =>
    (z.interfaces ?? []).includes(tunnel.name),
  )?.name
  const wanZones = internetZones(cfg)
  const missingRule =
    !!tunnelZone && wanZones.length > 0 && !wanZones.some((w) => allowsZone(cfg, tunnelZone, w))
  const [addRule, setAddRule] = useState(true)
  const [result, setResult] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const { save, error } = useSave()
  const nameOk = /^[a-zA-Z0-9_.-]{1,32}$/.test(name)

  const submit = async () => {
    setBusy(true)
    setErr(null)
    try {
      // The client's private key is generated by the appliance, shown once and not stored.
      const kp = await secrets.wireguardKeyPair()
      const pskId = `${tunnel.name}-${name}-psk`
      await secrets.set(pskId, kp.preshared_key)
      const peer: WireGuardPeer = {
        name,
        public_key: kp.public_key,
        preshared_key: `secret://${pskId}`,
        allowed_ips: [`${address}/32`],
      }
      const ops: PatchOp[] = [
        tunnel.peers
          ? { op: 'add', path: ptr('vpn', 'wireguard', index, 'peers', '-'), value: peer }
          : { op: 'add', path: ptr('vpn', 'wireguard', index, 'peers'), value: [peer] },
      ]
      if (fullTunnel && missingRule && addRule && tunnelZone && cfg.policy)
        ops.push({
          op: 'add',
          path: ptr('policy', 'rules', '-'),
          value: {
            id: newID(),
            name: `${tunnelZone} to Internet`,
            enabled: true,
            from: [tunnelZone],
            to: [wanZones[0]],
            action: 'allow',
          },
        })
      save(ops)
      const allowed = fullTunnel ? '0.0.0.0/0' : routes
      setResult(
        [
          '[Interface]',
          `PrivateKey = ${kp.private_key}`,
          `Address = ${address}/32`,
          ...(dns.trim() ? [`DNS = ${dns.trim()}`] : []),
          '',
          '[Peer]',
          `PublicKey = ${serverKey}`,
          `PresharedKey = ${kp.preshared_key}`,
          `Endpoint = ${host}:${tunnel.listen_port}`,
          `AllowedIPs = ${allowed}`,
          'PersistentKeepalive = 25',
          '',
        ].join('\n'),
      )
    } catch (e) {
      setErr(errorMessage(e))
    }
    setBusy(false)
  }

  const download = () => {
    const blob = new Blob([result!], { type: 'text/plain' })
    const a = document.createElement('a')
    a.href = URL.createObjectURL(blob)
    a.download = `${name}.conf`
    a.click()
    URL.revokeObjectURL(a.href)
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={t('vpn.addClient')}
      closeLabel={t('common.close')}
      actions={
        result ? (
          <>
            <Button onClick={download}>{t('vpn.downloadConf')}</Button>
            <Button variant="primary" onClick={onClose}>
              {t('common.close')}
            </Button>
          </>
        ) : (
          <>
            <Button variant="ghost" onClick={onClose}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              onClick={submit}
              disabled={busy || !nameOk || !address || !host || !serverKey}
            >
              {t('vpn.createClient')}
            </Button>
          </>
        )
      }
    >
      {result ? (
        <div className="gc-form">
          {error && <Alert tone="danger">{error}</Alert>}
          <Alert tone="warning">{t('vpn.onceWarning')}</Alert>
          <QRCode text={result} label={t('vpn.qrLabel', { name })} />
          <Textarea
            label={t('vpn.clientConfig', { name })}
            value={result}
            readOnly
            rows={12}
            className="mono"
          />
          <p className="gc-note">{t('vpn.commitNote')}</p>
        </div>
      ) : (
        <div className="gc-form">
          {err && <Alert tone="danger">{err}</Alert>}
          {!serverKey && <Alert tone="warning">{t('vpn.keyMissing')}</Alert>}
          <div className="gc-form__row">
            <Input
              label={t('vpn.peerName')}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="laptop-anna"
            />
            <Input
              label={t('vpn.clientAddress')}
              value={address}
              onChange={(e) => setAddress(e.target.value.trim())}
            />
          </div>
          <Input
            label={t('vpn.publicAddress')}
            value={host}
            onChange={(e) => setHost(e.target.value.trim())}
            hint={t('vpn.publicAddressHint')}
          />
          <Checkbox
            label={t('vpn.fullTunnel')}
            checked={fullTunnel}
            onChange={(e) => {
              setFullTunnel(e.target.checked)
              // The client's own DNS server is usually not reachable through the tunnel.
              if (e.target.checked && !dns.trim()) setDns(fullTunnelDNS(cfg, tunnel))
            }}
          />
          {fullTunnel && missingRule && (
            <Alert tone="warning">
              {t('vpn.fullTunnelNoRule', { vpn: tunnelZone!, wan: wanZones[0] })}
              <Checkbox
                label={t('vpn.fullTunnelAddRule', { vpn: tunnelZone!, wan: wanZones[0] })}
                checked={addRule}
                onChange={(e) => setAddRule(e.target.checked)}
              />
            </Alert>
          )}
          {!fullTunnel && (
            <Input
              label={t('vpn.clientRoutes')}
              value={routes}
              onChange={(e) => setRoutes(e.target.value)}
            />
          )}
          <Input
            label={t('vpn.clientDns')}
            value={dns}
            onChange={(e) => setDns(e.target.value)}
            placeholder="1.1.1.1"
            hint={t('vpn.clientDnsHint')}
          />
        </div>
      )}
    </Dialog>
  )
}

/** Adds a site (a peer with networks behind it), or edits an existing peer (`edit`): a client
 * or a site. A client's keys stay: to issue a new configuration, delete it and add it again. */
function SiteDialog({
  tunnel,
  index,
  edit,
  onClose,
}: {
  tunnel: WireGuardInterface
  index: number
  edit?: { peer: WireGuardPeer; k: number }
  onClose: () => void
}) {
  const [name, setName] = useState(edit?.peer.name ?? '')
  const [key, setKey] = useState(edit?.peer.public_key ?? '')
  const [endpoint, setEndpoint] = useState(edit?.peer.endpoint ?? '')
  const [allowed, setAllowed] = useState(edit ? edit.peer.allowed_ips.join(', ') : '')
  const [keepalive, setKeepalive] = useState(
    edit ? (edit.peer.keepalive ? String(edit.peer.keepalive) : '') : '25',
  )
  const { save, busy, error } = useSave(onClose)
  const keyOk = /^[A-Za-z0-9+/]{43}=$/.test(key.trim())
  const prefixes = allowed
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  const submit = () => {
    const peer: WireGuardPeer = compact({
      name: name.trim() || undefined,
      public_key: key.trim(),
      preshared_key: edit?.peer.preshared_key,
      endpoint: endpoint.trim() || undefined,
      allowed_ips: prefixes,
      keepalive: keepalive ? Number(keepalive) : undefined,
    })
    if (edit) {
      const at = ptr('vpn', 'wireguard', index, 'peers', edit.k)
      save([
        { op: 'test', path: `${at}/public_key`, value: edit.peer.public_key },
        { op: 'replace', path: at, value: peer },
      ])
      return
    }
    save([
      tunnel.peers
        ? { op: 'add', path: ptr('vpn', 'wireguard', index, 'peers', '-'), value: peer }
        : { op: 'add', path: ptr('vpn', 'wireguard', index, 'peers'), value: [peer] },
    ])
  }
  return (
    <Dialog
      open
      onClose={onClose}
      title={
        edit
          ? t('vpn.editPeer', { name: edit.peer.name || edit.peer.public_key.slice(0, 12) })
          : t('vpn.addSite')
      }
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || !keyOk || prefixes.length === 0}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {edit && <p className="gc-note">{t('vpn.editNote')}</p>}
        <Input label={t('vpn.peerName')} value={name} onChange={(e) => setName(e.target.value)} />
        <Input
          label={t('vpn.peerKey')}
          value={key}
          onChange={(e) => setKey(e.target.value)}
          error={key && !keyOk ? t('vpn.keyFormat') : undefined}
        />
        <Input
          label={t('vpn.endpoint')}
          value={endpoint}
          onChange={(e) => setEndpoint(e.target.value)}
          placeholder="203.0.113.9:51820"
          hint={t('vpn.endpointHint')}
        />
        <Input
          label={t('vpn.allowedIPs')}
          value={allowed}
          onChange={(e) => setAllowed(e.target.value)}
          placeholder="192.168.50.0/24"
          hint={t('vpn.allowedHint')}
        />
        <Input
          label={t('vpn.keepalive')}
          inputMode="numeric"
          value={keepalive}
          onChange={(e) => setKeepalive(e.target.value.replace(/\D/g, ''))}
        />
      </div>
    </Dialog>
  )
}

/** IPsec site-to-site connections (IKEv2, route-based; ADR-0042). */
function IPsecCard({
  cfg,
  canEdit,
  up,
  problems,
}: {
  cfg: ApplianceConfig
  canEdit: boolean
  up: Set<string>
  problems: ReturnType<typeof problemsUnder>
}) {
  const [adding, setAdding] = useState(false)
  const del = useSave()
  const conns = (cfg.vpn?.ipsec ?? []).map((c, index) => ({ c, index }))
  const columns: Column<{ c: IPsecConnection; index: number }>[] = [
    { id: 'name', header: t('vpn.peerName'), accessor: (r) => r.c.name },
    {
      id: 'peer',
      header: t('vpn.peerAddress'),
      accessor: (r) => r.c.remote_addr,
      cell: (r) => <span className="mono">{r.c.remote_addr}</span>,
    },
    {
      id: 'nets',
      header: t('vpn.networks'),
      accessor: (r) => (r.c.remote_ts ?? []).join(','),
      cell: (r) => (
        <span className="mono">
          {(r.c.local_ts ?? ['0.0.0.0/0']).join(', ')} ⇄{' '}
          {(r.c.remote_ts ?? ['0.0.0.0/0']).join(', ')}
        </span>
      ),
    },
    { id: 'if', header: t('routes.interface'), accessor: (r) => r.c.interface ?? '' },
    {
      id: 'state',
      header: t('vpn.state'),
      accessor: (r) => (up.has(r.c.name) ? 1 : 0),
      cell: (r) =>
        up.has(r.c.name) ? (
          <Badge tone="success">{t('vpn.connected')}</Badge>
        ) : (
          <Badge tone="neutral">{t('vpn.notConnected')}</Badge>
        ),
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => <RowProblems problems={problemsUnder(problems, ptr('vpn', 'ipsec', r.index))} />,
    },
    {
      id: 'actions',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) =>
        canEdit && (
          <Button
            size="sm"
            variant="danger"
            aria-label={t('network.deleteNamed', { name: r.c.name })}
            onClick={() => {
              const ops: PatchOp[] = [
                { op: 'test', path: ptr('vpn', 'ipsec', r.index, 'name'), value: r.c.name },
                { op: 'remove', path: ptr('vpn', 'ipsec', r.index) },
              ]
              ;(cfg.policy?.zones ?? []).forEach((z, zi) => {
                const k = (z.interfaces ?? []).indexOf(r.c.interface ?? '')
                if (k >= 0)
                  ops.push({ op: 'remove', path: ptr('policy', 'zones', zi, 'interfaces', k) })
              })
              del.save(ops)
            }}
          >
            {t('common.delete')}
          </Button>
        ),
    },
  ]
  return (
    <Card
      title={t('vpn.ipsec')}
      subtitle={t('vpn.ipsecSubtitle')}
      actions={
        canEdit && (
          <Button size="sm" variant="primary" onClick={() => setAdding(true)}>
            {t('vpn.addIPsec')}
          </Button>
        )
      }
    >
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      <DataTable
        columns={columns}
        rows={conns}
        rowKey={(r) => r.c.name}
        caption={t('vpn.ipsec')}
        emptyMessage={t('vpn.noIPsec')}
      />
      {adding && <IPsecDialog cfg={cfg} onClose={() => setAdding(false)} />}
    </Card>
  )
}

function randomPSK(): string {
  const b = new Uint8Array(24)
  crypto.getRandomValues(b)
  return btoa(String.fromCharCode(...b)).replace(/[+/=]/g, '')
}

function IPsecDialog({ cfg, onClose }: { cfg: ApplianceConfig; onClose: () => void }) {
  const iface = freeIPsecInterface(cfg)
  const [name, setName] = useState('')
  const [peer, setPeer] = useState('')
  const [local, setLocal] = useState('')
  const [remote, setRemote] = useState('')
  const [psk, setPsk] = useState(randomPSK())
  const [auth, setAuth] = useState<'psk' | 'certificate'>('psk')
  const [peerCA, setPeerCA] = useState('')
  const [remoteId, setRemoteId] = useState('')
  const [localId, setLocalId] = useState('')
  const [ownCert, setOwnCert] = useState<'issued' | 'import'>('issued')
  const [bundle, setBundle] = useState('')
  const [ike, setIke] = useState('')
  const [esp, setEsp] = useState('')
  const zones = cfg.policy?.zones ?? []
  const [zone, setZone] = useState(zones.some((z) => z.name === 'vpn') ? 'vpn' : 'new:vpn')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const { save, error } = useSave(onClose)
  const nameOk = /^[a-zA-Z0-9_-]{1,32}$/.test(name)
  const pskOk = psk.length >= 16
  const cert = auth === 'certificate'
  const peerCAOk = peerCA.includes('-----BEGIN CERTIFICATE-----')
  // A peer named by host name or %any is pinned by the identity its certificate carries.
  const remoteIdNeeded = cert && !!peer.trim() && !isIPAddress(peer.trim()) && !remoteId.trim()
  const bundleOk =
    ownCert === 'issued' ||
    (bundle.includes('-----BEGIN CERTIFICATE-----') &&
      /-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(bundle))
  const authOk = cert ? peerCAOk && !remoteIdNeeded && bundleOk : pskOk

  const submit = async () => {
    setBusy(true)
    setErr(null)
    try {
      let pskRef: string | undefined
      let certRef: string | undefined
      if (!cert) {
        const pskId = `ipsec-${name}-psk`
        await secrets.set(pskId, psk)
        pskRef = `secret://${pskId}`
      } else if (ownCert === 'import') {
        // The private key goes to the secret store with its certificate (ADR-0083).
        const certId = `ipsec-${name}-cert`
        await secrets.set(certId, bundle)
        certRef = `secret://${certId}`
      }
      const conn: IPsecConnection = compact({
        name,
        remote_addr: peer.trim(),
        auth: cert ? 'certificate' : undefined,
        psk: pskRef,
        certificate: certRef,
        peer_ca: cert ? peerCA.trim() + '\n' : undefined,
        local_id: cert ? localId.trim() || undefined : undefined,
        remote_id: cert ? remoteId.trim() || undefined : undefined,
        local_ts: local.trim() ? [local.trim()] : undefined,
        remote_ts: remote.trim() ? [remote.trim()] : undefined,
        ike_proposal: ike.trim() || undefined,
        esp_proposal: esp.trim() || undefined,
        interface: iface,
      })
      const ops: PatchOp[] = []
      if (!cfg.vpn) ops.push({ op: 'add', path: '/vpn', value: { ipsec: [conn] } })
      else if (!cfg.vpn.ipsec) ops.push({ op: 'add', path: '/vpn/ipsec', value: [conn] })
      else ops.push({ op: 'add', path: '/vpn/ipsec/-', value: conn })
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
    } catch (e) {
      setErr(errorMessage(e))
    }
    setBusy(false)
  }
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('vpn.addIPsec')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || !nameOk || !peer.trim() || !authOk}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {(err || error) && <Alert tone="danger">{err || error}</Alert>}
        <div className="gc-form__row">
          <Input
            label={t('vpn.peerName')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="branch-office"
          />
          <Input
            label={t('vpn.peerAddress')}
            value={peer}
            onChange={(e) => setPeer(e.target.value)}
            placeholder="198.51.100.7"
            hint={t('vpn.peerAddressHint')}
          />
        </div>
        <div className="gc-form__row">
          <Input
            label={t('vpn.localNetwork')}
            value={local}
            onChange={(e) => setLocal(e.target.value)}
            placeholder="10.1.0.0/24"
          />
          <Input
            label={t('vpn.remoteNetwork')}
            value={remote}
            onChange={(e) => setRemote(e.target.value)}
            placeholder="192.168.60.0/24"
          />
        </div>
        <Select
          label={t('vpn.auth')}
          value={auth}
          onChange={(e) => setAuth(e.target.value as 'psk' | 'certificate')}
          options={[
            { value: 'psk', label: t('vpn.authPsk') },
            { value: 'certificate', label: t('vpn.authCert') },
          ]}
        />
        {!cert && (
          <Input
            label={t('vpn.psk')}
            value={psk}
            onChange={(e) => setPsk(e.target.value)}
            hint={t('vpn.pskHint')}
            error={!pskOk ? t('vpn.pskShort') : undefined}
            className="mono"
          />
        )}
        {cert && (
          <>
            <Textarea
              label={t('vpn.peerCA')}
              hint={t('vpn.peerCAHint')}
              value={peerCA}
              onChange={(e) => setPeerCA(e.target.value)}
              rows={4}
              className="mono"
              placeholder="-----BEGIN CERTIFICATE-----"
              error={peerCA && !peerCAOk ? t('vpn.pemNeeded') : undefined}
            />
            <div className="gc-form__row">
              <Input
                label={t('vpn.remoteId')}
                hint={t('vpn.remoteIdHint')}
                value={remoteId}
                onChange={(e) => setRemoteId(e.target.value)}
                error={remoteIdNeeded ? t('vpn.remoteIdNeeded') : undefined}
              />
              <Input
                label={t('vpn.localId')}
                hint={t('vpn.localIdHint')}
                value={localId}
                onChange={(e) => setLocalId(e.target.value)}
              />
            </div>
            <Select
              label={t('vpn.ownCert')}
              value={ownCert}
              onChange={(e) => setOwnCert(e.target.value as 'issued' | 'import')}
              options={[
                { value: 'issued', label: t('vpn.ownCertIssued') },
                { value: 'import', label: t('vpn.ownCertImport') },
              ]}
            />
            {ownCert === 'issued' ? (
              <p className="gc-note">
                {t('vpn.ownCertIssuedNote')}{' '}
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={async () => {
                    try {
                      downloadCert('gencore-vpn-ca.crt', (await secrets.ipsecCA()).pem)
                    } catch (e) {
                      setErr(errorMessage(e))
                    }
                  }}
                >
                  {t('vpn.ra.downloadCA')}
                </Button>
              </p>
            ) : (
              <Textarea
                label={t('vpn.bundle')}
                hint={t('vpn.bundleHint')}
                value={bundle}
                onChange={(e) => setBundle(e.target.value)}
                rows={5}
                className="mono"
                error={bundle && !bundleOk ? t('vpn.bundleNeeded') : undefined}
              />
            )}
          </>
        )}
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
        <div className="gc-form__row">
          <Input
            label={t('vpn.ikeProposal')}
            value={ike}
            onChange={(e) => setIke(e.target.value)}
            placeholder="aes256gcm16-prfsha384-modp3072"
          />
          <Input
            label={t('vpn.espProposal')}
            value={esp}
            onChange={(e) => setEsp(e.target.value)}
            placeholder="aes256gcm16"
          />
        </div>
        <p className="gc-note">{t('vpn.ipsecPeerNote', { iface })}</p>
      </div>
    </Dialog>
  )
}

/** The client configuration as a QR code, for the WireGuard mobile apps ("scan from QR code"). */
function QRCode({ text, label }: { text: string; label: string }) {
  const src = useMemo(() => {
    const q = qrcode(0, 'M')
    q.addData(text)
    q.make()
    return q.createDataURL(4, 4)
  }, [text])
  return (
    <figure style={{ margin: 0, textAlign: 'center' }}>
      <img
        src={src}
        alt={label}
        style={{ imageRendering: 'pixelated', width: 260, maxWidth: '100%' }}
      />
      <figcaption className="gc-note">{label}</figcaption>
    </figure>
  )
}
