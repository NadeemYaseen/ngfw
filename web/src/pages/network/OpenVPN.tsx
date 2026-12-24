import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { compact, ptr } from '../../api/appconfig'
import type { ApplianceConfig, OpenVPNServer, PatchOp } from '../../api/appconfig'
import { saveBlob } from '../../api/client'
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
  freeOpenVPNInterface,
  internetZones,
  isIPAddress,
  openvpnPool,
  openvpnPoolOk,
  poolGateway,
  v4,
} from './vpnutil'

const OV = ptr('vpn', 'openvpn')

type OVClient = Awaited<ReturnType<typeof secrets.openvpnStatus>>['clients'][number]

function list(s: string): string[] {
  return s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean)
}

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`
  if (n < 1024 ** 2) return `${(n / 1024).toFixed(1)} KiB`
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(1)} MiB`
  return `${(n / 1024 ** 3).toFixed(2)} GiB`
}

/** Network › VPN: the OpenVPN server for OpenVPN Connect clients (DP-20, ADR-0113). */
export function OpenVPNCard({
  cfg,
  canEdit,
  problems,
}: {
  cfg: ApplianceConfig
  canEdit: boolean
  problems: Problem[]
}) {
  const ov = cfg.vpn?.openvpn
  const [editing, setEditing] = useState(false)
  const [busyErr, setBusyErr] = useState<string | null>(null)
  const op = useSave()
  const status = useQuery({
    queryKey: ['vpn', 'openvpn'],
    queryFn: () => secrets.openvpnStatus(),
    refetchInterval: 10_000,
    retry: false,
    enabled: !!ov,
  })

  if (!ov) {
    return (
      <Card
        title={t('ovpn.title')}
        subtitle={t('ovpn.subtitle')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing(true)}>
              {t('ovpn.setUp')}
            </Button>
          )
        }
      >
        <p className="gc-note">{t('ovpn.none')}</p>
        {editing && <SetupDialog cfg={cfg} onClose={() => setEditing(false)} />}
      </Card>
    )
  }

  const download = async () => {
    setBusyErr(null)
    try {
      const { blob, name } = await secrets.openvpnProfile()
      saveBlob(blob, name)
    } catch (e) {
      setBusyErr(errorMessage(e))
    }
  }
  const disconnect = async (id: number) => {
    setBusyErr(null)
    try {
      await secrets.openvpnDisconnect(id)
      await status.refetch()
    } catch (e) {
      setBusyErr(errorMessage(e))
    }
  }
  const removeAll = () => {
    const ops: PatchOp[] = [
      { op: 'test', path: `${OV}/interface`, value: ov.interface },
      { op: 'remove', path: OV },
    ]
    ;(cfg.policy?.zones ?? []).forEach((z, zi) => {
      const k = (z.interfaces ?? []).indexOf(ov.interface)
      if (k >= 0) ops.push({ op: 'remove', path: ptr('policy', 'zones', zi, 'interfaces', k) })
    })
    op.save(ops)
  }

  const zone = (cfg.policy?.zones ?? []).find((z) => (z.interfaces ?? []).includes(ov.interface))
  const wan = internetZones(cfg)
  const noInternet =
    !ov.networks?.length &&
    zone &&
    wan.length > 0 &&
    !wan.some((w) => allowsZone(cfg, zone.name, w))
  const gateway = poolGateway(ov.pool)
  const resolverOnTunnel = (cfg.network.dns?.resolver?.listen_interfaces ?? []).includes(
    ov.interface,
  )
  const clients = status.data?.clients ?? []
  const columns: Column<OVClient>[] = [
    { id: 'user', header: t('ovpn.user'), accessor: (c) => c.user },
    {
      id: 'virtual',
      header: t('ovpn.virtual'),
      accessor: (c) => c.virtual ?? '',
      cell: (c) => <span className="mono">{c.virtual ?? '—'}</span>,
    },
    {
      id: 'address',
      header: t('ovpn.from'),
      accessor: (c) => c.address,
      cell: (c) => <span className="mono">{c.address}</span>,
    },
    {
      id: 'since',
      header: t('ovpn.since'),
      accessor: (c) => c.since,
      cell: (c) => new Date(c.since).toLocaleString(),
    },
    {
      id: 'traffic',
      header: t('ovpn.traffic'),
      accessor: (c) => c.bytes_in + c.bytes_out,
      cell: (c) => `${formatBytes(c.bytes_in)} / ${formatBytes(c.bytes_out)}`,
    },
    {
      id: 'actions',
      header: t('table.action'),
      accessor: () => '',
      cell: (c) =>
        canEdit && (
          <Button size="sm" variant="ghost" onClick={() => disconnect(c.id)}>
            {t('ovpn.disconnect')}
          </Button>
        ),
    },
  ]
  const groups = (ov.directory_groups ?? []).map((g) =>
    g === '*' ? t('ovpn.allDirectoryUsers') : g,
  )

  return (
    <Card
      title={t('ovpn.title')}
      subtitle={t('ovpn.subtitle')}
      actions={
        <span className="gc-actions">
          {canEdit && (
            <>
              <Button size="sm" variant="ghost" onClick={download} disabled={!!ov.disabled}>
                {t('ovpn.download')}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setEditing(true)}>
                {t('ovpn.edit')}
              </Button>
              <Button
                size="sm"
                variant="ghost"
                onClick={() =>
                  op.save(
                    ov.disabled
                      ? [{ op: 'remove', path: `${OV}/disabled` }]
                      : [{ op: 'add', path: `${OV}/disabled`, value: true }],
                  )
                }
              >
                {ov.disabled ? t('ovpn.enable') : t('ovpn.disable')}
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
      <RowProblems problems={problemsUnder(problems, OV)} />
      {status.data?.configured && !status.data.running && (
        <Alert tone="warning">{t('ovpn.notRunning')}</Alert>
      )}
      {gateway && resolverOnTunnel && !(ov.dns ?? []).includes(gateway) && (
        <Alert tone="info">
          {t('ovpn.useResolver', { address: gateway })}{' '}
          {canEdit && (
            <Button
              size="sm"
              onClick={() =>
                op.save([{ op: ov.dns ? 'replace' : 'add', path: `${OV}/dns`, value: [gateway] }])
              }
            >
              {t('ovpn.useResolverButton')}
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
        <dt>{t('ovpn.serverName')}</dt>
        <dd className="mono">
          {ov.server_name} ({(ov.protocol ?? 'udp').toUpperCase()} {ov.port ?? 1194})
        </dd>
        <dt>{t('ovpn.pool')}</dt>
        <dd className="mono">
          {ov.pool} ({ov.interface}
          {zone ? `, ${t('vpn.zone')} ${zone.name}` : ''})
        </dd>
        <dt>{t('ovpn.dns')}</dt>
        <dd className="mono">{(ov.dns ?? []).join(', ') || '—'}</dd>
        <dt>{t('ovpn.networks')}</dt>
        <dd className="mono">
          {ov.networks?.length ? ov.networks.join(', ') : t('ovpn.allTraffic')}
        </dd>
        <dt>{t('ovpn.who')}</dt>
        <dd>
          {[
            ...groups,
            ...(ov.radius ?? []).map((r) => t('ovpn.radiusAt', { address: r.address })),
          ].join(', ') || '—'}
        </dd>
        {ov.disabled && (
          <>
            <dt>{t('vpn.state')}</dt>
            <dd>
              <Badge tone="neutral">{t('ovpn.disabled')}</Badge>
            </dd>
          </>
        )}
      </dl>
      <DataTable
        columns={columns}
        rows={clients}
        rowKey={(c) => String(c.id)}
        caption={t('ovpn.clients')}
        emptyMessage={t('ovpn.noClients')}
      />
      <details className="gc-note">
        <summary>{t('ovpn.howTo')}</summary>
        <ol>
          <li>{t('ovpn.howToDownload')}</li>
          <li>{t('ovpn.howToImport')}</li>
          <li>{t('ovpn.howToSignIn')}</li>
        </ol>
        <p>{t('ovpn.speedNote')}</p>
      </details>
      {editing && <SetupDialog cfg={cfg} ov={ov} onClose={() => setEditing(false)} />}
    </Card>
  )
}

function SetupDialog({
  cfg,
  ov,
  onClose,
}: {
  cfg: ApplianceConfig
  ov?: OpenVPNServer
  onClose: () => void
}) {
  const iface = ov?.interface ?? freeOpenVPNInterface(cfg)
  const [server, setServer] = useState(ov?.server_name ?? '')
  const [protocol, setProtocol] = useState<'udp' | 'tcp'>(ov?.protocol ?? 'udp')
  const [port, setPort] = useState(String(ov?.port ?? 1194))
  const [pool, setPool] = useState(ov?.pool ?? openvpnPool(cfg))
  const [dns, setDns] = useState((ov?.dns ?? []).join(', '))
  const [networks, setNetworks] = useState((ov?.networks ?? []).join(', '))
  const [groups, setGroups] = useState<string[]>(ov?.directory_groups ?? ['*'])
  const [radAddr, setRadAddr] = useState(ov?.radius?.[0]?.address ?? '')
  const [radSecret, setRadSecret] = useState('')
  const zones = cfg.policy?.zones ?? []
  const [zone, setZone] = useState(zones.some((z) => z.name === 'vpn') ? 'vpn' : 'new:vpn')
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const { save, error } = useSave(onClose)

  const portN = Number(port)
  const portOk = Number.isInteger(portN) && portN >= 1 && portN <= 65535
  const poolOk = openvpnPoolOk(pool.trim())
  const dnsOk = list(dns).every((d) => v4(d) !== null) && list(dns).length <= 2
  const radOk = radAddr === '' || isIPAddress(radAddr)
  // A new RADIUS server needs its shared secret; a kept one keeps its stored secret.
  const radNeedsSecret = radAddr !== '' && radAddr !== ov?.radius?.[0]?.address && radSecret === ''
  const nobody = groups.length === 0 && radAddr === ''
  const ok =
    server.trim() !== '' && portOk && poolOk && dnsOk && radOk && !radNeedsSecret && !nobody

  const submit = async () => {
    setBusy(true)
    setErr(null)
    try {
      let radius: OpenVPNServer['radius']
      if (radAddr) {
        let ref = ov?.radius?.[0]?.secret ?? ''
        if (radSecret) {
          const id = `openvpn-radius-${radAddr.replace(/[^a-zA-Z0-9]/g, '-')}`
          await secrets.set(id, radSecret)
          ref = `secret://${id}`
        }
        radius = [compact({ address: radAddr, port: ov?.radius?.[0]?.port, secret: ref })]
      }
      const value: OpenVPNServer = compact({
        ...(ov ?? {}),
        interface: iface,
        server_name: server.trim(),
        protocol: protocol === 'udp' ? undefined : protocol,
        port: portN === 1194 ? undefined : portN,
        pool: pool.trim(),
        dns: list(dns),
        networks: list(networks),
        directory_groups: groups,
        radius,
      })
      if (ov) {
        save([
          { op: 'test', path: `${OV}/interface`, value: ov.interface },
          { op: 'replace', path: OV, value },
        ])
        return
      }
      const ops: PatchOp[] = [
        cfg.vpn
          ? { op: 'add', path: OV, value }
          : { op: 'add', path: '/vpn', value: { openvpn: value } },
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
    } catch (e) {
      setErr(errorMessage(e))
    }
    setBusy(false)
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={ov ? t('ovpn.edit') : t('ovpn.setUp')}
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
        {(err || error) && <Alert tone="danger">{err || error}</Alert>}
        <Input
          label={t('ovpn.serverName')}
          value={server}
          onChange={(e) => setServer(e.target.value)}
          placeholder="vpn.example.com"
          hint={t('ovpn.serverNameHint')}
        />
        <div className="gc-form__row">
          <Select
            label={t('ovpn.protocol')}
            value={protocol}
            onChange={(e) => setProtocol(e.target.value as 'udp' | 'tcp')}
            options={[
              { value: 'udp', label: 'UDP' },
              { value: 'tcp', label: 'TCP' },
            ]}
          />
          <Input
            label={t('ovpn.port')}
            value={port}
            onChange={(e) => setPort(e.target.value)}
            error={!portOk ? t('ovpn.portInvalid') : undefined}
          />
        </div>
        <div className="gc-form__row">
          <Input
            label={t('ovpn.pool')}
            value={pool}
            onChange={(e) => setPool(e.target.value)}
            error={pool && !poolOk ? t('ovpn.poolInvalid') : undefined}
            hint={t('ovpn.poolHint')}
          />
          <Input
            label={t('ovpn.dns')}
            value={dns}
            onChange={(e) => setDns(e.target.value)}
            error={!dnsOk ? t('ovpn.dnsInvalid') : undefined}
            hint={t('ovpn.dnsHint')}
          />
        </div>
        <Input
          label={t('ovpn.networks')}
          value={networks}
          onChange={(e) => setNetworks(e.target.value)}
          placeholder={t('ovpn.allTraffic')}
          hint={t('ovpn.networksHint')}
        />
        <CheckList
          label={t('ovpn.directoryGroups')}
          hint={t('ovpn.directoryGroupsHint')}
          options={[
            { value: '*', label: t('ovpn.allDirectoryUsers') },
            ...(cfg.identity?.groups ?? []).map((g) => ({ value: g.name, label: g.name })),
          ]}
          value={groups}
          onChange={setGroups}
        />
        <div className="gc-form__row">
          <Input
            label={t('ovpn.radius')}
            value={radAddr}
            onChange={(e) => setRadAddr(e.target.value.trim())}
            placeholder="10.0.1.5"
            error={!radOk ? t('ovpn.radiusInvalid') : undefined}
          />
          <Input
            label={t('ovpn.radiusSecret')}
            type="password"
            value={radSecret}
            onChange={(e) => setRadSecret(e.target.value)}
            hint={ov?.radius?.[0] ? t('ovpn.radiusSecretKeep') : undefined}
            error={radNeedsSecret ? t('ovpn.radiusSecretNeeded') : undefined}
          />
        </div>
        {nobody && <Alert tone="warning">{t('ovpn.nobody')}</Alert>}
        {!ov && cfg.policy && (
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
        {!ov && <p className="gc-note">{t('ovpn.setupNote', { iface })}</p>}
      </div>
    </Dialog>
  )
}
