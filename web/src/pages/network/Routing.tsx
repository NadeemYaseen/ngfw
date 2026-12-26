import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../../api/client'
import { compact, ptr, splitList } from '../../api/appconfig'
import type { BGP, BGPNeighbor, Network, OSPFArea, PatchOp } from '../../api/appconfig'
import { secrets } from '../../api/endpoints'
import { useWorkingConfig } from '../../api/hooks'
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
  Textarea,
} from '../../design/components'
import type { Column } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { errorMessage } from '../system/util'
import { prefixesToText, textToPrefixes } from './routingutil'
import { problemsUnder, RowProblems, useCanEdit, useSave } from './shared'

/** GET /api/v1/routing/status (ADR-0048). */
interface RoutingStatus {
  running: boolean
  router_id?: string
  local_as?: number
  bgp: Array<{
    address: string
    family: string
    remote_as: number
    description?: string
    state: string
    uptime_seconds: number
    prefixes_received: number
    prefixes_sent: number
    bfd?: string
  }>
  ospf: Array<{
    router_id: string
    address: string
    interface: string
    state: string
    bfd?: string
  }>
}

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/

function duration(s: number): string {
  const d = Math.floor(s / 86400)
  const h = Math.floor((s % 86400) / 3600)
  const m = Math.floor((s % 3600) / 60)
  return d > 0 ? `${d}d ${h}h` : h > 0 ? `${h}h ${m}m` : `${m}m ${s % 60}s`
}

/** Interfaces that can carry a routing protocol (the L3 interfaces of the data plane). */
function l3Interfaces(net: Network): string[] {
  const members = new Set([
    ...(net.bonds ?? []).flatMap((b) => b.members),
    ...(net.bridges ?? []).flatMap((b) => b.members),
  ])
  return [
    ...(net.interfaces ?? []).filter((i) => !i.management).map((i) => i.name),
    ...(net.bonds ?? []).map((b) => b.name),
    ...(net.vlans ?? []).map((v) => v.name),
    ...(net.bridges ?? []).map((b) => b.name),
  ].filter((n) => !members.has(n))
}

export function Routing() {
  const working = useWorkingConfig()
  const net = working.data?.config.network ?? {}
  const routing = net.routing ?? {}
  return (
    <div className="gc-stack">
      <StatusCard configured={!!routing.bgp || !!routing.ospf} />
      <BGPCard
        bgp={routing.bgp}
        hasRouting={!!net.routing}
        problems={working.data?.problems ?? []}
      />
      <OSPFCard net={net} problems={working.data?.problems ?? []} />
    </div>
  )
}

function StatusCard({ configured }: { configured: boolean }) {
  const q = useQuery({
    queryKey: ['routing', 'status'],
    queryFn: () => api<RoutingStatus>('/api/v1/routing/status'),
    refetchInterval: 10_000,
    retry: false,
  })
  const st = q.data
  const bgpCols: Column<RoutingStatus['bgp'][number]>[] = [
    {
      id: 'peer',
      header: t('routing.neighbor'),
      accessor: (p) => p.address,
      cell: (p) => <span className="mono">{p.address}</span>,
    },
    { id: 'as', header: 'AS', accessor: (p) => p.remote_as, numeric: true },
    { id: 'desc', header: t('network.description'), accessor: (p) => p.description ?? '' },
    {
      id: 'state',
      header: t('users.status'),
      accessor: (p) => p.state,
      cell: (p) => (
        <Badge tone={p.state === 'Established' ? 'success' : 'warning'}>{p.state}</Badge>
      ),
    },
    {
      id: 'bfd',
      header: 'BFD',
      accessor: (p) => p.bfd ?? '',
      cell: (p) =>
        p.bfd ? <Badge tone={p.bfd === 'up' ? 'success' : 'danger'}>{p.bfd}</Badge> : '—',
    },
    {
      id: 'up',
      header: t('routing.uptime'),
      accessor: (p) => p.uptime_seconds,
      cell: (p) => (p.state === 'Established' ? duration(p.uptime_seconds) : '—'),
    },
    {
      id: 'in',
      header: t('routing.received'),
      accessor: (p) => p.prefixes_received,
      numeric: true,
      cell: (p) => formatNumber(p.prefixes_received),
    },
    {
      id: 'out',
      header: t('routing.sent'),
      accessor: (p) => p.prefixes_sent,
      numeric: true,
      cell: (p) => formatNumber(p.prefixes_sent),
    },
  ]
  const ospfCols: Column<RoutingStatus['ospf'][number]>[] = [
    { id: 'rid', header: t('routing.routerId'), accessor: (n) => n.router_id },
    { id: 'addr', header: t('network.addresses'), accessor: (n) => n.address },
    { id: 'if', header: t('dataplane.interface'), accessor: (n) => n.interface },
    {
      id: 'state',
      header: t('users.status'),
      accessor: (n) => n.state,
      cell: (n) => (
        <Badge tone={n.state.startsWith('Full') ? 'success' : 'warning'}>{n.state}</Badge>
      ),
    },
    {
      id: 'bfd',
      header: 'BFD',
      accessor: (n) => n.bfd ?? '',
      cell: (n) =>
        n.bfd ? <Badge tone={n.bfd === 'up' ? 'success' : 'danger'}>{n.bfd}</Badge> : '—',
    },
  ]
  return (
    <Card title={t('routing.status')} subtitle={t('routing.statusSub')}>
      {q.isError && <Alert tone="warning">{errorMessage(q.error)}</Alert>}
      {st && !st.running && (
        <p className="gc-note">{configured ? t('routing.notRunning') : t('routing.none')}</p>
      )}
      {st?.running && (
        <>
          {st.router_id && (
            <p className="gc-note">
              {t('routing.identity', { id: st.router_id, as: st.local_as ?? '—' })}
            </p>
          )}
          <DataTable
            columns={bgpCols}
            rows={st.bgp}
            rowKey={(p) => `${p.family}/${p.address}`}
            caption={t('routing.bgpSessions')}
            emptyMessage={t('routing.noSessions')}
          />
          {st.ospf.length > 0 && (
            <DataTable
              columns={ospfCols}
              rows={st.ospf}
              rowKey={(n) => `${n.router_id}/${n.interface}`}
              caption={t('routing.ospfNeighbors')}
            />
          )}
        </>
      )}
    </Card>
  )
}

function BGPCard({
  bgp,
  hasRouting,
  problems,
}: {
  bgp?: BGP
  hasRouting: boolean
  problems: Parameters<typeof problemsUnder>[0]
}) {
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState(false)
  const [adding, setAdding] = useState<{ index: number; n: BGPNeighbor } | 'new' | null>(null)
  const del = useSave()
  const base = ptr('network', 'routing', 'bgp')
  const neighbors = (bgp?.neighbors ?? []).map((n, index) => ({ n, index }))
  const cols: Column<(typeof neighbors)[number]>[] = [
    {
      id: 'addr',
      header: t('routing.neighbor'),
      accessor: (r) => r.n.address,
      cell: (r) => <span className="mono">{r.n.address}</span>,
    },
    { id: 'as', header: t('routing.remoteAs'), accessor: (r) => r.n.remote_asn, numeric: true },
    { id: 'desc', header: t('network.description'), accessor: (r) => r.n.description ?? '' },
    {
      id: 'pw',
      header: t('routing.password'),
      accessor: (r) => (r.n.password ? 'yes' : ''),
      cell: (r) => (r.n.password ? <Badge>MD5</Badge> : '—'),
    },
    {
      id: 'accept',
      header: t('routing.accept'),
      accessor: (r) => r.n.accept ?? 'all',
      cell: (r) =>
        [
          r.n.accept === 'default'
            ? t('routing.acceptDefault')
            : r.n.accept === 'prefixes'
              ? t('routing.acceptPrefixesN', { n: r.n.accept_prefixes?.length ?? 0 })
              : t('routing.acceptAll'),
          r.n.max_prefixes ? `≤ ${r.n.max_prefixes}` : '',
          r.n.local_preference ? `LP ${r.n.local_preference}` : '',
          r.n.prepend ? `+${r.n.prepend} AS` : '',
          r.n.med ? `MED ${r.n.med}` : '',
        ]
          .filter(Boolean)
          .join(' · '),
    },
    {
      id: 'bfd',
      header: 'BFD',
      accessor: (r) => (r.n.bfd ? 'on' : ''),
      cell: (r) => (r.n.bfd ? <Badge tone="info">BFD</Badge> : '—'),
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems problems={problemsUnder(problems, `${base}/neighbors/${r.index}`)} />
      ),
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
              aria-label={t('network.editNamed', { name: r.n.address })}
              onClick={() => setAdding(r)}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              aria-label={t('network.deleteNamed', { name: r.n.address })}
              onClick={() =>
                del.save([
                  { op: 'test', path: `${base}/neighbors/${r.index}/address`, value: r.n.address },
                  { op: 'remove', path: `${base}/neighbors/${r.index}` },
                ])
              }
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]
  return (
    <Card
      title="BGP"
      subtitle={t('routing.bgpSub')}
      actions={
        canEdit && (
          <span className="gc-toolbar" style={{ marginBottom: 0 }}>
            <Button size="sm" onClick={() => setEditing(true)}>
              {bgp ? t('network.edit') : t('routing.enableBgp')}
            </Button>
            {bgp && (
              <Button size="sm" variant="primary" onClick={() => setAdding('new')}>
                {t('routing.addNeighbor')}
              </Button>
            )}
          </span>
        )
      }
    >
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      <RowProblems problems={problems.filter((p) => p.path === base)} />
      {bgp ? (
        <>
          <dl className="gc-kv">
            <dt>{t('routing.localAs')}</dt>
            <dd>{bgp.asn}</dd>
            <dt>{t('routing.routerId')}</dt>
            <dd className="mono">{bgp.router_id ?? t('routing.automatic')}</dd>
            <dt>{t('routing.networks')}</dt>
            <dd className="mono">{(bgp.networks ?? []).join(', ') || '—'}</dd>
          </dl>
          <DataTable
            columns={cols}
            rows={neighbors}
            rowKey={(r) => String(r.index)}
            caption={t('routing.neighbors')}
            emptyMessage={t('routing.noNeighbors')}
          />
        </>
      ) : (
        <p className="gc-note">{t('routing.bgpOff')}</p>
      )}
      {editing && <BGPDialog bgp={bgp} hasRouting={hasRouting} onClose={() => setEditing(false)} />}
      {adding && bgp && (
        <NeighborDialog
          bgp={bgp}
          row={adding === 'new' ? null : adding}
          onClose={() => setAdding(null)}
        />
      )}
    </Card>
  )
}

function BGPDialog({
  bgp,
  hasRouting,
  onClose,
}: {
  bgp?: BGP
  hasRouting: boolean
  onClose: () => void
}) {
  const [asn, setAsn] = useState(bgp ? String(bgp.asn) : '')
  const [routerId, setRouterId] = useState(bgp?.router_id ?? '')
  const [networks, setNetworks] = useState((bgp?.networks ?? []).join('\n'))
  const { save, busy, error } = useSave(onClose)
  const asnNum = Number(asn)
  const asnBad = asn !== '' && (!Number.isInteger(asnNum) || asnNum < 1 || asnNum > 4294967295)
  const ridBad = routerId !== '' && !IPV4.test(routerId)
  const path = ptr('network', 'routing', 'bgp')

  const submit = () => {
    const next: BGP = compact({
      ...bgp,
      asn: asnNum,
      router_id: routerId || undefined,
      networks: splitList(networks),
    })
    // network.routing may not exist yet: add it with the bgp member, or set the member.
    const ops: PatchOp[] = hasRouting
      ? [{ op: 'add', path, value: next }]
      : [{ op: 'add', path: ptr('network', 'routing'), value: { bgp: next } }]
    save(ops)
  }
  const disable = () => save([{ op: 'remove', path }])

  return (
    <Dialog
      open
      onClose={onClose}
      title="BGP"
      closeLabel={t('common.close')}
      actions={
        <>
          {bgp && (
            <Button variant="danger" onClick={disable} disabled={busy}>
              {t('routing.disableBgp')}
            </Button>
          )}
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || asn === '' || asnBad || ridBad}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <div className="gc-form__row">
          <Input
            label={t('routing.localAs')}
            inputMode="numeric"
            value={asn}
            onChange={(e) => setAsn(e.target.value)}
            error={asnBad ? t('routing.asnRange') : undefined}
          />
          <Input
            label={t('routing.routerId')}
            hint={t('routing.routerIdHint')}
            value={routerId}
            onChange={(e) => setRouterId(e.target.value)}
            error={ridBad ? t('routing.ipv4') : undefined}
          />
        </div>
        <Textarea
          label={t('routing.networks')}
          hint={t('routing.networksHint')}
          value={networks}
          onChange={(e) => setNetworks(e.target.value)}
          rows={3}
        />
      </div>
    </Dialog>
  )
}

function NeighborDialog({
  bgp,
  row,
  onClose,
}: {
  bgp: BGP
  row: { index: number; n: BGPNeighbor } | null
  onClose: () => void
}) {
  const n0 = row?.n
  const [address, setAddress] = useState(n0?.address ?? '')
  const [remote, setRemote] = useState(n0 ? String(n0.remote_asn) : '')
  const [description, setDescription] = useState(n0?.description ?? '')
  const [password, setPassword] = useState('')
  const [bfd, setBfd] = useState(!!n0?.bfd)
  const [accept, setAccept] = useState<'all' | 'default' | 'prefixes'>(n0?.accept ?? 'all')
  const [prefixes, setPrefixes] = useState(prefixesToText(n0?.accept_prefixes))
  const [maxPfx, setMaxPfx] = useState(n0?.max_prefixes ? String(n0.max_prefixes) : '')
  const [localPref, setLocalPref] = useState(
    n0?.local_preference ? String(n0.local_preference) : '',
  )
  const [prepend, setPrepend] = useState(n0?.prepend ? String(n0.prepend) : '')
  const [med, setMed] = useState(n0?.med ? String(n0.med) : '')
  const maxNum = maxPfx === '' ? 0 : Number(maxPfx)
  const maxBad = maxPfx !== '' && (!Number.isInteger(maxNum) || maxNum < 1)
  const u32 = (v: string) =>
    v !== '' && (!Number.isInteger(Number(v)) || Number(v) < 0 || Number(v) > 4294967295)
  const lpBad = u32(localPref)
  const medBad = u32(med)
  const prependBad =
    prepend !== '' &&
    (!Number.isInteger(Number(prepend)) || Number(prepend) < 0 || Number(prepend) > 10)
  const parsed = textToPrefixes(prefixes)
  const prefixesBad = accept === 'prefixes' && (!!parsed.error || parsed.list.length === 0)
  const [busy, setBusy] = useState(false)
  const { save, busy: saving, error } = useSave(onClose)
  const [secretError, setSecretError] = useState<string | null>(null)
  const remoteNum = Number(remote)
  const remoteBad =
    remote !== '' && (!Number.isInteger(remoteNum) || remoteNum < 1 || remoteNum > 4294967295)
  const addrBad = address !== '' && !IPV4.test(address) && !address.includes(':')
  const dup = (bgp.neighbors ?? []).some((n, i) => n.address === address && i !== row?.index)

  const submit = async () => {
    setSecretError(null)
    // Editing keeps the stored password unless a new one is typed.
    let ref: string | undefined = n0?.password
    if (password) {
      // The password goes to the secret store; the configuration keeps only a reference.
      const id = `bgp-${address.replace(/[^a-zA-Z0-9]/g, '-')}-password`
      setBusy(true)
      try {
        await secrets.set(id, password)
        ref = `secret://${id}`
      } catch (e) {
        setSecretError(errorMessage(e))
        setBusy(false)
        return
      }
      setBusy(false)
    }
    const n: BGPNeighbor = compact({
      address,
      remote_asn: remoteNum,
      description: description.trim() || undefined,
      password: ref,
      bfd: bfd || undefined,
      accept: accept === 'all' ? undefined : accept,
      accept_prefixes: accept === 'prefixes' ? parsed.list : undefined,
      max_prefixes: maxNum > 0 ? maxNum : undefined,
      local_preference: Number(localPref) > 0 ? Number(localPref) : undefined,
      prepend: Number(prepend) > 0 ? Number(prepend) : undefined,
      med: Number(med) > 0 ? Number(med) : undefined,
    })
    const path = ptr('network', 'routing', 'bgp', 'neighbors')
    if (row) {
      save([
        { op: 'test', path: `${path}/${row.index}/address`, value: row.n.address },
        { op: 'replace', path: `${path}/${row.index}`, value: n },
      ])
      return
    }
    save([
      bgp.neighbors ? { op: 'add', path: `${path}/-`, value: n } : { op: 'add', path, value: [n] },
    ])
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.n.address }) : t('routing.addNeighbor')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={() => void submit()}
            disabled={
              busy ||
              saving ||
              !address ||
              !remote ||
              addrBad ||
              remoteBad ||
              dup ||
              maxBad ||
              lpBad ||
              medBad ||
              prependBad ||
              prefixesBad
            }
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {(error || secretError) && <Alert tone="danger">{error ?? secretError}</Alert>}
        <div className="gc-form__row">
          <Input
            label={t('routing.neighborAddress')}
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            error={
              addrBad
                ? t('routing.ipAddress')
                : dup
                  ? t('network.duplicate', { name: address })
                  : undefined
            }
          />
          <Input
            label={t('routing.remoteAs')}
            inputMode="numeric"
            value={remote}
            onChange={(e) => setRemote(e.target.value)}
            error={remoteBad ? t('routing.asnRange') : undefined}
          />
        </div>
        <Input
          label={t('network.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          maxLength={80}
        />
        <Input
          label={t('routing.password')}
          hint={n0?.password ? t('routing.passwordKeep') : t('routing.passwordHint')}
          type="password"
          autoComplete="new-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <div className="gc-form__row">
          <Select
            label={t('routing.accept')}
            value={accept}
            onChange={(e) => setAccept(e.target.value as 'all' | 'default' | 'prefixes')}
            options={[
              { value: 'all', label: t('routing.acceptAll') },
              { value: 'default', label: t('routing.acceptDefault') },
              { value: 'prefixes', label: t('routing.acceptPrefixes') },
            ]}
          />
          <Input
            label={t('routing.maxPrefixes')}
            hint={t('routing.maxPrefixesHint')}
            inputMode="numeric"
            value={maxPfx}
            onChange={(e) => setMaxPfx(e.target.value)}
            error={maxBad ? t('routing.maxPrefixesBad') : undefined}
          />
        </div>
        {accept === 'prefixes' && (
          <Textarea
            label={t('routing.acceptList')}
            hint={t('routing.acceptListHint')}
            value={prefixes}
            onChange={(e) => setPrefixes(e.target.value)}
            rows={4}
            error={
              parsed.error
                ? t(
                    parsed.error.reason === 'length'
                      ? 'routing.prefixLength'
                      : 'routing.prefixFormat',
                    {
                      line: parsed.error.line,
                    },
                  )
                : parsed.list.length === 0
                  ? t('routing.acceptListEmpty')
                  : undefined
            }
          />
        )}
        <fieldset className="gc-fieldset">
          <legend className="gc-field__label">{t('routing.preference')}</legend>
          <p className="gc-note">{t('routing.preferenceHint')}</p>
          <div className="gc-form__row">
            <Input
              label={t('routing.localPref')}
              hint={t('routing.localPrefHint')}
              inputMode="numeric"
              value={localPref}
              onChange={(e) => setLocalPref(e.target.value)}
              placeholder="100"
              error={lpBad ? t('routing.u32') : undefined}
            />
            <Input
              label={t('routing.prepend')}
              hint={t('routing.prependHint')}
              inputMode="numeric"
              value={prepend}
              onChange={(e) => setPrepend(e.target.value)}
              placeholder="0"
              error={prependBad ? t('routing.prependRange') : undefined}
            />
            <Input
              label="MED"
              hint={t('routing.medHint')}
              inputMode="numeric"
              value={med}
              onChange={(e) => setMed(e.target.value)}
              error={medBad ? t('routing.u32') : undefined}
            />
          </div>
        </fieldset>
        <Checkbox
          label={t('routing.bfd')}
          hint={t('routing.bfdHint')}
          checked={bfd}
          onChange={(e) => setBfd(e.target.checked)}
        />
        <p className="gc-note">{t('routing.natNote')}</p>
      </div>
    </Dialog>
  )
}

function OSPFCard({
  net,
  problems,
}: {
  net: Network
  problems: Parameters<typeof problemsUnder>[0]
}) {
  const canEdit = useCanEdit()
  const [adding, setAdding] = useState(false)
  const del = useSave()
  const ospf = net.routing?.ospf
  const base = ptr('network', 'routing', 'ospf')
  const areas = (ospf?.areas ?? []).map((a, index) => ({ a, index }))
  const cols: Column<(typeof areas)[number]>[] = [
    { id: 'id', header: t('routing.area'), accessor: (r) => r.a.id },
    {
      id: 'ifs',
      header: t('routing.interfaces'),
      accessor: (r) => r.a.interfaces.join(', '),
    },
    {
      id: 'passive',
      header: t('routing.passive'),
      accessor: (r) => (r.a.passive ?? []).join(', '),
    },
    {
      id: 'bfd',
      header: 'BFD',
      accessor: (r) => (r.a.bfd ? 'on' : ''),
      cell: (r) => (r.a.bfd ? <Badge tone="info">BFD</Badge> : '—'),
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => <RowProblems problems={problemsUnder(problems, `${base}/areas/${r.index}`)} />,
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
            aria-label={t('network.deleteNamed', { name: r.a.id })}
            onClick={() =>
              del.save(
                areas.length === 1
                  ? [{ op: 'remove', path: base }]
                  : [
                      { op: 'test', path: `${base}/areas/${r.index}/id`, value: r.a.id },
                      { op: 'remove', path: `${base}/areas/${r.index}` },
                    ],
              )
            }
          >
            {t('common.delete')}
          </Button>
        ),
    },
  ]
  return (
    <Card
      title="OSPF"
      subtitle={t('routing.ospfSub')}
      actions={
        canEdit && (
          <Button size="sm" onClick={() => setAdding(true)}>
            {t('routing.addArea')}
          </Button>
        )
      }
    >
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      {ospf ? (
        <DataTable
          columns={cols}
          rows={areas}
          rowKey={(r) => String(r.index)}
          caption={t('routing.areas')}
        />
      ) : (
        <p className="gc-note">{t('routing.ospfOff')}</p>
      )}
      {adding && (
        <AreaDialog
          ospf={ospf}
          hasRouting={!!net.routing}
          interfaces={l3Interfaces(net)}
          onClose={() => setAdding(false)}
        />
      )}
    </Card>
  )
}

function AreaDialog({
  ospf,
  hasRouting,
  interfaces,
  onClose,
}: {
  ospf?: { router_id?: string; areas?: OSPFArea[] }
  hasRouting: boolean
  interfaces: string[]
  onClose: () => void
}) {
  const [id, setId] = useState(ospf?.areas?.length ? '' : '0')
  const [ifs, setIfs] = useState<string[]>([])
  const [passive, setPassive] = useState<string[]>([])
  const [bfd, setBfd] = useState(false)
  const { save, busy, error } = useSave(onClose)
  const idBad = id !== '' && !/^\d+$/.test(id) && !IPV4.test(id)
  const dup = (ospf?.areas ?? []).some((a) => a.id === id)

  const submit = () => {
    const area: OSPFArea = compact({
      id,
      interfaces: ifs,
      passive: passive.filter((p) => ifs.includes(p)),
      bfd: bfd || undefined,
    })
    const path = ptr('network', 'routing', 'ospf')
    save([
      ospf
        ? { op: 'add', path: `${path}/areas/-`, value: area }
        : hasRouting
          ? { op: 'add', path, value: { areas: [area] } }
          : { op: 'add', path: ptr('network', 'routing'), value: { ospf: { areas: [area] } } },
    ])
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={t('routing.addArea')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={submit}
            disabled={busy || id === '' || idBad || dup || ifs.length === 0}
          >
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <Input
          label={t('routing.area')}
          hint={t('routing.areaHint')}
          value={id}
          onChange={(e) => setId(e.target.value)}
          error={
            idBad ? t('routing.areaBad') : dup ? t('network.duplicate', { name: id }) : undefined
          }
        />
        <CheckList
          label={t('routing.interfaces')}
          options={interfaces.map((v) => ({ value: v }))}
          value={ifs}
          onChange={setIfs}
        />
        {ifs.length > 0 && (
          <CheckList
            label={t('routing.passive')}
            hint={t('routing.passiveHint')}
            options={ifs.map((v) => ({ value: v }))}
            value={passive}
            onChange={setPassive}
          />
        )}
        <Checkbox
          label={t('routing.bfd')}
          hint={t('routing.ospfBfdHint')}
          checked={bfd}
          onChange={(e) => setBfd(e.target.checked)}
        />
      </div>
    </Dialog>
  )
}
