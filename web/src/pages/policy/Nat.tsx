import { useState } from 'react'
import { compact, ptr } from '../../api/appconfig'
import type { PatchOp } from '../../api/appconfig'
import { newID } from '../../api/policy'
import type { NATRule, NATType, Policy } from '../../api/policy'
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
import { dataInterfaces, usePolicy } from './common'
import { cgnatBlock, prefixBits } from './cgnat'
import { CgnatLookup } from './CgnatLookup'

interface Row {
  index: number
  rule: NATRule
}

const TYPES: Array<{ value: NATType; label: string }> = [
  { value: 'snat', label: t('nat.snat') },
  { value: 'dnat', label: t('nat.dnat') },
  { value: 'static', label: t('nat.static') },
  { value: 'nat64', label: t('nat.nat64') },
  { value: 'cgnat', label: t('nat.cgnat') },
]

function translateSummary(r: NATRule): string {
  const tr = r.translate
  if (tr.interface) return t('nat.masquerade', { iface: tr.interface })
  const target = tr.address ?? tr.pool ?? ''
  return tr.port ? `${target}:${tr.port}` : target
}

export function Nat() {
  const data = usePolicy()
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<Row | 'new' | null>(null)
  const ops = useSave()
  if (!data) return null
  const { policy, config, problems } = data
  const rows: Row[] = (policy.nat_rules ?? []).map((rule, index) => ({ index, rule }))
  const last = rows.length - 1
  const guard = (r: Row): PatchOp => ({
    op: 'test',
    path: ptr('policy', 'nat_rules', r.index, 'id'),
    value: r.rule.id,
  })

  const columns: Column<Row>[] = [
    { id: 'pos', header: '#', accessor: (r) => r.index + 1, numeric: true, width: 48 },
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
        </span>
      ),
    },
    {
      id: 'type',
      header: t('network.kind'),
      accessor: (r) => r.rule.type,
      cell: (r) => <Badge tone="info">{r.rule.type}</Badge>,
    },
    {
      id: 'zones',
      header: t('policy.fromTo'),
      accessor: () => '',
      cell: (r) => (
        <span className="mono">
          {r.rule.match.from_zone ?? 'any'} → {r.rule.match.to_zone ?? 'any'}
        </span>
      ),
    },
    {
      id: 'match',
      header: t('nat.match'),
      accessor: () => '',
      cell: (r) => (
        <span className="mono">
          {[r.rule.match.src, r.rule.match.dst, r.rule.match.service].filter(Boolean).join(' / ') ||
            t('policy.any')}
        </span>
      ),
    },
    {
      id: 'tr',
      header: t('nat.translate'),
      accessor: (r) => translateSummary(r.rule),
      cell: (r) => <span className="mono">{translateSummary(r.rule)}</span>,
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems problems={problemsUnder(problems, ptr('policy', 'nat_rules', r.index))} />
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
              disabled={r.index === 0 || ops.busy}
              onClick={() =>
                ops.save([
                  guard(r),
                  {
                    op: 'move',
                    from: ptr('policy', 'nat_rules', r.index),
                    path: ptr('policy', 'nat_rules', r.index - 1),
                  },
                ])
              }
              aria-label={t('policy.moveUp', { name: r.rule.name })}
            >
              ↑
            </Button>
            <Button
              size="sm"
              variant="ghost"
              disabled={r.index === last || ops.busy}
              onClick={() =>
                ops.save([
                  guard(r),
                  {
                    op: 'move',
                    from: ptr('policy', 'nat_rules', r.index),
                    path: ptr('policy', 'nat_rules', r.index + 1),
                  },
                ])
              }
              aria-label={t('policy.moveDown', { name: r.rule.name })}
            >
              ↓
            </Button>
            <Button
              size="sm"
              onClick={() => setEditing(r)}
              aria-label={t('network.editNamed', { name: r.rule.name })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              onClick={() =>
                ops.save([guard(r), { op: 'remove', path: ptr('policy', 'nat_rules', r.index) }])
              }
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
        title={t('policy.nat')}
        subtitle={t('nat.subtitle')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('nat.add')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.rule.id}
          caption={t('policy.nat')}
          emptyMessage={t('nat.none')}
        />
      </Card>
      {(policy.nat_rules ?? []).some((n) => n.type === 'cgnat') && <CgnatLookup />}
      {editing && (
        <NatDialog
          policy={policy}
          interfaces={dataInterfaces(config)}
          row={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

function NatDialog({
  policy,
  interfaces,
  row,
  onClose,
}: {
  policy: Policy
  interfaces: string[]
  row: Row | null
  onClose: () => void
}) {
  const r = row?.rule
  const [name, setName] = useState(r?.name ?? '')
  const [enabled, setEnabled] = useState(r?.enabled ?? true)
  const [type, setType] = useState<NATType>(r?.type ?? 'snat')
  const [fromZone, setFromZone] = useState(r?.match.from_zone ?? '')
  const [toZone, setToZone] = useState(r?.match.to_zone ?? '')
  const [src, setSrc] = useState(r?.match.src ?? '')
  const [dst, setDst] = useState(r?.match.dst ?? '')
  const [service, setService] = useState(r?.match.service ?? '')
  const [mode, setMode] = useState<'interface' | 'address' | 'pool'>(
    r?.translate.interface ? 'interface' : r?.translate.pool ? 'pool' : r ? 'address' : 'interface',
  )
  const [iface, setIface] = useState(r?.translate.interface ?? interfaces[0] ?? '')
  const [address, setAddress] = useState(r?.translate.address ?? '')
  const [pool, setPool] = useState(r?.translate.pool ?? '')
  const [port, setPort] = useState(r?.translate.port ? String(r.translate.port) : '')
  const [description, setDescription] = useState(r?.description ?? '')
  const [portsPer, setPortsPer] = useState(
    r?.cgnat?.ports_per_subscriber ? String(r.cgnat.ports_per_subscriber) : '',
  )
  const [sessions, setSessions] = useState(
    r?.cgnat?.session_limit ? String(r.cgnat.session_limit) : '',
  )
  const { save, busy, error } = useSave(onClose)
  const cgnat = type === 'cgnat'
  // NAT64 translates its whole client zone: no source or service, and the destination is the
  // NAT64 prefix (one IPv6 prefix object; empty: the well-known 64:ff9b::/96).
  const nat64 = type === 'nat64'

  const zoneOpts = [
    { value: '', label: t('policy.any') },
    ...policy.zones.map((z) => ({ value: z.name, label: z.name })),
  ]
  const addrOpts = [
    { value: '', label: t('policy.any') },
    ...(policy.address_objects ?? []).map((o) => ({ value: o.name, label: o.name })),
  ]
  const svcOpts = [
    { value: '', label: t('policy.any') },
    ...(policy.service_objects ?? []).map((o) => ({ value: o.name, label: o.name })),
  ]
  // A CGNAT rule's subscribers and pool are prefix objects of one IPv4 prefix each.
  const onePrefix = (name: string) => {
    const o = (policy.address_objects ?? []).find((x) => x.name === name)
    return o?.type === 'prefix' && o.values?.length === 1 ? prefixBits(o.values[0]) : undefined
  }
  const prefixOpts = (policy.address_objects ?? [])
    .filter((o) => onePrefix(o.name) !== undefined)
    .map((o) => ({ value: o.name, label: o.name }))
  const v6PrefixOpts = (policy.address_objects ?? [])
    .filter((o) => o.type === 'prefix' && o.values?.length === 1 && o.values[0].includes(':'))
    .map((o) => ({ value: o.name, label: o.name }))
  const poolOpts = cgnat
    ? prefixOpts
    : (policy.address_objects ?? [])
        .filter((o) => o.type === 'prefix' || o.type === 'range')
        .map((o) => ({ value: o.name, label: o.name }))
  const inBits = onePrefix(src)
  const outBits = onePrefix(pool)
  const block =
    cgnat && inBits !== undefined && outBits !== undefined ? cgnatBlock(inBits, outBits) : undefined
  const portsPerNum = portsPer === '' ? undefined : Number(portsPer)
  const portsPerBad =
    cgnat && portsPerNum !== undefined && block?.ok === true && portsPerNum !== block.ports
  const sessionsNum = sessions === '' ? undefined : Number(sessions)
  const sessionsBad =
    cgnat &&
    sessionsNum !== undefined &&
    (!Number.isInteger(sessionsNum) || sessionsNum < 1 || sessionsNum > 1000)
  const portNum = port === '' ? undefined : Number(port)
  const portBad =
    portNum !== undefined && (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535)
  const effMode = type === 'snat' ? mode : type === 'nat64' || cgnat ? 'pool' : 'address'
  const targetOk =
    effMode === 'interface' ? !!iface : effMode === 'pool' ? !!pool : address.trim() !== ''
  const cgnatOk =
    !cgnat ||
    (!!fromZone && !!toZone && !!src && block?.ok === true && !portsPerBad && !sessionsBad)
  const ok = name.trim() !== '' && targetOk && !portBad && cgnatOk

  const submit = () => {
    const rule: NATRule = compact({
      id: r?.id ?? newID(),
      name: name.trim(),
      enabled,
      type,
      match: compact({
        from_zone: fromZone || undefined,
        to_zone: toZone || undefined,
        src: nat64 ? undefined : src || undefined,
        dst: cgnat ? undefined : dst || undefined,
        service: cgnat || nat64 ? undefined : service || undefined,
      }),
      translate: compact({
        interface: effMode === 'interface' ? iface : undefined,
        pool: effMode === 'pool' ? pool : undefined,
        address: effMode === 'address' ? address.trim() : undefined,
        port: type === 'dnat' ? portNum : undefined,
        port_range: cgnat ? undefined : r?.translate.port_range,
      }),
      cgnat:
        cgnat && (portsPerNum !== undefined || sessionsNum !== undefined)
          ? compact({ ports_per_subscriber: portsPerNum, session_limit: sessionsNum })
          : undefined,
      description: description.trim() || undefined,
    })
    rule.enabled = enabled
    if (row) {
      save([
        { op: 'test', path: ptr('policy', 'nat_rules', row.index, 'id'), value: row.rule.id },
        { op: 'replace', path: ptr('policy', 'nat_rules', row.index), value: rule },
      ])
    } else {
      save([
        policy.nat_rules
          ? { op: 'add', path: '/policy/nat_rules/-', value: rule }
          : { op: 'add', path: '/policy/nat_rules', value: [rule] },
      ])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.rule.name }) : t('nat.add')}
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
        <div className="gc-form__row">
          <Input
            label={t('network.name')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={128}
          />
          <Select
            label={t('network.kind')}
            value={type}
            onChange={(e) => setType(e.target.value as NATType)}
            options={TYPES}
          />
        </div>
        <Checkbox
          label={t('policy.enabled')}
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
        <div className="gc-form__row">
          <Select
            label={t('policy.fromZones')}
            value={fromZone}
            onChange={(e) => setFromZone(e.target.value)}
            options={zoneOpts}
          />
          <Select
            label={t('policy.toZones')}
            value={toZone}
            onChange={(e) => setToZone(e.target.value)}
            options={zoneOpts}
          />
        </div>
        {cgnat && <p className="gc-note">{t('nat.cgnatHint')}</p>}
        {nat64 && <p className="gc-note">{t('nat.nat64Hint')}</p>}
        {nat64 && (
          <Select
            label={t('nat.nat64Prefix')}
            value={dst}
            onChange={(e) => setDst(e.target.value)}
            options={[{ value: '', label: t('nat.nat64WellKnown') }, ...v6PrefixOpts]}
          />
        )}
        <div className="gc-form__row" hidden={nat64}>
          <Select
            label={
              type === 'static'
                ? t('nat.insideHost')
                : cgnat
                  ? t('nat.subscribers')
                  : t('policy.source')
            }
            value={src}
            onChange={(e) => setSrc(e.target.value)}
            options={cgnat ? [{ value: '', label: '—' }, ...prefixOpts] : addrOpts}
          />
          {!cgnat && (
            <>
              <Select
                label={
                  type === 'dnat' || type === 'static'
                    ? t('nat.publicAddress')
                    : t('policy.destination')
                }
                value={dst}
                onChange={(e) => setDst(e.target.value)}
                options={addrOpts}
              />
              <Select
                label={type === 'dnat' ? t('nat.publicService') : t('policy.services')}
                value={service}
                onChange={(e) => setService(e.target.value)}
                options={svcOpts}
              />
            </>
          )}
        </div>
        {type === 'static' && <p className="gc-note">{t('nat.staticHint')}</p>}
        {type === 'snat' && (
          <Select
            label={t('nat.translateTo')}
            value={mode}
            onChange={(e) => setMode(e.target.value as typeof mode)}
            options={[
              { value: 'interface', label: t('nat.modeInterface') },
              { value: 'address', label: t('nat.modeAddress') },
              { value: 'pool', label: t('nat.modePool') },
            ]}
          />
        )}
        {effMode === 'interface' && (
          <Select
            label={t('routes.interface')}
            value={iface}
            onChange={(e) => setIface(e.target.value)}
            options={interfaces.map((i) => ({ value: i, label: i }))}
          />
        )}
        {effMode === 'pool' && (
          <Select
            label={cgnat ? t('nat.cgnatPool') : t('nat.pool')}
            value={pool}
            onChange={(e) => setPool(e.target.value)}
            options={[{ value: '', label: '—' }, ...poolOpts]}
          />
        )}
        {cgnat && block && (
          <p className="gc-note" role="status">
            {block.ok === true
              ? t('nat.cgnatBlock', { ratio: block.ratio, ports: block.ports })
              : t('nat.cgnatBlockBad', {
                  reason: t(
                    block.reason === 'pool_too_big'
                      ? 'nat.cgnatPoolTooBig'
                      : 'nat.cgnatRatioTooHigh',
                  ),
                })}
          </p>
        )}
        {cgnat && (
          <div className="gc-form__row">
            <Input
              label={t('nat.cgnatPortsPer')}
              inputMode="numeric"
              value={portsPer}
              onChange={(e) => setPortsPer(e.target.value)}
              error={
                portsPerBad && block?.ok
                  ? t('nat.cgnatPortsBad', { ports: block.ports })
                  : undefined
              }
            />
            <Input
              label={t('nat.cgnatSessions')}
              inputMode="numeric"
              value={sessions}
              onChange={(e) => setSessions(e.target.value)}
              hint={t('nat.cgnatSessionsHint')}
              error={sessionsBad ? t('nat.cgnatSessionsBad') : undefined}
            />
          </div>
        )}
        {effMode === 'address' && (
          <div className="gc-form__row">
            <Input
              label={
                type === 'dnat' || (type === 'static' && !src)
                  ? t('nat.internalAddress')
                  : type === 'static'
                    ? t('nat.publicAddress')
                    : t('nat.address')
              }
              value={address}
              onChange={(e) => setAddress(e.target.value)}
            />
            {type === 'dnat' && (
              <Input
                label={t('nat.internalPort')}
                inputMode="numeric"
                value={port}
                onChange={(e) => setPort(e.target.value)}
                error={portBad ? t('nat.portBad') : undefined}
              />
            )}
          </div>
        )}
        <Input
          label={t('network.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          maxLength={256}
        />
      </div>
    </Dialog>
  )
}
