import { useState } from 'react'
import { compact, ptr, splitList } from '../../api/appconfig'
import { useBandwidth, useURLCategories } from '../../api/hooks'
import type { BandwidthClass } from '../../api/types'
import { useAuth } from '../../auth/AuthProvider'
import { CustomApps } from './CustomApps'
import type {
  AddressObject,
  AddressType,
  AppObject,
  BandwidthProfile,
  Policy,
  Protocol,
  Schedule,
  ServiceObject,
  Weekday,
} from '../../api/policy'
import {
  Alert,
  Button,
  Card,
  CheckList,
  DataTable,
  Dialog,
  Input,
  Select,
  Tabs,
  Textarea,
} from '../../design/components'
import type { Column } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { ThreatFeeds } from './ThreatFeeds'
import { WebCategories } from './WebCategories'
import { problemsUnder, RowProblems, useCanEdit, useSave } from '../network/shared'
import { NAME_RE, usePolicy } from './common'

/** Rules (and NAT rules) referencing an object; deletion is refused while any exist. */
function references(policy: Policy, name: string, kind: 'address' | 'service' | 'app'): number {
  let n = 0
  for (const r of policy.rules) {
    const lists = kind === 'address' ? [r.src, r.dst] : kind === 'service' ? [r.services] : [r.apps]
    if (lists.some((l) => l?.includes(name))) n++
  }
  for (const r of policy.nat_rules ?? []) {
    const m = r.match
    if (kind === 'address' && (m.src === name || m.dst === name || r.translate.pool === name)) n++
    if (kind === 'service' && m.service === name) n++
  }
  if (kind === 'app') return n
  const groups = kind === 'address' ? policy.address_objects : policy.service_objects
  for (const g of groups ?? []) if (g.members?.includes(name)) n++
  return n
}

export function Objects() {
  const data = usePolicy()
  if (!data) return null
  return (
    <Tabs
      items={[
        {
          id: 'addr',
          label: t('policy.addressObjects'),
          content: (
            <AddressObjects
              policy={data.policy}
              problems={data.problems}
              feeds={(data.config.security?.feeds ?? [])
                .filter((f) => f.type === 'ip')
                .map((f) => f.name)}
            />
          ),
        },
        {
          id: 'feeds',
          label: t('policy.threatFeeds'),
          content: (
            <ThreatFeeds
              config={data.config}
              problems={data.problems}
              usedBy={(feed) =>
                feed.type === 'domain'
                  ? (data.policy.app_objects ?? [])
                      .filter((o) => o.web_categories?.includes(`feed-${feed.name}`))
                      .map((o) => o.name)
                  : (data.policy.address_objects ?? [])
                      .filter((o) => o.type === 'feed' && o.values?.includes(feed.name))
                      .map((o) => o.name)
              }
            />
          ),
        },
        {
          id: 'svc',
          label: t('policy.serviceObjects'),
          content: <ServiceObjects policy={data.policy} problems={data.problems} />,
        },
        {
          id: 'app',
          label: t('policy.appObjects'),
          content: (
            <AppObjects
              policy={data.policy}
              problems={data.problems}
              domainFeeds={(data.config.security?.feeds ?? [])
                .filter((f) => f.type === 'domain' && !f.disabled)
                .map((f) => f.name)}
            />
          ),
        },
        {
          id: 'custom-apps',
          label: t('policy.customApps.title'),
          content: (
            <CustomApps config={data.config} policy={data.policy} problems={data.problems} />
          ),
        },
        {
          id: 'web',
          label: t('policy.webCategories'),
          content: <WebCategories policy={data.policy} config={data.config} />,
        },
        {
          id: 'sched',
          label: t('policy.schedules'),
          content: <ScheduleObjects policy={data.policy} problems={data.problems} />,
        },
        {
          id: 'bw',
          label: t('policy.bandwidthProfiles'),
          content: <BandwidthObjects policy={data.policy} problems={data.problems} />,
        },
      ]}
    />
  )
}

type Problems = NonNullable<ReturnType<typeof usePolicy>>['problems']

// ---------------------------------------------------------------------------------------------

const ADDRESS_TYPES: Array<{ value: AddressType; label: string }> = [
  { value: 'prefix', label: t('policy.addr.prefix') },
  { value: 'range', label: t('policy.addr.range') },
  { value: 'fqdn', label: t('policy.addr.fqdn') },
  { value: 'geo', label: t('policy.addr.geo') },
  { value: 'mac', label: t('policy.addr.mac') },
  { value: 'feed', label: t('policy.addr.feed') },
  { value: 'group', label: t('policy.addr.group') },
]

function AddressObjects({
  policy,
  problems,
  feeds,
}: {
  policy: Policy
  problems: Problems
  /** The IP feeds an object of type feed can name (security.feeds, ADR-0088). */
  feeds: string[]
}) {
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<{ index: number; obj: AddressObject } | 'new' | null>(null)
  const del = useSave()
  const list = policy.address_objects ?? []
  const rows = list.map((obj, index) => ({ index, obj }))
  const columns: Column<(typeof rows)[number]>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.obj.name,
      sortable: true,
      cell: (r) => <span className="mono">{r.obj.name}</span>,
    },
    { id: 'type', header: t('network.kind'), accessor: (r) => r.obj.type, sortable: true },
    {
      id: 'values',
      header: t('policy.values'),
      accessor: (r) => (r.obj.type === 'group' ? r.obj.members : r.obj.values)?.join(', ') ?? '',
      cell: (r) => (
        <span className="mono">
          {((r.obj.type === 'group' ? r.obj.members : r.obj.values) ?? []).join(', ')}
        </span>
      ),
    },
    {
      id: 'refs',
      header: t('policy.usedBy'),
      accessor: (r) => references(policy, r.obj.name, 'address'),
      numeric: true,
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems
          problems={problemsUnder(problems, ptr('policy', 'address_objects', r.index))}
        />
      ),
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) => {
        const refs = references(policy, r.obj.name, 'address')
        return (
          canEdit && (
            <span className="gc-toolbar" style={{ marginBottom: 0 }}>
              <Button
                size="sm"
                onClick={() => setEditing(r)}
                aria-label={t('network.editNamed', { name: r.obj.name })}
              >
                {t('network.edit')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                disabled={refs > 0}
                title={refs > 0 ? t('policy.inUse', { n: refs }) : undefined}
                aria-label={t('network.deleteNamed', { name: r.obj.name })}
                onClick={() =>
                  del.save([
                    {
                      op: 'test',
                      path: ptr('policy', 'address_objects', r.index, 'name'),
                      value: r.obj.name,
                    },
                    { op: 'remove', path: ptr('policy', 'address_objects', r.index) },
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
        title={t('policy.addressObjects')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('policy.addObject')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.obj.name}
          caption={t('policy.addressObjects')}
          emptyMessage={t('policy.noObjects')}
        />
      </Card>
      {editing && (
        <AddressDialog
          current={editing === 'new' ? null : editing}
          names={list.map((o) => o.name)}
          feeds={feeds}
          hasList={list.length > 0 || !!policy.address_objects}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

function AddressDialog({
  current,
  names,
  feeds,
  hasList,
  onClose,
}: {
  current: { index: number; obj: AddressObject } | null
  names: string[]
  feeds: string[]
  hasList: boolean
  onClose: () => void
}) {
  const o = current?.obj
  const [name, setName] = useState(o?.name ?? '')
  const [type, setType] = useState<AddressType>(o?.type ?? 'prefix')
  const [values, setValues] = useState((o?.values ?? []).join('\n'))
  const [members, setMembers] = useState<string[]>(o?.members ?? [])
  const [description, setDescription] = useState(o?.description ?? '')
  const { save, busy, error } = useSave(onClose)
  const dup = !current && names.includes(name)
  const ok =
    NAME_RE.test(name) &&
    !dup &&
    (type === 'group' ? members.length > 0 : splitList(values).length > 0)

  const submit = () => {
    const obj: AddressObject = compact({
      name,
      type,
      values: type === 'group' ? undefined : splitList(values),
      members: type === 'group' ? members : undefined,
      description: description.trim() || undefined,
    })
    if (current) {
      save([
        {
          op: 'test',
          path: ptr('policy', 'address_objects', current.index, 'name'),
          value: current.obj.name,
        },
        { op: 'replace', path: ptr('policy', 'address_objects', current.index), value: obj },
      ])
    } else {
      save([
        hasList
          ? { op: 'add', path: '/policy/address_objects/-', value: obj }
          : { op: 'add', path: '/policy/address_objects', value: [obj] },
      ])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? t('network.editNamed', { name: current.obj.name }) : t('policy.addObject')}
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
            disabled={!!current}
            error={
              !current && name && (!NAME_RE.test(name) || dup) ? t('policy.nameBad') : undefined
            }
          />
          <Select
            label={t('network.kind')}
            value={type}
            onChange={(e) => setType(e.target.value as AddressType)}
            options={ADDRESS_TYPES}
          />
        </div>
        {type === 'group' ? (
          <CheckList
            label={t('policy.members')}
            options={names.filter((n) => n !== name).map((n) => ({ value: n }))}
            value={members}
            onChange={setMembers}
          />
        ) : type === 'feed' ? (
          feeds.length === 0 ? (
            <Alert tone="info">{t('policy.addrHint.feedNone')}</Alert>
          ) : (
            <CheckList
              label={t('policy.addrHint.feed')}
              options={feeds.map((n) => ({ value: n }))}
              value={splitList(values)}
              onChange={(v) => setValues(v.join('\n'))}
            />
          )
        ) : (
          <Textarea
            label={t('policy.values')}
            hint={t(`policy.addrHint.${type}` as 'policy.addrHint.prefix')}
            value={values}
            onChange={(e) => setValues(e.target.value)}
            rows={4}
          />
        )}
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

// ---------------------------------------------------------------------------------------------

const PROTOCOLS: Array<{ value: Protocol; label: string }> = [
  'tcp',
  'udp',
  'sctp',
  'icmp',
  'icmp6',
  'any',
  'group',
].map((p) => ({ value: p as Protocol, label: p }))

function ServiceObjects({ policy, problems }: { policy: Policy; problems: Problems }) {
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<{ index: number; obj: ServiceObject } | 'new' | null>(null)
  const del = useSave()
  const list = policy.service_objects ?? []
  const rows = list.map((obj, index) => ({ index, obj }))
  const columns: Column<(typeof rows)[number]>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.obj.name,
      sortable: true,
      cell: (r) => <span className="mono">{r.obj.name}</span>,
    },
    { id: 'proto', header: t('policy.protocol'), accessor: (r) => r.obj.protocol, sortable: true },
    {
      id: 'ports',
      header: t('policy.ports'),
      accessor: (r) => r.obj.ports ?? '',
      cell: (r) => (
        <span className="mono">
          {r.obj.protocol === 'group'
            ? (r.obj.members ?? []).join(', ')
            : r.obj.ports || t('policy.any')}
        </span>
      ),
    },
    {
      id: 'refs',
      header: t('policy.usedBy'),
      accessor: (r) => references(policy, r.obj.name, 'service'),
      numeric: true,
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems
          problems={problemsUnder(problems, ptr('policy', 'service_objects', r.index))}
        />
      ),
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) => {
        const refs = references(policy, r.obj.name, 'service')
        return (
          canEdit && (
            <span className="gc-toolbar" style={{ marginBottom: 0 }}>
              <Button
                size="sm"
                onClick={() => setEditing(r)}
                aria-label={t('network.editNamed', { name: r.obj.name })}
              >
                {t('network.edit')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                disabled={refs > 0}
                title={refs > 0 ? t('policy.inUse', { n: refs }) : undefined}
                aria-label={t('network.deleteNamed', { name: r.obj.name })}
                onClick={() =>
                  del.save([
                    {
                      op: 'test',
                      path: ptr('policy', 'service_objects', r.index, 'name'),
                      value: r.obj.name,
                    },
                    { op: 'remove', path: ptr('policy', 'service_objects', r.index) },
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
        title={t('policy.serviceObjects')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('policy.addService')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.obj.name}
          caption={t('policy.serviceObjects')}
          emptyMessage={t('policy.noObjects')}
        />
      </Card>
      {editing && (
        <ServiceDialog
          current={editing === 'new' ? null : editing}
          names={list.map((o) => o.name)}
          hasList={!!policy.service_objects}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

function ServiceDialog({
  current,
  names,
  hasList,
  onClose,
}: {
  current: { index: number; obj: ServiceObject } | null
  names: string[]
  hasList: boolean
  onClose: () => void
}) {
  const o = current?.obj
  const [name, setName] = useState(o?.name ?? '')
  const [protocol, setProtocol] = useState<Protocol>(o?.protocol ?? 'tcp')
  const [ports, setPorts] = useState(o?.ports ?? '')
  const [sourcePorts, setSourcePorts] = useState(o?.source_ports ?? '')
  const [members, setMembers] = useState<string[]>(o?.members ?? [])
  const [description, setDescription] = useState(o?.description ?? '')
  const { save, busy, error } = useSave(onClose)
  const dup = !current && names.includes(name)
  const portsBad =
    ports !== '' && !/^\d{1,5}(-\d{1,5})?(,\d{1,5}(-\d{1,5})?)*$/.test(ports.replace(/\s/g, ''))
  const hasPorts = protocol === 'tcp' || protocol === 'udp' || protocol === 'sctp'
  const ok = NAME_RE.test(name) && !dup && !portsBad && (protocol !== 'group' || members.length > 0)

  const submit = () => {
    const obj: ServiceObject = compact({
      name,
      protocol,
      ports: hasPorts ? ports.replace(/\s/g, '') || undefined : undefined,
      source_ports: hasPorts ? sourcePorts.replace(/\s/g, '') || undefined : undefined,
      members: protocol === 'group' ? members : undefined,
      description: description.trim() || undefined,
    })
    if (current) {
      save([
        {
          op: 'test',
          path: ptr('policy', 'service_objects', current.index, 'name'),
          value: current.obj.name,
        },
        { op: 'replace', path: ptr('policy', 'service_objects', current.index), value: obj },
      ])
    } else {
      save([
        hasList
          ? { op: 'add', path: '/policy/service_objects/-', value: obj }
          : { op: 'add', path: '/policy/service_objects', value: [obj] },
      ])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? t('network.editNamed', { name: current.obj.name }) : t('policy.addService')}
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
            disabled={!!current}
            error={
              !current && name && (!NAME_RE.test(name) || dup) ? t('policy.nameBad') : undefined
            }
          />
          <Select
            label={t('policy.protocol')}
            value={protocol}
            onChange={(e) => setProtocol(e.target.value as Protocol)}
            options={PROTOCOLS}
          />
        </div>
        {protocol === 'group' && (
          <CheckList
            label={t('policy.members')}
            options={names.filter((n) => n !== name).map((n) => ({ value: n }))}
            value={members}
            onChange={setMembers}
          />
        )}
        {hasPorts && (
          <div className="gc-form__row">
            <Input
              label={t('policy.ports')}
              value={ports}
              onChange={(e) => setPorts(e.target.value)}
              placeholder="80,443,8000-8080"
              error={portsBad ? t('policy.portsBad') : undefined}
            />
            <Input
              label={t('policy.sourcePorts')}
              value={sourcePorts}
              onChange={(e) => setSourcePorts(e.target.value)}
            />
          </div>
        )}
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

// ---------------------------------------------------------------------------------------------

/** App objects: nDPI application names and categories that rules match (ADR-0034). */
function AppObjects({
  policy,
  problems,
  domainFeeds,
}: {
  policy: Policy
  problems: Problems
  /** Enabled domain feeds: offered as the web categories feed-<name> (ADR-0148). */
  domainFeeds: string[]
}) {
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<{ index: number; obj: AppObject } | 'new' | null>(null)
  const del = useSave()
  const list = policy.app_objects ?? []
  const rows = list.map((obj, index) => ({ index, obj }))
  const columns: Column<(typeof rows)[number]>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.obj.name,
      sortable: true,
      cell: (r) => <span className="mono">{r.obj.name}</span>,
    },
    {
      id: 'apps',
      header: t('policy.appNames'),
      accessor: (r) => (r.obj.apps ?? []).join(', '),
      cell: (r) => <span className="mono">{(r.obj.apps ?? []).join(', ')}</span>,
    },
    {
      id: 'cats',
      header: t('policy.appCategories'),
      accessor: (r) => (r.obj.categories ?? []).join(', '),
    },
    {
      id: 'web',
      header: t('policy.webCategories'),
      accessor: (r) => (r.obj.web_categories ?? []).join(', '),
      cell: (r) => <span className="mono">{(r.obj.web_categories ?? []).join(', ')}</span>,
    },
    {
      id: 'refs',
      header: t('policy.usedBy'),
      accessor: (r) => references(policy, r.obj.name, 'app'),
      numeric: true,
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems problems={problemsUnder(problems, ptr('policy', 'app_objects', r.index))} />
      ),
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) => {
        const refs = references(policy, r.obj.name, 'app')
        return (
          canEdit && (
            <span className="gc-toolbar" style={{ marginBottom: 0 }}>
              <Button
                size="sm"
                onClick={() => setEditing(r)}
                aria-label={t('network.editNamed', { name: r.obj.name })}
              >
                {t('network.edit')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                disabled={refs > 0}
                title={refs > 0 ? t('policy.inUse', { n: refs }) : undefined}
                aria-label={t('network.deleteNamed', { name: r.obj.name })}
                onClick={() =>
                  del.save([
                    {
                      op: 'test',
                      path: ptr('policy', 'app_objects', r.index, 'name'),
                      value: r.obj.name,
                    },
                    { op: 'remove', path: ptr('policy', 'app_objects', r.index) },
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
        title={t('policy.appObjects')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('policy.addApp')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.obj.name}
          caption={t('policy.appObjects')}
          emptyMessage={t('policy.noObjects')}
        />
      </Card>
      {editing && (
        <AppDialog
          current={editing === 'new' ? null : editing}
          names={list.map((o) => o.name)}
          hasList={!!policy.app_objects}
          domainFeeds={domainFeeds}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

function AppDialog({
  current,
  names,
  hasList,
  domainFeeds,
  onClose,
}: {
  current: { index: number; obj: AppObject } | null
  names: string[]
  hasList: boolean
  domainFeeds: string[]
  onClose: () => void
}) {
  const o = current?.obj
  const [name, setName] = useState(o?.name ?? '')
  const [apps, setApps] = useState((o?.apps ?? []).join(', '))
  const [cats, setCats] = useState((o?.categories ?? []).join(', '))
  const [web, setWeb] = useState<string[]>(o?.web_categories ?? [])
  const [description, setDescription] = useState(o?.description ?? '')
  const { save, busy, error } = useSave(onClose)
  const catalog = useURLCategories(useAuth().can('analytics:read')).data?.catalog ?? []
  const webOptions = [
    ...catalog.map((e) => ({
      value: e.name,
      label: (
        <>
          <span className="mono">{e.name}</span> — {e.description}
        </>
      ),
    })),
    ...domainFeeds.map((f) => ({
      value: `feed-${f}`,
      label: (
        <>
          <span className="mono">feed-{f}</span> — {t('policy.domainFeedOption', { name: f })}
        </>
      ),
    })),
    ...web
      .filter(
        (w) => !catalog.some((e) => e.name === w) && !domainFeeds.some((f) => `feed-${f}` === w),
      )
      .map((w) => ({ value: w })),
  ]
  const dup = !current && names.includes(name)
  const appList = splitList(apps)
  const catList = splitList(cats)
  const empty = appList.length === 0 && catList.length === 0 && web.length === 0
  const ok = NAME_RE.test(name) && !dup && !empty

  const submit = () => {
    const obj: AppObject = compact({
      name,
      apps: appList.length ? appList : undefined,
      categories: catList.length ? catList : undefined,
      web_categories: web.length ? [...web].sort() : undefined,
      description: description.trim() || undefined,
    })
    if (current) {
      save([
        {
          op: 'test',
          path: ptr('policy', 'app_objects', current.index, 'name'),
          value: current.obj.name,
        },
        { op: 'replace', path: ptr('policy', 'app_objects', current.index), value: obj },
      ])
    } else {
      save([
        hasList
          ? { op: 'add', path: '/policy/app_objects/-', value: obj }
          : { op: 'add', path: '/policy/app_objects', value: [obj] },
      ])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? t('network.editNamed', { name: current.obj.name }) : t('policy.addApp')}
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
        <Input
          label={t('policy.appNames')}
          value={apps}
          onChange={(e) => setApps(e.target.value)}
          placeholder="YouTube, NetFlix, TLS.Github"
          hint={t('policy.appNamesHint')}
          error={empty && (apps !== '' || cats !== '') ? t('policy.appNeedsOne') : undefined}
        />
        <Input
          label={t('policy.appCategories')}
          value={cats}
          onChange={(e) => setCats(e.target.value)}
          placeholder="Streaming"
          hint={t('policy.appCategoriesHint')}
        />
        <CheckList
          label={t('policy.webCategories')}
          options={webOptions}
          value={web}
          onChange={setWeb}
          hint={t('policy.webCategoriesHint')}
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

// ---------------------------------------------------------------------------------------------

const WEEKDAYS: Weekday[] = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']
const HHMM = /^([01][0-9]|2[0-3]):[0-5][0-9]$/

/** "Mon–Fri 09:00–17:00", or the one-off window. */
function describeSchedule(s: Schedule): string {
  if (s.recurring) {
    const days = s.recurring.days.map((d) => t(`policy.day.${d}`)).join(', ')
    return `${days} ${s.recurring.start}–${s.recurring.end}`
  }
  if (s.absolute) return `${s.absolute.start} – ${s.absolute.end}`
  return ''
}

function scheduleRefs(policy: Policy, name: string): number {
  return policy.rules.filter((r) => r.schedule === name).length
}

function ScheduleObjects({ policy, problems }: { policy: Policy; problems: Problems }) {
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<{ index: number; obj: Schedule } | 'new' | null>(null)
  const del = useSave()
  const list = policy.schedules ?? []
  const rows = list.map((obj, index) => ({ index, obj }))
  const columns: Column<(typeof rows)[number]>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.obj.name,
      sortable: true,
      cell: (r) => <span className="mono">{r.obj.name}</span>,
    },
    { id: 'when', header: t('policy.when'), accessor: (r) => describeSchedule(r.obj) },
    {
      id: 'refs',
      header: t('policy.usedBy'),
      accessor: (r) => scheduleRefs(policy, r.obj.name),
      numeric: true,
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems problems={problemsUnder(problems, ptr('policy', 'schedules', r.index))} />
      ),
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) => {
        const refs = scheduleRefs(policy, r.obj.name)
        return (
          canEdit && (
            <span className="gc-toolbar" style={{ marginBottom: 0 }}>
              <Button
                size="sm"
                onClick={() => setEditing(r)}
                aria-label={t('network.editNamed', { name: r.obj.name })}
              >
                {t('network.edit')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                disabled={refs > 0}
                title={refs > 0 ? t('policy.inUse', { n: refs }) : undefined}
                aria-label={t('network.deleteNamed', { name: r.obj.name })}
                onClick={() =>
                  del.save([
                    {
                      op: 'test',
                      path: ptr('policy', 'schedules', r.index, 'name'),
                      value: r.obj.name,
                    },
                    { op: 'remove', path: ptr('policy', 'schedules', r.index) },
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
        title={t('policy.schedules')}
        subtitle={t('policy.schedulesSub')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('policy.addSchedule')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.obj.name}
          caption={t('policy.schedules')}
          emptyMessage={t('policy.noObjects')}
        />
      </Card>
      {editing && (
        <ScheduleDialog
          current={editing === 'new' ? null : editing}
          names={list.map((o) => o.name)}
          hasList={!!policy.schedules}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

function ScheduleDialog({
  current,
  names,
  hasList,
  onClose,
}: {
  current: { index: number; obj: Schedule } | null
  names: string[]
  hasList: boolean
  onClose: () => void
}) {
  const o = current?.obj
  const [name, setName] = useState(o?.name ?? '')
  const [kind, setKind] = useState<'weekly' | 'once'>(o?.absolute ? 'once' : 'weekly')
  const [days, setDays] = useState<string[]>(
    o?.recurring?.days ?? ['mon', 'tue', 'wed', 'thu', 'fri'],
  )
  const [start, setStart] = useState(o?.recurring?.start ?? '09:00')
  const [end, setEnd] = useState(o?.recurring?.end ?? '17:00')
  const [from, setFrom] = useState(o?.absolute?.start ?? '')
  const [to, setTo] = useState(o?.absolute?.end ?? '')
  const [description, setDescription] = useState(o?.description ?? '')
  const { save, busy, error } = useSave(onClose)
  const dup = !current && names.includes(name)
  const fromDate = Date.parse(from)
  const toDate = Date.parse(to)
  const weeklyOk = days.length > 0 && HHMM.test(start) && HHMM.test(end)
  const onceOk = !Number.isNaN(fromDate) && !Number.isNaN(toDate) && toDate > fromDate
  const ok = NAME_RE.test(name) && !dup && (kind === 'weekly' ? weeklyOk : onceOk)

  const submit = () => {
    const obj: Schedule = compact({
      name,
      description: description.trim() || undefined,
      recurring:
        kind === 'weekly'
          ? { days: WEEKDAYS.filter((d) => days.includes(d)), start, end }
          : undefined,
      absolute:
        kind === 'once'
          ? { start: new Date(fromDate).toISOString(), end: new Date(toDate).toISOString() }
          : undefined,
    })
    if (current) {
      save([
        {
          op: 'test',
          path: ptr('policy', 'schedules', current.index, 'name'),
          value: current.obj.name,
        },
        { op: 'replace', path: ptr('policy', 'schedules', current.index), value: obj },
      ])
    } else {
      save([
        hasList
          ? { op: 'add', path: '/policy/schedules/-', value: obj }
          : { op: 'add', path: '/policy/schedules', value: [obj] },
      ])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? t('network.editNamed', { name: current.obj.name }) : t('policy.addSchedule')}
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
            disabled={!!current}
            error={
              !current && name && (!NAME_RE.test(name) || dup) ? t('policy.nameBad') : undefined
            }
          />
          <Select
            label={t('policy.scheduleKind')}
            value={kind}
            onChange={(e) => setKind(e.target.value as 'weekly' | 'once')}
            options={[
              { value: 'weekly', label: t('policy.scheduleWeekly') },
              { value: 'once', label: t('policy.scheduleOnce') },
            ]}
          />
        </div>
        {kind === 'weekly' ? (
          <>
            <CheckList
              label={t('policy.days')}
              options={WEEKDAYS.map((d) => ({ value: d, label: t(`policy.day.${d}`) }))}
              value={days}
              onChange={setDays}
            />
            <div className="gc-form__row">
              <Input
                label={t('policy.from')}
                value={start}
                onChange={(e) => setStart(e.target.value)}
                placeholder="09:00"
                error={start && !HHMM.test(start) ? t('policy.hhmm') : undefined}
              />
              <Input
                label={t('policy.until')}
                value={end}
                onChange={(e) => setEnd(e.target.value)}
                placeholder="17:00"
                hint={t('policy.untilHint')}
                error={end && !HHMM.test(end) ? t('policy.hhmm') : undefined}
              />
            </div>
          </>
        ) : (
          <div className="gc-form__row">
            <Input
              label={t('policy.from')}
              type="datetime-local"
              value={from.slice(0, 16)}
              onChange={(e) => setFrom(e.target.value)}
            />
            <Input
              label={t('policy.until')}
              type="datetime-local"
              value={to.slice(0, 16)}
              onChange={(e) => setTo(e.target.value)}
              error={from && to && !onceOk ? t('policy.untilAfter') : undefined}
            />
          </div>
        )}
        <p className="gc-note">{t('policy.scheduleNote')}</p>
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

// ---------------------------------------------------------------------------------------------
// Bandwidth profiles (ADR-0057).

function bandwidthRefs(policy: Policy, name: string): number {
  return policy.rules.filter((r) => r.bandwidth_profile === name).length
}

function kbps(v?: number): string {
  if (!v) return t('policy.unlimited')
  return v >= 1000 && v % 1000 === 0
    ? t('policy.mbps', { n: formatNumber(v / 1000) })
    : t('policy.kbps', { n: formatNumber(v) })
}

/** What the data plane dropped for a profile now: its classes summed (one per rule for per-rule
 *  profiles, one per DSCP value). */
function dropped(classes: BandwidthClass[], name: string): string {
  const mine = classes.filter((c) => !c.queue && c.name === name)
  if (mine.length === 0) return '–'
  const sum = (k: 0 | 1) => mine.reduce((n, c) => n + c.dropped_packets[k], 0)
  const budgets = mine.reduce((n, c) => n + c.budgets, 0)
  return t('policy.bandwidthDropped', {
    down: formatNumber(sum(1)),
    up: formatNumber(sum(0)),
    budgets: formatNumber(budgets),
  })
}

function BandwidthObjects({ policy, problems }: { policy: Policy; problems: Problems }) {
  const canEdit = useCanEdit()
  const live = useBandwidth(useAuth().can('analytics:read'))
  const [editing, setEditing] = useState<{ index: number; obj: BandwidthProfile } | 'new' | null>(
    null,
  )
  const del = useSave()
  const list = policy.bandwidth_profiles ?? []
  const rows = list.map((obj, index) => ({ index, obj }))
  const classes = live.data?.classes ?? []
  const columns: Column<(typeof rows)[number]>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.obj.name,
      sortable: true,
      cell: (r) => <span className="mono">{r.obj.name}</span>,
    },
    { id: 'down', header: t('policy.download'), accessor: (r) => kbps(r.obj.download_kbps) },
    { id: 'up', header: t('policy.upload'), accessor: (r) => kbps(r.obj.upload_kbps) },
    {
      id: 'per',
      header: t('policy.bandwidthPer'),
      accessor: (r) => t(`policy.per.${r.obj.per ?? 'rule'}`),
    },
    {
      id: 'refs',
      header: t('policy.usedBy'),
      accessor: (r) => bandwidthRefs(policy, r.obj.name),
      numeric: true,
    },
    ...(live.data
      ? [
          {
            id: 'now',
            header: t('policy.bandwidthNow'),
            accessor: (r: (typeof rows)[number]) => dropped(classes, r.obj.name),
          },
        ]
      : []),
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems
          problems={problemsUnder(problems, ptr('policy', 'bandwidth_profiles', r.index))}
        />
      ),
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) => {
        const refs = bandwidthRefs(policy, r.obj.name)
        return (
          canEdit && (
            <span className="gc-toolbar" style={{ marginBottom: 0 }}>
              <Button
                size="sm"
                onClick={() => setEditing(r)}
                aria-label={t('network.editNamed', { name: r.obj.name })}
              >
                {t('network.edit')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                disabled={refs > 0}
                title={refs > 0 ? t('policy.inUse', { n: refs }) : undefined}
                aria-label={t('network.deleteNamed', { name: r.obj.name })}
                onClick={() =>
                  del.save([
                    {
                      op: 'test',
                      path: ptr('policy', 'bandwidth_profiles', r.index, 'name'),
                      value: r.obj.name,
                    },
                    { op: 'remove', path: ptr('policy', 'bandwidth_profiles', r.index) },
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
      {live.data && !live.data.available && (
        <Alert tone="warning">{t('policy.bandwidthUnavailable')}</Alert>
      )}
      <Card
        title={t('policy.bandwidthProfiles')}
        subtitle={t('policy.bandwidthProfilesSub')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('policy.addBandwidthProfile')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.obj.name}
          caption={t('policy.bandwidthProfiles')}
          emptyMessage={t('policy.noObjects')}
        />
      </Card>
      {editing && (
        <BandwidthDialog
          current={editing === 'new' ? null : editing}
          names={list.map((o) => o.name)}
          hasList={!!policy.bandwidth_profiles}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

/** Rates are entered in Mbit/s (decimals allowed) and stored in kbit/s. */
function toKbps(v: string): number | null {
  if (v.trim() === '') return 0
  const n = Number(v)
  if (!Number.isFinite(n) || n < 0 || n > 400_000) return null
  return Math.round(n * 1000)
}

function BandwidthDialog({
  current,
  names,
  hasList,
  onClose,
}: {
  current: { index: number; obj: BandwidthProfile } | null
  names: string[]
  hasList: boolean
  onClose: () => void
}) {
  const o = current?.obj
  const mbps = (v?: number) => (v ? String(v / 1000) : '')
  const [name, setName] = useState(o?.name ?? '')
  const [down, setDown] = useState(mbps(o?.download_kbps))
  const [up, setUp] = useState(mbps(o?.upload_kbps))
  const [per, setPer] = useState<NonNullable<BandwidthProfile['per']>>(o?.per ?? 'rule')
  const [description, setDescription] = useState(o?.description ?? '')
  const { save, busy, error } = useSave(onClose)
  const dup = !current && names.includes(name)
  const d = toKbps(down)
  const u = toKbps(up)
  const ok = NAME_RE.test(name) && !dup && d !== null && u !== null && (d > 0 || u > 0)

  const submit = () => {
    const obj: BandwidthProfile = compact({
      name,
      description: description.trim() || undefined,
      download_kbps: d || undefined,
      upload_kbps: u || undefined,
      per: per === 'rule' ? undefined : per,
    })
    if (current) {
      save([
        {
          op: 'test',
          path: ptr('policy', 'bandwidth_profiles', current.index, 'name'),
          value: current.obj.name,
        },
        { op: 'replace', path: ptr('policy', 'bandwidth_profiles', current.index), value: obj },
      ])
    } else {
      save([
        hasList
          ? { op: 'add', path: '/policy/bandwidth_profiles/-', value: obj }
          : { op: 'add', path: '/policy/bandwidth_profiles', value: [obj] },
      ])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={
        current
          ? t('network.editNamed', { name: current.obj.name })
          : t('policy.addBandwidthProfile')
      }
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
        <div className="gc-form__row">
          <Input
            label={t('policy.downloadMbps')}
            inputMode="decimal"
            value={down}
            placeholder={t('policy.unlimited')}
            onChange={(e) => setDown(e.target.value)}
            error={d === null ? t('policy.rateBad') : undefined}
          />
          <Input
            label={t('policy.uploadMbps')}
            inputMode="decimal"
            value={up}
            placeholder={t('policy.unlimited')}
            onChange={(e) => setUp(e.target.value)}
            error={u === null ? t('policy.rateBad') : undefined}
          />
        </div>
        <Select
          label={t('policy.bandwidthPer')}
          value={per}
          onChange={(e) => setPer(e.target.value as NonNullable<BandwidthProfile['per']>)}
          options={[
            { value: 'rule', label: t('policy.per.rule') },
            { value: 'user', label: t('policy.per.user') },
            { value: 'client', label: t('policy.per.client') },
          ]}
          hint={t(`policy.perHint.${per}`)}
        />
        <p className="gc-note">{t('policy.bandwidthNote')}</p>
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
