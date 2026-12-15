import { useState } from 'react'
import { compact, ptr, splitList } from '../../api/appconfig'
import { newID } from '../../api/policy'
import type { Policy, WANRule } from '../../api/policy'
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
import { problemsUnder, RowProblems, useCanEdit, useSave } from '../network/shared'
import { usePolicy } from './common'

type Fallback = NonNullable<WANRule['fallback']>

/** "lan-hosts → any; https; users alice" */
function matches(r: WANRule): string {
  const parts: string[] = []
  if (r.src?.length || r.dst?.length)
    parts.push(`${(r.src ?? []).join(', ') || 'any'} → ${(r.dst ?? []).join(', ') || 'any'}`)
  if (r.services?.length) parts.push(r.services.join(', '))
  if (r.users?.length) parts.push(`${t('wanRoutes.users')}: ${r.users.join(', ')}`)
  return parts.join('; ') || t('wanRoutes.any')
}

/** Policy › Policy routes: connections by a chosen link (policy.wan_rules; ADR-0073 §3). */
export function WanRoutes() {
  const ctx = usePolicy()
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<{ index: number; r: WANRule } | 'new' | null>(null)
  const del = useSave()
  if (!ctx) return null
  const { policy, config, problems } = ctx
  const links = (config.network?.multi_wan?.links ?? []).map((l) => l.name)
  const list = policy.wan_rules ?? []
  const rows = list.map((r, index) => ({ index, r }))
  type Row = (typeof rows)[number]

  const columns: Column<Row>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (x) => x.r.name,
      cell: (x) => (
        <span className="gc-toolbar" style={{ marginBottom: 0 }}>
          <span>{x.r.name}</span>
          {!x.r.enabled && <Badge tone="neutral">{t('wanRoutes.disabled')}</Badge>}
          <RowProblems problems={problemsUnder(problems, ptr('policy', 'wan_rules', x.index))} />
        </span>
      ),
    },
    { id: 'match', header: t('wanRoutes.match'), accessor: (x) => matches(x.r) },
    {
      id: 'link',
      header: t('wanRoutes.link'),
      accessor: (x) => x.r.link,
      cell: (x) => <span className="mono">{x.r.link}</span>,
    },
    {
      id: 'fallback',
      header: t('wanRoutes.fallback'),
      accessor: (x) => t(`wanRoutes.fallback.${x.r.fallback ?? 'other_links'}`),
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (x) =>
        canEdit && (
          <span className="gc-toolbar" style={{ marginBottom: 0 }}>
            <Button
              size="sm"
              onClick={() => setEditing(x)}
              aria-label={t('network.editNamed', { name: x.r.name })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              aria-label={t('network.deleteNamed', { name: x.r.name })}
              onClick={() =>
                del.save([
                  { op: 'test', path: ptr('policy', 'wan_rules', x.index, 'id'), value: x.r.id },
                  { op: 'remove', path: ptr('policy', 'wan_rules', x.index) },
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
    <div className="gc-stack">
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      {links.length === 0 && <Alert tone="info">{t('wanRoutes.noLinks')}</Alert>}
      <Card
        title={t('wanRoutes.title')}
        subtitle={t('wanRoutes.subtitle')}
        actions={
          canEdit &&
          links.length > 0 && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('wanRoutes.add')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(x) => x.r.id}
          caption={t('wanRoutes.title')}
          emptyMessage={t('wanRoutes.none')}
        />
        <p className="gc-muted">{t('wanRoutes.note')}</p>
      </Card>
      {editing && (
        <RouteDialog
          policy={policy}
          links={links}
          current={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
        />
      )}
    </div>
  )
}

function RouteDialog({
  policy,
  links,
  current,
  onClose,
}: {
  policy: Policy
  links: string[]
  current: { index: number; r: WANRule } | null
  onClose: () => void
}) {
  const r = current?.r
  const [name, setName] = useState(r?.name ?? '')
  const [enabled, setEnabled] = useState(r?.enabled ?? true)
  const [src, setSrc] = useState<string[]>(r?.src ?? [])
  const [dst, setDst] = useState<string[]>(r?.dst ?? [])
  const [services, setServices] = useState<string[]>(r?.services ?? [])
  const [users, setUsers] = useState((r?.users ?? []).join(', '))
  const [link, setLink] = useState(r?.link && links.includes(r.link) ? r.link : (links[0] ?? ''))
  const [fallback, setFallback] = useState<Fallback>(r?.fallback ?? 'other_links')
  const [description, setDescription] = useState(r?.description ?? '')
  const { save, busy, error } = useSave(onClose)
  const addresses = (policy.address_objects ?? []).map((o) => ({ value: o.name }))
  const ok = name.trim() !== '' && name.length <= 128 && link !== ''

  const submit = () => {
    const userList = splitList(users)
    const obj: WANRule = compact({
      id: r?.id ?? newID(),
      name: name.trim(),
      enabled,
      src: src.length ? src : undefined,
      dst: dst.length ? dst : undefined,
      services: services.length ? services : undefined,
      users: userList.length ? userList : undefined,
      link,
      fallback: fallback === 'other_links' ? undefined : fallback,
      description: description.trim() || undefined,
    })
    save(
      current
        ? [
            {
              op: 'test',
              path: ptr('policy', 'wan_rules', current.index, 'id'),
              value: current.r.id,
            },
            { op: 'replace', path: ptr('policy', 'wan_rules', current.index), value: obj },
          ]
        : [
            policy.wan_rules
              ? { op: 'add', path: '/policy/wan_rules/-', value: obj }
              : { op: 'add', path: '/policy/wan_rules', value: [obj] },
          ],
    )
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={current ? t('network.editNamed', { name: current.r.name }) : t('wanRoutes.add')}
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
        <Input label={t('network.name')} value={name} onChange={(e) => setName(e.target.value)} />
        <Checkbox
          label={t('policy.enabled')}
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
        <CheckList label={t('wanRoutes.src')} options={addresses} value={src} onChange={setSrc} />
        <CheckList label={t('wanRoutes.dst')} options={addresses} value={dst} onChange={setDst} />
        <CheckList
          label={t('wanRoutes.services')}
          options={(policy.service_objects ?? []).map((o) => ({ value: o.name }))}
          value={services}
          onChange={setServices}
        />
        <Input
          label={t('wanRoutes.users')}
          hint={t('wanRoutes.usersHint')}
          value={users}
          onChange={(e) => setUsers(e.target.value)}
        />
        <div className="gc-form__row">
          <Select
            label={t('wanRoutes.link')}
            value={link}
            onChange={(e) => setLink(e.target.value)}
            options={links.map((l) => ({ value: l, label: l }))}
          />
          <Select
            label={t('wanRoutes.fallback')}
            value={fallback}
            onChange={(e) => setFallback(e.target.value as Fallback)}
            options={(['other_links', 'none'] as const).map((f) => ({
              value: f,
              label: t(`wanRoutes.fallback.${f}`),
            }))}
          />
        </div>
        <Input
          label={t('network.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
        />
      </div>
    </Dialog>
  )
}
