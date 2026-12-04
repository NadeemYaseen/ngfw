import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../../api/client'
import { compact, ptr } from '../../api/appconfig'
import type { Network, PPPoE } from '../../api/appconfig'
import { secrets } from '../../api/endpoints'
import type { Problem } from '../../api/types'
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
import { errorMessage } from '../system/util'
import { problemsUnder, RowProblems, useSave } from './shared'

/** GET /api/v1/network/pppoe (ADR-0051). */
interface PPPoEStatus {
  interfaces: Array<{
    name: string
    source: string
    state: 'connected' | 'connecting' | 'disabled'
    error?: string
    session?: {
      session_id: number
      peer_mac: string
      ac_name?: string
      local: string
      peer: string
      dns?: string[]
      since: string
    }
  }>
}

interface Row {
  index: number
  pp: PPPoE
}

const NAME = /^[a-zA-Z][a-zA-Z0-9_-]{0,11}$/
/** What pppd's options can carry in a quoted word (appconfig net.pppoe_text). */
const pppText = (v: string) =>
  ![...v].some((c) => c === '"' || c === '\\' || c.charCodeAt(0) < 0x20 || c.charCodeAt(0) === 0x7f)

/**
 * Interfaces a PPPoE session can run over: data-plane interfaces, VLANs and bonds that are in no
 * bond or bridge. The source carries the session only; validation reports addresses on it.
 */
function pppoeSources(net: Network): string[] {
  const taken = new Set([
    ...(net.bonds ?? []).flatMap((b) => b.members),
    ...(net.bridges ?? []).flatMap((b) => b.members),
  ])
  return [
    ...(net.interfaces ?? []).filter((i) => !i.management),
    ...(net.vlans ?? []).filter((v) => !v.management),
    ...(net.bonds ?? []),
  ]
    .map((i) => i.name)
    .filter((n) => !taken.has(n))
}

/** The PPPoE WAN client: configuration and the live session (DP-13, ADR-0051). */
export function PPPoECard({
  net,
  problems,
  canEdit,
  existing,
}: {
  net: Network
  problems: Problem[]
  canEdit: boolean
  existing: string[]
}) {
  const [editing, setEditing] = useState<Row | 'new' | null>(null)
  const list = net.pppoe ?? []
  const rows: Row[] = list.map((pp, index) => ({ index, pp }))
  const live = useQuery({
    queryKey: ['network', 'pppoe'],
    queryFn: () => api<PPPoEStatus>('/api/v1/network/pppoe'),
    enabled: list.length > 0,
    refetchInterval: 5_000,
    retry: false,
  })
  const stateOf = (name: string) => live.data?.interfaces.find((i) => i.name === name)
  const del = useSave()
  const remove = (r: Row) =>
    del.save([
      { op: 'test', path: ptr('network', 'pppoe', r.index, 'name'), value: r.pp.name },
      { op: 'remove', path: ptr('network', 'pppoe', r.index) },
    ])

  const columns: Column<Row>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.pp.name,
      cell: (r) => <span className="mono">{r.pp.name}</span>,
    },
    { id: 'source', header: t('pppoe.source'), accessor: (r) => r.pp.source },
    { id: 'user', header: t('pppoe.username'), accessor: (r) => r.pp.username },
    {
      id: 'state',
      header: t('users.status'),
      accessor: (r) => stateOf(r.pp.name)?.state ?? '',
      cell: (r) => {
        const s = stateOf(r.pp.name)
        return (
          <span className="gc-toolbar" style={{ marginBottom: 0 }}>
            {r.pp.disabled || s?.state === 'disabled' ? (
              <Badge>{t('pppoe.disabled')}</Badge>
            ) : s?.state === 'connected' ? (
              <Badge tone="success">{t('pppoe.connected')}</Badge>
            ) : s ? (
              <Badge tone="warning">{t('pppoe.connecting')}</Badge>
            ) : (
              <Badge>{t('pppoe.unknown')}</Badge>
            )}
            <RowProblems problems={problemsUnder(problems, ptr('network', 'pppoe', r.index))} />
          </span>
        )
      },
    },
    {
      id: 'address',
      header: t('pppoe.address'),
      accessor: (r) => stateOf(r.pp.name)?.session?.local ?? '',
      cell: (r) => {
        const s = stateOf(r.pp.name)?.session
        return s ? (
          <span className="mono">
            {s.local} → {s.peer}
          </span>
        ) : (
          '—'
        )
      },
    },
    {
      id: 'dns',
      header: t('pppoe.dns'),
      accessor: (r) => (stateOf(r.pp.name)?.session?.dns ?? []).join(', '),
      cell: (r) => (
        <span className="mono">{(stateOf(r.pp.name)?.session?.dns ?? []).join(', ') || '—'}</span>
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
              onClick={() => setEditing(r)}
              aria-label={t('network.editNamed', { name: r.pp.name })}
            >
              {t('network.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              onClick={() => remove(r)}
              aria-label={t('network.deleteNamed', { name: r.pp.name })}
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]

  return (
    <Card
      title={t('pppoe.title')}
      subtitle={t('pppoe.subtitle')}
      actions={
        canEdit &&
        list.length === 0 && (
          <Button size="sm" onClick={() => setEditing('new')}>
            {t('pppoe.add')}
          </Button>
        )
      }
    >
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      {live.data?.interfaces
        .filter((i) => i.error)
        .map((i) => (
          <Alert key={i.name} tone="warning">
            {i.name}: {i.error}
          </Alert>
        ))}
      <DataTable
        columns={columns}
        rows={rows}
        rowKey={(r) => String(r.index)}
        caption={t('pppoe.title')}
        emptyMessage={t('pppoe.none')}
      />
      {editing && (
        <EditPPPoE
          row={editing === 'new' ? null : editing}
          sources={pppoeSources(net)}
          existing={existing}
          onClose={() => setEditing(null)}
        />
      )}
    </Card>
  )
}

function EditPPPoE({
  row,
  sources,
  existing,
  onClose,
}: {
  row: Row | null
  sources: string[]
  existing: string[]
  onClose: () => void
}) {
  const pp = row?.pp
  const [name, setName] = useState(pp?.name ?? 'pppoe0')
  const [source, setSource] = useState(pp?.source ?? sources[0] ?? '')
  const [username, setUsername] = useState(pp?.username ?? '')
  const [password, setPassword] = useState('')
  const [service, setService] = useState(pp?.service_name ?? '')
  const [ac, setAc] = useState(pp?.ac_name ?? '')
  const [mtu, setMtu] = useState(pp?.mtu ? String(pp.mtu) : '')
  const [noDefault, setNoDefault] = useState(pp?.no_default_route ?? false)
  const [disabled, setDisabled] = useState(pp?.disabled ?? false)
  const [description, setDescription] = useState(pp?.description ?? '')
  const [secretError, setSecretError] = useState<string | null>(null)
  const [storing, setStoring] = useState(false)
  const { save, busy, error } = useSave(onClose)

  const nameBad = !NAME.test(name)
  const dup = name !== pp?.name && existing.includes(name)
  const mtuNum = Number(mtu)
  const mtuBad = mtu !== '' && (!Number.isInteger(mtuNum) || mtuNum < 576 || mtuNum > 1492)
  const textBad = (v: string) => !pppText(v)
  // A new interface needs a password; an edit keeps the stored one unless a new one is typed.
  const needPassword = !pp && password === ''
  const invalid =
    nameBad ||
    dup ||
    mtuBad ||
    !source ||
    username.trim() === '' ||
    textBad(username) ||
    textBad(service) ||
    textBad(ac) ||
    needPassword

  const submit = async () => {
    let ref = pp?.password ?? ''
    if (password !== '') {
      const id = `pppoe-${name}`
      setStoring(true)
      setSecretError(null)
      try {
        await secrets.set(id, password)
      } catch (e) {
        setSecretError(errorMessage(e))
        setStoring(false)
        return
      }
      setStoring(false)
      ref = `secret://${id}`
    }
    const value: PPPoE = compact({
      name,
      source,
      username: username.trim(),
      password: ref,
      service_name: service.trim() || undefined,
      ac_name: ac.trim() || undefined,
      mtu: mtu ? mtuNum : undefined,
      no_default_route: noDefault || undefined,
      disabled: disabled || undefined,
      description: description.trim() || undefined,
    })
    save(
      row
        ? [
            { op: 'test', path: ptr('network', 'pppoe', row.index, 'name'), value: row.pp.name },
            { op: 'replace', path: ptr('network', 'pppoe', row.index), value },
          ]
        : [{ op: 'add', path: '/network/pppoe', value: [value] }],
    )
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.pp.name }) : t('pppoe.add')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={() => void submit()}
            disabled={busy || storing || invalid}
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
            label={t('network.name')}
            hint={t('pppoe.nameHint')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            error={
              nameBad ? t('pppoe.nameBad') : dup ? t('network.duplicate', { name }) : undefined
            }
          />
          <Select
            label={t('pppoe.source')}
            hint={t('pppoe.sourceHint')}
            value={source}
            onChange={(e) => setSource(e.target.value)}
            options={sources.map((s) => ({ value: s, label: s }))}
          />
        </div>
        <div className="gc-form__row">
          <Input
            label={t('pppoe.username')}
            value={username}
            autoComplete="off"
            onChange={(e) => setUsername(e.target.value)}
            maxLength={128}
            error={textBad(username) ? t('pppoe.textBad') : undefined}
          />
          <Input
            label={t('pppoe.password')}
            hint={pp ? t('pppoe.passwordKeep') : t('pppoe.passwordHint')}
            type="password"
            autoComplete="new-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </div>
        <div className="gc-form__row">
          <Input
            label={t('pppoe.service')}
            hint={t('pppoe.serviceHint')}
            value={service}
            onChange={(e) => setService(e.target.value)}
            maxLength={64}
            error={textBad(service) ? t('pppoe.textBad') : undefined}
          />
          <Input
            label={t('pppoe.ac')}
            hint={t('pppoe.acHint')}
            value={ac}
            onChange={(e) => setAc(e.target.value)}
            maxLength={64}
            error={textBad(ac) ? t('pppoe.textBad') : undefined}
          />
        </div>
        <Input
          label="MTU"
          hint={t('pppoe.mtuHint')}
          inputMode="numeric"
          value={mtu}
          placeholder="1492"
          onChange={(e) => setMtu(e.target.value)}
          error={mtuBad ? t('pppoe.mtuBad') : undefined}
        />
        <Checkbox
          label={t('pppoe.noDefaultRoute')}
          checked={noDefault}
          onChange={(e) => setNoDefault(e.target.checked)}
        />
        <Checkbox
          label={t('pppoe.disable')}
          checked={disabled}
          onChange={(e) => setDisabled(e.target.checked)}
        />
        <Input
          label={t('network.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          maxLength={128}
        />
        <p className="gc-note">{t('pppoe.note')}</p>
      </div>
    </Dialog>
  )
}
