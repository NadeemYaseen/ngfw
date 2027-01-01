import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Navigate } from 'react-router'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  DataTable,
  Dialog,
  Input,
  PageHeader,
  Select,
} from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { useMe } from '../../ipdr/client'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { api } from '../api'
import type { Router, RouterInput, RouterList } from '../api'

const KEY = ['ipdr', 'routers'] as const

interface Draft {
  name: string
  addresses: string
  enabled: boolean
  syslog: RouterInput['syslog']
  nat_router: string
  radius: boolean
  radius_secret: string
  api: boolean
  api_user: string
  api_password: string
  api_tls: boolean
  api_address: string
  api_port: string
  forget_pin: boolean
}

function draftOf(r?: Router): Draft {
  const a = r?.settings.api
  return {
    name: r?.name ?? '',
    addresses: r?.addresses.join(', ') ?? '',
    enabled: r?.enabled ?? true,
    syslog: r ? (r.settings.syslog ?? '') : 'mikrotik',
    nat_router: r?.settings.nat_router ?? '',
    radius: r?.settings.radius ?? false,
    radius_secret: '',
    api: !!a,
    api_user: a?.user ?? 'ipdr',
    api_password: '',
    api_tls: a?.tls ?? true,
    api_address: a?.address ?? '',
    api_port: a?.port ? String(a.port) : '',
    forget_pin: false,
  }
}

function inputOf(d: Draft, r?: Router): RouterInput {
  return {
    name: d.name.trim(),
    description: r?.description,
    addresses: d.addresses.split(/[\s,]+/).filter(Boolean),
    enabled: d.enabled,
    syslog: d.syslog,
    nat_router: d.nat_router,
    radius: d.radius,
    radius_secret: d.radius && d.radius_secret ? d.radius_secret : undefined,
    api: d.api
      ? {
          user: d.api_user.trim(),
          password: d.api_password || undefined,
          tls: d.api_tls,
          address: d.api_address.trim(),
          port: Number(d.api_port) || 0,
          forget_pin: d.forget_pin,
        }
      : undefined,
  }
}

function Editor({
  router,
  all,
  onClose,
  onSaved,
}: {
  router?: Router
  all: Router[]
  onClose: () => void
  onSaved: (r: Router) => void
}) {
  const [d, setD] = useState(() => draftOf(router))
  const set = <K extends keyof Draft>(k: K, v: Draft[K]) => setD((p) => ({ ...p, [k]: v }))
  const text = (k: 'name' | 'addresses' | 'api_user' | 'api_address' | 'api_port') => ({
    value: d[k],
    onChange: (e: { target: { value: string } }) => set(k, e.target.value),
  })
  const secret = (k: 'radius_secret' | 'api_password', stored: boolean) => ({
    type: 'password' as const,
    autoComplete: 'new-password',
    hint: stored ? t('central.routers.keep') : undefined,
    value: d[k],
    onChange: (e: { target: { value: string } }) => set(k, e.target.value),
  })
  const save = useMutation({
    mutationFn: () => api.saveRouter(router?.id, inputOf(d, router)),
    onSuccess: onSaved,
  })
  return (
    <Dialog
      open
      title={t(router ? 'central.routers.edit' : 'central.routers.add')}
      onClose={onClose}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={() => save.mutate()}
            disabled={save.isPending || !d.name.trim() || !d.addresses.trim()}
          >
            {t('common.save')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {save.isError && <Alert tone="danger">{errorMessage(save.error)}</Alert>}
        <Input label={t('central.routers.name')} {...text('name')} required />
        <Input
          label={t('central.routers.addresses')}
          hint={t('central.routers.addressesHint')}
          {...text('addresses')}
          required
        />
        <Select
          label={t('central.routers.syslog')}
          hint={t('central.routers.syslogHint')}
          value={d.syslog}
          onChange={(e) => set('syslog', e.target.value as Draft['syslog'])}
          options={[
            { value: 'mikrotik', label: 'MikroTik' },
            { value: 'juniper', label: 'Juniper' },
            { value: '', label: t('central.routers.noSyslog') },
          ]}
        />
        <Checkbox
          label={t('central.routers.api')}
          checked={d.api}
          onChange={(e) => set('api', e.target.checked)}
        />
        {d.api && (
          <>
            <Input label={t('central.routers.apiUser')} {...text('api_user')} />
            <Input
              label={t('login.password')}
              {...secret('api_password', !!router?.settings.api)}
            />
            <Checkbox
              label={t('central.routers.apiTLS')}
              checked={d.api_tls}
              onChange={(e) => set('api_tls', e.target.checked)}
            />
            {!d.api_tls && <Alert tone="warning">{t('central.routers.apiPlain')}</Alert>}
            <Input
              label={t('central.routers.apiAddress')}
              hint={t('central.routers.apiAddressHint')}
              {...text('api_address')}
            />
            <Input
              label={t('central.routers.apiPort')}
              placeholder={d.api_tls ? '8729' : '8728'}
              inputMode="numeric"
              {...text('api_port')}
            />
            {router?.settings.api?.pin && (
              <Checkbox
                label={t('central.routers.forgetPin')}
                checked={d.forget_pin}
                onChange={(e) => set('forget_pin', e.target.checked)}
              />
            )}
          </>
        )}
        <Checkbox
          label={t('central.routers.radius')}
          checked={d.radius}
          onChange={(e) => set('radius', e.target.checked)}
        />
        {d.radius && (
          <Input
            label={t('central.routers.radiusSecret')}
            {...secret('radius_secret', !!router?.settings.radius)}
          />
        )}
        <Select
          label={t('central.routers.natRouter')}
          hint={t('central.routers.natRouterHint')}
          value={d.nat_router}
          onChange={(e) => set('nat_router', e.target.value)}
          options={[
            { value: '', label: t('central.routers.itself') },
            ...all
              .filter((r) => r.id !== router?.id && !r.settings.nat_router)
              .map((r) => ({ value: r.id, label: r.name })),
          ]}
        />
        <Checkbox
          label={t('central.routers.enabled')}
          checked={d.enabled}
          onChange={(e) => set('enabled', e.target.checked)}
        />
      </div>
    </Dialog>
  )
}

/** The configuration to enter on the router, for the address it reaches Central at. */
function Config({ router, onClose }: { router: Router; onClose: () => void }) {
  const host = window.location.hostname
  const [address, setAddress] = useState(/^[\d.]+$|:/.test(host) ? host.replace(/[[\]]/g, '') : '')
  const [asked, setAsked] = useState(address)
  const q = useQuery({
    queryKey: [...KEY, router.id, 'config', asked],
    queryFn: () => api.routerConfig(router.id, asked),
    enabled: !!asked,
    retry: false,
  })
  return (
    <Dialog
      open
      title={t('central.routers.configFor', { name: router.name })}
      onClose={onClose}
      actions={<Button onClick={onClose}>{t('common.close')}</Button>}
    >
      <div className="ipdr-stack">
        <form
          className="gc-form"
          onSubmit={(e) => {
            e.preventDefault()
            setAsked(address.trim())
          }}
        >
          <Input
            label={t('central.routers.target')}
            hint={t('central.routers.targetHint')}
            value={address}
            onChange={(e) => setAddress(e.target.value)}
          />
          <div className="gc-form__actions">
            <Button type="submit" disabled={!address.trim()}>
              {t('central.routers.generate')}
            </Button>
          </div>
        </form>
        {q.isError && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
        {q.data?.length === 0 && <Alert tone="warning">{t('central.routers.noConfig')}</Alert>}
        {q.data?.map((s) => (
          <section key={s.title} aria-label={s.title}>
            <h3>{s.title}</h3>
            <p>{s.where}</p>
            <pre className="ipdr-config" tabIndex={0}>
              {s.text}
            </pre>
            <Button size="sm" onClick={() => void navigator.clipboard.writeText(s.text)}>
              {t('central.routers.copy')}
            </Button>
          </section>
        ))}
      </div>
    </Dialog>
  )
}

/** What is wrong with a router, in order of importance. */
function State({ r }: { r: Router }) {
  const s = r.status
  if (!r.enabled) return <Badge>{t('central.routers.off')}</Badge>
  if (s.poll_error && r.settings.api)
    return <Badge tone="danger">{t('central.routers.pollError')}</Badge>
  if (s.unreadable > 0 && !s.records)
    return <Badge tone="danger">{t('central.routers.unreadable')}</Badge>
  if (!s.last_nat && !s.last_login)
    return <Badge tone="warning">{t('central.routers.nothing')}</Badge>
  return <Badge tone="success">{t('central.routers.receiving')}</Badge>
}

function when(v?: string) {
  return v ? <span className="mono">{formatDateTime(v)}</span> : '–'
}

function Listening({ l }: { l: RouterList['listen'] }) {
  const on = [
    l.syslog && t('central.routers.onSyslog', { addr: l.syslog }),
    l.netflow && t('central.routers.onNetflow'),
    l.radius && t('central.routers.onRadius', { addr: l.radius }),
  ].filter(Boolean)
  if (on.length === 0) return <Alert tone="warning">{t('central.routers.notListening')}</Alert>
  return <p className="gc-note">{t('central.routers.listening', { what: on.join(', ') })}</p>
}

/** Routers of other makers that send NAT logs and logins (ADR-0183 §10). */
export function Routers() {
  const me = useMe()
  const qc = useQueryClient()
  const q = useQuery({
    queryKey: KEY,
    queryFn: api.routers,
    refetchInterval: 15_000,
    enabled: me.admin,
  })
  const [edit, setEdit] = useState<Router | 'new' | null>(null)
  const [config, setConfig] = useState<Router | null>(null)
  const [remove, setRemove] = useState<Router | null>(null)
  const refresh = () => void qc.invalidateQueries({ queryKey: KEY })
  const test = useMutation({
    mutationFn: async (r: Router) => ({ name: r.name, ...(await api.testRouter(r.id)) }),
    onSettled: refresh,
  })
  const del = useMutation({
    mutationFn: (r: Router) => api.deleteRouter(r.id),
    onSuccess: () => {
      setRemove(null)
      refresh()
    },
  })
  if (!me.admin) return <Navigate to="/ipdr" replace />
  const list = q.data?.routers ?? []
  const trouble = list.filter(
    (r) => (r.status.poll_error && r.settings.api) || r.status.last_unread,
  )
  return (
    <div className="ipdr-stack">
      <PageHeader
        title={t('central.routers.title')}
        subtitle={t('central.routers.subtitle')}
        actions={
          <Button variant="primary" onClick={() => setEdit('new')}>
            {t('central.routers.add')}
          </Button>
        }
      />
      {q.isError && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      {q.data && <Listening l={q.data.listen} />}
      {test.isError && <Alert tone="danger">{errorMessage(test.error)}</Alert>}
      {test.data && (
        <Alert tone={test.data.error ? 'danger' : 'success'}>
          {test.data.error
            ? `${test.data.name}: ${test.data.error}`
            : t('central.routers.tested', {
                name: test.data.name,
                sessions: formatNumber(test.data.sessions),
                leases: formatNumber(test.data.leases),
              })}
        </Alert>
      )}
      <Card flush>
        <DataTable
          caption={t('central.routers.title')}
          rows={list}
          loading={q.isLoading}
          rowKey={(r) => r.id}
          emptyMessage={t('central.routers.none')}
          columns={[
            {
              id: 'name',
              header: t('central.routers.name'),
              accessor: (r) => r.name,
              cell: (r) => (
                <span>
                  <strong>{r.name}</strong>{' '}
                  <span className="mono gc-note">{r.addresses.join(', ')}</span>
                </span>
              ),
            },
            {
              id: 'state',
              header: t('central.routers.state'),
              accessor: (r) => r.status.records,
              cell: (r) => <State r={r} />,
            },
            {
              id: 'nat',
              header: t('central.routers.lastNAT'),
              accessor: (r) => r.status.last_nat ?? '',
              cell: (r) => when(r.status.last_nat),
            },
            {
              id: 'login',
              header: t('central.routers.lastLogin'),
              accessor: (r) => r.status.last_login ?? '',
              cell: (r) => when(r.status.last_login),
            },
            {
              id: 'records',
              header: t('central.routers.records'),
              accessor: (r) => r.status.records,
              cell: (r) => formatNumber(r.status.records),
              numeric: true,
            },
            {
              id: 'users',
              header: t('central.routers.users'),
              accessor: (r) => r.status.sessions,
              cell: (r) => (r.settings.api ? formatNumber(r.status.sessions) : '–'),
              numeric: true,
            },
            {
              id: 'actions',
              header: t('central.routers.actions'),
              accessor: () => '',
              cell: (r) => (
                <span className="ipdr-actions">
                  <Button size="sm" onClick={() => setConfig(r)}>
                    {t('central.routers.config')}
                  </Button>
                  {r.settings.api && (
                    <Button size="sm" onClick={() => test.mutate(r)} disabled={test.isPending}>
                      {t('central.routers.test')}
                    </Button>
                  )}
                  <Button size="sm" onClick={() => setEdit(r)}>
                    {t('common.edit')}
                  </Button>
                  <Button size="sm" variant="danger" onClick={() => setRemove(r)}>
                    {t('common.delete')}
                  </Button>
                </span>
              ),
            },
          ]}
        />
      </Card>
      {trouble.length > 0 && (
        <Card title={t('central.routers.trouble')}>
          {trouble.map((r) => (
            <div key={r.id}>
              {r.status.poll_error && r.settings.api && (
                <p>
                  <strong>{r.name}</strong> {r.status.poll_error}
                </p>
              )}
              {r.status.last_unread && (
                <>
                  <p>
                    <strong>{r.name}</strong>{' '}
                    {t('central.routers.lastUnread', { n: formatNumber(r.status.unreadable) })}
                  </p>
                  <pre className="ipdr-config" tabIndex={0}>
                    {r.status.last_unread}
                  </pre>
                </>
              )}
            </div>
          ))}
        </Card>
      )}
      {(q.data?.unknown.length ?? 0) > 0 && (
        <Card
          title={t('central.routers.unknown')}
          subtitle={t('central.routers.unknownHelp')}
          flush
        >
          <DataTable
            caption={t('central.routers.unknown')}
            rows={q.data?.unknown ?? []}
            rowKey={(u) => `${u.kind}/${u.address}`}
            emptyMessage=""
            columns={[
              { id: 'a', header: t('central.routers.addresses'), accessor: (u) => u.address },
              { id: 'k', header: t('central.routers.sent'), accessor: (u) => u.kind },
              { id: 'r', header: t('central.routers.reason'), accessor: (u) => u.reason },
              {
                id: 'n',
                header: t('central.routers.packets'),
                accessor: (u) => u.packets,
                numeric: true,
              },
              {
                id: 't',
                header: t('central.routers.lastSeen'),
                accessor: (u) => u.last_seen,
                cell: (u) => when(u.last_seen),
              },
            ]}
          />
        </Card>
      )}
      {edit && (
        <Editor
          router={edit === 'new' ? undefined : edit}
          all={list}
          onClose={() => setEdit(null)}
          onSaved={(r) => {
            setEdit(null)
            refresh()
            if (edit === 'new') setConfig(r)
          }}
        />
      )}
      {config && <Config router={config} onClose={() => setConfig(null)} />}
      {remove && (
        <Dialog
          open
          title={t('central.routers.removeTitle', { name: remove.name })}
          onClose={() => setRemove(null)}
          actions={
            <>
              <Button variant="ghost" onClick={() => setRemove(null)}>
                {t('common.cancel')}
              </Button>
              <Button variant="danger" onClick={() => del.mutate(remove)} disabled={del.isPending}>
                {t('common.delete')}
              </Button>
            </>
          }
        >
          {del.isError && <Alert tone="danger">{errorMessage(del.error)}</Alert>}
          <p>{t('central.routers.removeText')}</p>
        </Dialog>
      )}
    </div>
  )
}
