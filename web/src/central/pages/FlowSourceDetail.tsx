import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { useNavigate, useParams } from 'react-router'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Dialog,
  Input,
  PageHeader,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { formatBytes, t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { can } from '../access'
import { api } from '../api'
import type { FlowSource, FlowTraffic, SNMPInput } from '../api'
import { useCentralAuth } from '../auth'
import { FLOW_TYPES, PROTOCOLS, draftOf } from '../flowsource'
import { SourceDialog } from './FlowSources'

type Iface = FlowTraffic['interfaces'][number]
type Conv = FlowTraffic['conversations'][number]

/** SNMP polling of interface names: secrets are write-only and kept when left empty. */
function SNMPDialog({
  f,
  onClose,
  onSaved,
}: {
  f: FlowSource
  onClose: () => void
  onSaved: () => void
}) {
  const cur = f.snmp
  const [v, setV] = useState<SNMPInput>({
    version: cur?.version ?? '2c',
    address: cur?.address ?? '',
    port: cur?.port || 161,
    user: cur?.user ?? '',
    auth_proto: cur?.auth_proto ?? 'SHA256',
    priv_proto: cur?.priv_proto ?? 'AES',
  })
  const [error, setError] = useState<string | null>(null)
  const set = <K extends keyof SNMPInput>(k: K, val: SNMPInput[K]) => setV({ ...v, [k]: val })
  const stored = (k: string) => cur?.set?.includes(k) ?? false
  const save = useMutation({
    mutationFn: () => {
      const body: SNMPInput = { version: v.version, port: Number(v.port) || 161 }
      if (v.address?.trim()) body.address = v.address.trim()
      if (v.version === '2c') {
        if (v.community) body.community = v.community
      } else {
        Object.assign(body, {
          user: v.user?.trim(),
          auth_proto: v.auth_proto,
          priv_proto: v.priv_proto,
        })
        if (v.auth_pass) body.auth_pass = v.auth_pass
        if (v.priv_pass) body.priv_pass = v.priv_pass
      }
      return api.setFlowSourceSNMP(f.id, body)
    },
    onSuccess: onSaved,
    onError: (e) => setError(errorMessage(e)),
  })
  const keepHint = (k: string) => (stored(k) ? t('central.flows.snmpKeep') : undefined)
  return (
    <Dialog
      open
      title={t('central.flows.snmpTitle')}
      onClose={onClose}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={() => save.mutate()} disabled={save.isPending}>
            {t('common.save')}
          </Button>
        </>
      }
    >
      {error && <Alert tone="danger">{error}</Alert>}
      <div className="gc-form__row">
        <Select
          label={t('central.flows.snmpVersion')}
          value={v.version}
          onChange={(e) => set('version', e.target.value as SNMPInput['version'])}
          options={[
            { value: '2c', label: 'v2c' },
            { value: '3', label: t('central.flows.snmpV3') },
          ]}
        />
        <Input
          label={t('central.flows.snmpAddress')}
          hint={t('central.flows.snmpAddressHint', { addr: f.addresses[0] ?? '' })}
          value={v.address}
          onChange={(e) => set('address', e.target.value)}
        />
        <Input
          label={t('central.flows.snmpPort')}
          inputMode="numeric"
          value={String(v.port ?? '')}
          onChange={(e) => set('port', Number(e.target.value.replace(/\D/g, '')) || undefined)}
        />
      </div>
      {v.version === '2c' ? (
        <Input
          label={t('central.flows.snmpCommunity')}
          type="password"
          autoComplete="off"
          hint={keepHint('community')}
          value={v.community ?? ''}
          onChange={(e) => set('community', e.target.value)}
        />
      ) : (
        <>
          <Input
            label={t('central.flows.snmpUser')}
            value={v.user}
            onChange={(e) => set('user', e.target.value)}
            maxLength={32}
          />
          <div className="gc-form__row">
            <Select
              label={t('central.flows.snmpAuth')}
              value={v.auth_proto}
              onChange={(e) => set('auth_proto', e.target.value)}
              options={['SHA', 'SHA256', 'SHA512'].map((x) => ({ value: x, label: x }))}
            />
            <Input
              label={t('central.flows.snmpAuthPass')}
              type="password"
              autoComplete="off"
              hint={keepHint('auth')}
              value={v.auth_pass ?? ''}
              onChange={(e) => set('auth_pass', e.target.value)}
            />
          </div>
          <div className="gc-form__row">
            <Select
              label={t('central.flows.snmpPriv')}
              value={v.priv_proto}
              onChange={(e) => set('priv_proto', e.target.value)}
              options={['AES', 'AES256'].map((x) => ({ value: x, label: x }))}
            />
            <Input
              label={t('central.flows.snmpPrivPass')}
              type="password"
              autoComplete="off"
              hint={keepHint('priv')}
              value={v.priv_pass ?? ''}
              onChange={(e) => set('priv_pass', e.target.value)}
            />
          </div>
        </>
      )}
    </Dialog>
  )
}

export function FlowSourceDetail() {
  const { id = '' } = useParams()
  const qc = useQueryClient()
  const nav = useNavigate()
  const { me } = useCentralAuth()
  const admin = can(me, 'admin')
  const [hours, setHours] = useState(24)
  const [dialog, setDialog] = useState<'edit' | 'snmp' | 'delete' | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const src = useQuery({
    queryKey: ['central', 'flow-source', id],
    queryFn: () => api.flowSource(id),
  })
  const traffic = useQuery({
    queryKey: ['central', 'flow-source', id, 'traffic', hours],
    queryFn: () => api.flowSourceTraffic(id, hours),
  })
  const refresh = () => {
    setDialog(null)
    void qc.invalidateQueries({ queryKey: ['central', 'flow-source', id] })
    void qc.invalidateQueries({ queryKey: ['central', 'flow-sources'] })
  }
  const poll = useMutation({
    mutationFn: () => api.pollFlowSourceSNMP(id),
    onSuccess: () => setNotice(t('central.flows.snmpPolling')),
    onError: (e) => setNotice(errorMessage(e)),
  })
  const stopSNMP = useMutation({
    mutationFn: () => api.deleteFlowSourceSNMP(id),
    onSuccess: refresh,
    onError: (e) => setNotice(errorMessage(e)),
  })
  const del = useMutation({
    mutationFn: () => api.deleteFlowSource(id),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['central', 'flow-sources'] })
      void nav('/flows')
    },
    onError: (e) => setNotice(errorMessage(e)),
  })
  if (src.isLoading) return <p className="gc-empty">{t('common.loading')}</p>
  if (src.error || !src.data)
    return <Alert tone="danger">{errorMessage(src.error ?? new Error('not found'))}</Alert>
  const f = src.data
  const snmpCount = Object.keys(f.snmp_interfaces).length
  const ifColumns: Column<Iface>[] = [
    {
      id: 'index',
      header: t('central.flows.ifIndex'),
      accessor: (i) => i.if_index,
      numeric: true,
      sortable: true,
    },
    {
      id: 'name',
      header: t('central.flows.ifName'),
      accessor: (i) => i.if_name,
      cell: (i) => i.if_name || f.snmp_interfaces[String(i.if_index)]?.name || '–',
    },
    {
      id: 'in',
      header: t('central.flows.bytesIn'),
      accessor: (i) => i.bytes_in,
      numeric: true,
      sortable: true,
      cell: (i) => formatBytes(i.bytes_in),
    },
    {
      id: 'out',
      header: t('central.flows.bytesOut'),
      accessor: (i) => i.bytes_out,
      numeric: true,
      sortable: true,
      cell: (i) => formatBytes(i.bytes_out),
    },
  ]
  const convColumns: Column<Conv>[] = [
    {
      id: 'src',
      header: t('central.flows.src'),
      accessor: (c) => c.src_addr,
      cell: (c) => <span className="mono">{c.src_addr}</span>,
    },
    {
      id: 'dst',
      header: t('central.flows.dst'),
      accessor: (c) => c.dst_addr,
      cell: (c) => <span className="mono">{c.dst_addr}</span>,
    },
    {
      id: 'service',
      header: t('central.flows.service'),
      accessor: (c) => `${c.proto}/${c.dst_port}`,
      cell: (c) => `${PROTOCOLS[c.proto] ?? c.proto}${c.dst_port ? ` ${c.dst_port}` : ''}`,
    },
    {
      id: 'bytes',
      header: t('central.flows.bytes'),
      accessor: (c) => c.bytes,
      numeric: true,
      sortable: true,
      cell: (c) => formatBytes(c.bytes),
    },
  ]
  return (
    <>
      <PageHeader
        title={f.name}
        subtitle={f.description || f.addresses.join(', ')}
        actions={
          admin && (
            <>
              <Button onClick={() => setDialog('edit')}>{t('central.flows.edit')}</Button>
              <Button variant="danger" onClick={() => setDialog('delete')}>
                {t('central.flows.delete')}
              </Button>
            </>
          )
        }
      />
      {notice && <Alert tone="info">{notice}</Alert>}
      <Card title={t('central.flows.state')}>
        <dl className="gc-kv">
          <dt>{t('central.flows.addresses')}</dt>
          <dd className="mono">{f.addresses.join(', ')}</dd>
          <dt>{t('central.flows.state')}</dt>
          <dd>
            {!f.enabled ? (
              <Badge tone="neutral">{t('central.flows.disabled')}</Badge>
            ) : f.last_seen ? (
              `${f.last_flow_types.map((x) => FLOW_TYPES[x] ?? x).join(', ')} · ${t('central.flows.lastSeen', { at: formatDateTime(f.last_seen) })}`
            ) : (
              <Badge tone="warning">{t('central.flows.neverSeen')}</Badge>
            )}
          </dd>
          <dt>{t('central.flows.samplingShort')}</dt>
          <dd>
            {f.sampling_rate
              ? t('central.flows.samplingFixed', { n: f.sampling_rate })
              : f.last_sampling
                ? t('central.flows.samplingExported', { n: f.last_sampling })
                : '–'}
          </dd>
          <dt>SNMP</dt>
          <dd>
            {!f.snmp ? (
              t('central.flows.snmpOff')
            ) : (
              <>
                {f.snmp_error ? (
                  <Badge tone="danger">{f.snmp_error}</Badge>
                ) : (
                  t('central.flows.snmpState', {
                    version: f.snmp.version,
                    n: snmpCount,
                    at: f.snmp_polled_at ? formatDateTime(f.snmp_polled_at) : '–',
                  })
                )}
              </>
            )}{' '}
            {admin && (
              <Button variant="ghost" onClick={() => setDialog('snmp')}>
                {t(f.snmp ? 'central.flows.snmpChange' : 'central.flows.snmpSet')}
              </Button>
            )}
            {f.snmp && can(me, 'operator') && (
              <Button variant="ghost" onClick={() => poll.mutate()} disabled={poll.isPending}>
                {t('central.flows.snmpPoll')}
              </Button>
            )}
            {f.snmp && admin && (
              <Button
                variant="ghost"
                onClick={() => stopSNMP.mutate()}
                disabled={stopSNMP.isPending}
              >
                {t('central.flows.snmpStop')}
              </Button>
            )}
          </dd>
        </dl>
      </Card>
      <Card title={t('central.flows.traffic')} subtitle={t('central.flows.trafficHint')}>
        <Select
          label={t('central.flows.period')}
          value={String(hours)}
          onChange={(e) => setHours(Number(e.target.value))}
          options={[1, 24, 168, 720].map((h) => ({
            value: String(h),
            label: t(`central.flows.hours.${h}` as Parameters<typeof t>[0]),
          }))}
        />
        {traffic.error && <Alert tone="warning">{errorMessage(traffic.error)}</Alert>}
        <DataTable
          columns={ifColumns}
          rows={traffic.data?.interfaces ?? []}
          rowKey={(i) => String(i.if_index)}
          loading={traffic.isLoading}
          caption={t('central.flows.interfacesTitle')}
          emptyMessage={t('central.flows.noTraffic')}
        />
        <DataTable
          columns={convColumns}
          rows={traffic.data?.conversations ?? []}
          rowKey={(c) => `${c.src_addr}|${c.dst_addr}|${c.proto}|${c.dst_port}`}
          loading={traffic.isLoading}
          caption={t('central.flows.conversations')}
          emptyMessage={t('central.flows.noTraffic')}
        />
      </Card>
      {dialog === 'edit' && (
        <SourceDialog
          initial={draftOf(f)}
          id={f.id}
          onClose={() => setDialog(null)}
          onSaved={refresh}
        />
      )}
      {dialog === 'snmp' && <SNMPDialog f={f} onClose={() => setDialog(null)} onSaved={refresh} />}
      {dialog === 'delete' && (
        <Dialog
          open
          title={t('central.flows.delete')}
          onClose={() => setDialog(null)}
          actions={
            <>
              <Button variant="ghost" onClick={() => setDialog(null)}>
                {t('common.cancel')}
              </Button>
              <Button variant="danger" onClick={() => del.mutate()} disabled={del.isPending}>
                {t('central.flows.delete')}
              </Button>
            </>
          }
        >
          <p>{t('central.flows.deleteConfirm', { name: f.name })}</p>
        </Dialog>
      )}
    </>
  )
}
