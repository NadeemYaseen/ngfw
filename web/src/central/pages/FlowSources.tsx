import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link } from 'react-router'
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
  Textarea,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { can } from '../access'
import { api } from '../api'
import type { FlowCollectorStatus, FlowSource } from '../api'
import { useCentralAuth } from '../auth'
import { FLOW_TYPES, emptySource, sourceErrors, sourceInput } from '../flowsource'
import type { SourceDraft } from '../flowsource'

/** Create or edit a flow source's settings (TEL-09, ADR-0125). */
export function SourceDialog({
  initial,
  id,
  onClose,
  onSaved,
}: {
  initial: SourceDraft
  id?: string
  onClose: () => void
  onSaved: (f: FlowSource) => void
}) {
  const groups = useQuery({ queryKey: ['central', 'groups'], queryFn: api.groups })
  const [d, setD] = useState(initial)
  const [error, setError] = useState<string | null>(null)
  const errors = sourceErrors(d)
  const set = <K extends keyof SourceDraft>(k: K, v: SourceDraft[K]) => setD({ ...d, [k]: v })
  const save = useMutation({
    mutationFn: () =>
      id ? api.updateFlowSource(id, sourceInput(d)) : api.createFlowSource(sourceInput(d)),
    onSuccess: onSaved,
    onError: (e) => setError(errorMessage(e)),
  })
  return (
    <Dialog
      open
      title={t(id ? 'central.flows.edit' : 'central.flows.add')}
      onClose={onClose}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={() => save.mutate()}
            disabled={save.isPending || Object.keys(errors).length > 0}
          >
            {t(id ? 'common.save' : 'central.flows.addSubmit')}
          </Button>
        </>
      }
    >
      {error && <Alert tone="danger">{error}</Alert>}
      <Input
        label={t('central.flows.name')}
        value={d.name}
        onChange={(e) => set('name', e.target.value.trim())}
        error={d.name ? errors.name : undefined}
        maxLength={63}
        required
      />
      <Input
        label={t('central.flows.addresses')}
        hint={t('central.flows.addressesHint')}
        value={d.addresses}
        onChange={(e) => set('addresses', e.target.value)}
        error={d.addresses ? errors.addresses : undefined}
        required
      />
      <Input
        label={t('central.flows.description2')}
        value={d.description}
        onChange={(e) => set('description', e.target.value)}
        maxLength={256}
      />
      <div className="gc-form__row">
        <Select
          label={t('central.devices.group')}
          value={d.group}
          onChange={(e) => set('group', e.target.value)}
          options={[
            { value: '', label: t('central.flows.noGroup') },
            ...(groups.data ?? []).map((g) => ({ value: g.id, label: g.name })),
          ]}
        />
        <Input
          label={t('central.flows.sampling')}
          hint={t('central.flows.samplingHint')}
          inputMode="numeric"
          value={d.sampling}
          onChange={(e) => set('sampling', e.target.value.trim())}
          error={errors.sampling}
        />
      </div>
      <Textarea
        label={t('central.flows.interfaces')}
        hint={t('central.flows.interfacesHint')}
        value={d.interfaces}
        onChange={(e) => set('interfaces', e.target.value)}
        error={errors.interfaces}
        rows={4}
        className="mono"
        placeholder={'1 = wan0\n2 = lan0'}
      />
      <Checkbox
        label={t('central.flows.enabled')}
        checked={d.enabled}
        onChange={(e) => set('enabled', e.target.checked)}
      />
    </Dialog>
  )
}

export function CollectorNotice({ status }: { status?: FlowCollectorStatus }) {
  if (!status) return null
  if (!status.enabled) return <Alert tone="info">{t('central.flows.collectorOff')}</Alert>
  const listen = [status.listen.netflow, status.listen.sflow].filter(Boolean).join(', ')
  const dropped = Object.values(status.stats?.dropped ?? {}).reduce((a, b) => a + b, 0)
  return (
    <p className="gc-note">
      {t('central.flows.collectorOn', {
        listen,
        records: status.stats?.records ?? 0,
        dropped,
      })}
    </p>
  )
}

export function FlowSources() {
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const admin = can(me, 'admin')
  const status = useQuery({
    queryKey: ['central', 'flow-collector'],
    queryFn: api.flowCollector,
    refetchInterval: 30000,
  })
  const sources = useQuery({ queryKey: ['central', 'flow-sources'], queryFn: api.flowSources })
  const [dialog, setDialog] = useState<SourceDraft | null>(null)
  const saved = () => {
    setDialog(null)
    void qc.invalidateQueries({ queryKey: ['central', 'flow-sources'] })
    void qc.invalidateQueries({ queryKey: ['central', 'flow-collector'] })
  }
  const columns: Column<FlowSource>[] = [
    {
      id: 'name',
      header: t('central.flows.name'),
      accessor: (f) => f.name,
      sortable: true,
      cell: (f) => <Link to={`/flows/${f.id}`}>{f.name}</Link>,
    },
    {
      id: 'addresses',
      header: t('central.flows.addresses'),
      accessor: (f) => f.addresses.join(', '),
      cell: (f) => <span className="mono">{f.addresses.join(', ')}</span>,
    },
    {
      id: 'state',
      header: t('central.flows.state'),
      accessor: (f) => (f.enabled ? (f.last_seen ?? '') : 'off'),
      cell: (f) =>
        !f.enabled ? (
          <Badge tone="neutral">{t('central.flows.disabled')}</Badge>
        ) : f.last_seen ? (
          <span>
            {f.last_flow_types.map((x) => FLOW_TYPES[x] ?? x).join(', ')} ·{' '}
            {t('central.flows.lastSeen', { at: formatDateTime(f.last_seen) })}
          </span>
        ) : (
          <Badge tone="warning">{t('central.flows.neverSeen')}</Badge>
        ),
    },
    {
      id: 'sampling',
      header: t('central.flows.samplingShort'),
      accessor: (f) => f.sampling_rate || f.last_sampling,
      numeric: true,
      cell: (f) =>
        f.sampling_rate
          ? t('central.flows.samplingFixed', { n: f.sampling_rate })
          : f.last_sampling
            ? `1:${f.last_sampling}`
            : '–',
    },
    {
      id: 'snmp',
      header: 'SNMP',
      accessor: (f) => (f.snmp ? f.snmp.version : ''),
      cell: (f) =>
        !f.snmp ? (
          '–'
        ) : f.snmp_error ? (
          <Badge tone="danger">{t('central.flows.snmpFailing')}</Badge>
        ) : (
          <span>
            v{f.snmp.version} · {Object.keys(f.snmp_interfaces).length}
          </span>
        ),
    },
  ]
  const unknown = status.data?.unknown ?? []
  return (
    <>
      <PageHeader
        title={t('central.flows.title')}
        subtitle={t('central.flows.description')}
        actions={
          admin && (
            <Button variant="primary" onClick={() => setDialog(emptySource)}>
              {t('central.flows.add')}
            </Button>
          )
        }
      />
      <CollectorNotice status={status.data} />
      {unknown.length > 0 && (
        <Card title={t('central.flows.unknown')}>
          <p className="gc-note">{t('central.flows.unknownHint')}</p>
          <ul>
            {unknown.map((u) => (
              <li key={u.address}>
                <span className="mono">{u.address}</span> (
                {u.kind === 'sflow' ? 'sFlow' : 'NetFlow/IPFIX'},{' '}
                {t('central.flows.packets', { n: u.packets })},{' '}
                {t('central.flows.lastSeen', { at: formatDateTime(u.last_seen) })}){' '}
                {admin && (
                  <Button
                    variant="ghost"
                    onClick={() => setDialog({ ...emptySource, addresses: u.address })}
                  >
                    {t('central.flows.register')}
                  </Button>
                )}
              </li>
            ))}
          </ul>
        </Card>
      )}
      {sources.error && <Alert tone="danger">{errorMessage(sources.error)}</Alert>}
      <Card flush>
        <DataTable
          columns={columns}
          rows={sources.data ?? []}
          rowKey={(f) => f.id}
          loading={sources.isLoading}
          caption={t('central.flows.title')}
          emptyMessage={t('central.flows.empty')}
        />
      </Card>
      {dialog && <SourceDialog initial={dialog} onClose={() => setDialog(null)} onSaved={saved} />}
    </>
  )
}
