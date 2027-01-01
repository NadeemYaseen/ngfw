import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import {
  Alert,
  Badge,
  Button,
  Card,
  CheckList,
  DataTable,
  Dialog,
  Input,
  PageHeader,
  Select,
  Tabs,
  Textarea,
} from '../../design/components'
import type { BadgeTone, Column } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { can } from '../access'
import { api, parseJSON } from '../api'
import type { AlertChannel, AlertEvent, AlertRule, Firing } from '../api'
import { useCentralAuth } from '../auth'
import { emptyAnomaly, emptyQuery, queryErrors, queryParams } from '../queryrule'
import type { QueryDraft } from '../queryrule'
import { QueryRuleForm } from './QueryRuleForm'

const KINDS = [
  'device_offline',
  'config_failed',
  'config_drift',
  'cert_expiring',
  'license_expiring',
  'ipdr_case_due',
  'ids_alerts',
  'audit_denied',
  'local_override',
  'telemetry_query',
  'telemetry_anomaly',
]
const tone = (s: string): BadgeTone =>
  s === 'critical' ? 'danger' : s === 'warning' ? 'warning' : 'info'
const kindLabel = (k: string) => t(`central.alerts.kind.${k}` as MessageKey)

function RuleDialog({
  onClose,
  onSaved,
  channels,
}: {
  onClose: () => void
  onSaved: () => void
  channels: AlertChannel[]
}) {
  const groups = useQuery({ queryKey: ['central', 'groups'], queryFn: api.groups })
  const [name, setName] = useState('')
  const [kind, setKind] = useState(KINDS[0])
  const [severity, setSeverity] = useState('warning')
  const [group, setGroup] = useState('')
  const [params, setParams] = useState('{}')
  const [selected, setSelected] = useState<string[]>([])
  const [error, setError] = useState<string | null>(null)
  const [query, setQuery] = useState<QueryDraft>(emptyQuery)
  const anomaly = kind === 'telemetry_anomaly'
  const isQuery = kind === 'telemetry_query' || anomaly
  const qErrors = queryErrors(query, anomaly)
  const parsed = parseJSON(params)
  const save = useMutation({
    mutationFn: () =>
      api.createAlertRule({
        name: name.trim(),
        kind,
        severity,
        group_id: group || null,
        channel_ids: selected,
        params: isQuery
          ? queryParams(query, anomaly)
          : ((parsed.value ?? {}) as Record<string, unknown>),
      }),
    onSuccess: onSaved,
    onError: (e) => setError(errorMessage(e)),
  })
  return (
    <Dialog
      open
      title={t('central.alerts.newRule')}
      onClose={onClose}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={() => save.mutate()}
            disabled={
              save.isPending ||
              !name.trim() ||
              (isQuery ? Object.keys(qErrors).length > 0 : !!parsed.error)
            }
          >
            {t('central.alerts.createRule')}
          </Button>
        </>
      }
    >
      {error && <Alert tone="danger">{error}</Alert>}
      <Input
        label={t('central.alerts.name')}
        value={name}
        onChange={(e) => setName(e.target.value)}
        maxLength={64}
        required
      />
      <Select
        label={t('central.alerts.kind')}
        value={kind}
        onChange={(e) => {
          const k = e.target.value
          if ((k === 'telemetry_anomaly') !== anomaly)
            setQuery(k === 'telemetry_anomaly' ? emptyAnomaly : emptyQuery)
          setKind(k)
        }}
        options={KINDS.map((k) => ({ value: k, label: kindLabel(k) }))}
      />
      {isQuery ? (
        <QueryRuleForm draft={query} onChange={setQuery} errors={qErrors} anomaly={anomaly} />
      ) : (
        <Textarea
          label={t('central.alerts.params')}
          hint={t(`central.alerts.paramsHint.${kind}` as MessageKey)}
          error={parsed.error}
          value={params}
          onChange={(e) => setParams(e.target.value)}
          rows={3}
          className="mono"
        />
      )}
      <Select
        label={t('central.alerts.severity')}
        value={severity}
        onChange={(e) => setSeverity(e.target.value)}
        options={['critical', 'warning', 'info'].map((s) => ({ value: s, label: s }))}
      />
      <Select
        label={t('central.devices.group')}
        value={group}
        onChange={(e) => setGroup(e.target.value)}
        options={[
          { value: '', label: t('central.users.global') },
          ...(groups.data ?? []).map((g) => ({ value: g.id, label: g.name })),
        ]}
      />
      <CheckList
        label={t('central.alerts.channels')}
        options={channels.map((c) => ({ value: c.id, label: `${c.name} (${c.kind})` }))}
        value={selected}
        onChange={setSelected}
      />
    </Dialog>
  )
}

const EXAMPLES = {
  webhook: '{"url": "https://"}',
  email:
    '{"host": "smtp.example.com", "port": 587, "from": "central@example.com", "to": ["noc@example.com"], "username": "central"}',
  syslog: '{"address": "siem.example.com:6514", "protocol": "tls", "format": "cef"}',
}

function ChannelDialog({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [name, setName] = useState('')
  const [kind, setKind] = useState<keyof typeof EXAMPLES>('webhook')
  const [config, setConfig] = useState(EXAMPLES.webhook)
  const [secret, setSecret] = useState('')
  const [error, setError] = useState<string | null>(null)
  const parsed = parseJSON(config)
  const save = useMutation({
    mutationFn: () =>
      api.createAlertChannel({
        name: name.trim(),
        kind,
        config: parsed.value,
        secret: secret || undefined,
      }),
    onSuccess: onSaved,
    onError: (e) => setError(errorMessage(e)),
  })
  return (
    <Dialog
      open
      title={t('central.alerts.newChannel')}
      onClose={onClose}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={() => save.mutate()}
            disabled={save.isPending || !name.trim() || !!parsed.error}
          >
            {t('central.alerts.createChannel')}
          </Button>
        </>
      }
    >
      {error && <Alert tone="danger">{error}</Alert>}
      <Input
        label={t('central.alerts.name')}
        value={name}
        onChange={(e) => setName(e.target.value)}
        maxLength={64}
        required
      />
      <Select
        label={t('central.alerts.channelKind')}
        value={kind}
        onChange={(e) => {
          const k = e.target.value as keyof typeof EXAMPLES
          setKind(k)
          setConfig(EXAMPLES[k])
        }}
        options={Object.keys(EXAMPLES).map((k) => ({ value: k, label: k }))}
      />
      <Textarea
        label={t('central.alerts.config')}
        error={parsed.error}
        value={config}
        onChange={(e) => setConfig(e.target.value)}
        rows={4}
        className="mono"
      />
      {kind !== 'syslog' && (
        <Input
          label={t(
            kind === 'webhook' ? 'central.alerts.webhookSecret' : 'central.alerts.smtpPassword',
          )}
          type="password"
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
          autoComplete="new-password"
        />
      )}
    </Dialog>
  )
}

/** Active alerts, rules, channels and the notification history. */
export function Alerts() {
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const active = useQuery({
    queryKey: ['central', 'alerts'],
    queryFn: api.activeAlerts,
    refetchInterval: 30_000,
  })
  const rules = useQuery({ queryKey: ['central', 'alert-rules'], queryFn: api.alertRules })
  const channels = useQuery({ queryKey: ['central', 'alert-channels'], queryFn: api.alertChannels })
  const events = useQuery({ queryKey: ['central', 'alert-events'], queryFn: api.alertEvents })
  const [dialog, setDialog] = useState<'rule' | 'channel' | null>(null)
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const refresh = () => {
    for (const k of ['alerts', 'alert-rules', 'alert-channels', 'alert-events'])
      void qc.invalidateQueries({ queryKey: ['central', k] })
  }
  const onError = (e: unknown) => setNotice({ tone: 'danger', text: errorMessage(e) })
  const delRule = useMutation({ mutationFn: api.deleteAlertRule, onSuccess: refresh, onError })
  const delChannel = useMutation({
    mutationFn: api.deleteAlertChannel,
    onSuccess: refresh,
    onError,
  })
  const test = useMutation({
    mutationFn: (c: AlertChannel) => api.testAlertChannel(c.id),
    onSuccess: () => {
      setNotice({ tone: 'success', text: t('central.alerts.testSent') })
      refresh()
    },
    onError: (e) => {
      onError(e)
      refresh()
    },
  })
  const operator = can(me, 'operator')
  const admin = can(me, 'admin')
  const channelName = new Map((channels.data ?? []).map((c) => [c.id, c.name]))
  const saved = () => {
    setDialog(null)
    refresh()
  }

  const activeCols: Column<Firing>[] = [
    {
      id: 'sev',
      header: t('central.alerts.severity'),
      accessor: (f) => f.severity,
      cell: (f) => <Badge tone={tone(f.severity)}>{f.severity}</Badge>,
    },
    { id: 'rule', header: t('central.alerts.rule'), accessor: (f) => f.rule_name },
    { id: 'kind', header: t('central.alerts.kind'), accessor: (f) => kindLabel(f.kind) },
    { id: 'subject', header: t('central.alerts.subject'), accessor: (f) => f.subject_name },
    {
      id: 'since',
      header: t('central.alerts.since'),
      accessor: (f) => f.firing_since,
      cell: (f) => formatDateTime(f.firing_since),
      sortable: true,
    },
  ]
  const ruleCols: Column<AlertRule>[] = [
    { id: 'name', header: t('central.alerts.name'), accessor: (r) => r.name, sortable: true },
    { id: 'kind', header: t('central.alerts.kind'), accessor: (r) => kindLabel(r.kind) },
    {
      id: 'params',
      header: t('central.alerts.params'),
      accessor: (r) => JSON.stringify(r.params),
      cell: (r) => <span className="mono">{JSON.stringify(r.params)}</span>,
    },
    {
      id: 'sev',
      header: t('central.alerts.severity'),
      accessor: (r) => r.severity,
      cell: (r) => <Badge tone={tone(r.severity)}>{r.severity}</Badge>,
    },
    {
      id: 'channels',
      header: t('central.alerts.channels'),
      accessor: (r) => r.channel_ids.map((id) => channelName.get(id) ?? id).join(', '),
    },
    {
      id: 'actions',
      header: '',
      accessor: (r) => r.id,
      cell: (r) =>
        operator ? (
          <Button size="sm" variant="danger" onClick={() => delRule.mutate(r.id)}>
            {t('central.config.delete')}
          </Button>
        ) : null,
    },
  ]
  const target = (c: AlertChannel) =>
    String(
      c.config.url ?? c.config.address ?? (c.config.to as string[] | undefined)?.join(', ') ?? '',
    )
  const channelCols: Column<AlertChannel>[] = [
    { id: 'name', header: t('central.alerts.name'), accessor: (c) => c.name, sortable: true },
    { id: 'kind', header: t('central.alerts.channelKind'), accessor: (c) => c.kind },
    { id: 'target', header: t('central.alerts.target'), accessor: target },
    {
      id: 'actions',
      header: '',
      accessor: (c) => c.id,
      cell: (c) =>
        admin ? (
          <>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => test.mutate(c)}
              disabled={test.isPending}
            >
              {t('central.alerts.test')}
            </Button>
            <Button size="sm" variant="danger" onClick={() => delChannel.mutate(c.id)}>
              {t('central.config.delete')}
            </Button>
          </>
        ) : null,
    },
  ]
  const eventCols: Column<AlertEvent>[] = [
    { id: 'ts', header: t('table.time'), accessor: (e) => e.ts, cell: (e) => formatDateTime(e.ts) },
    {
      id: 'transition',
      header: t('central.alerts.transition'),
      accessor: (e) => e.transition,
      cell: (e) => (
        <Badge tone={e.transition === 'firing' ? tone(e.severity) : 'neutral'}>
          {e.transition}
        </Badge>
      ),
    },
    { id: 'message', header: t('central.alerts.message'), accessor: (e) => e.message },
    { id: 'channel', header: t('central.alerts.channel'), accessor: (e) => e.channel_name },
    {
      id: 'delivered',
      header: t('central.alerts.delivery'),
      accessor: (e) => (e.delivered ? 1 : 0),
      cell: (e) =>
        e.delivered ? (
          <Badge tone="success">{t('central.alerts.delivered')}</Badge>
        ) : (
          <Badge tone="danger">{e.error || t('central.alerts.failed')}</Badge>
        ),
    },
  ]
  return (
    <>
      <PageHeader title={t('central.alerts.title')} subtitle={t('central.alerts.subtitle')} />
      {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
      <Tabs
        items={[
          {
            id: 'active',
            label: t('central.alerts.active', { n: active.data?.length ?? 0 }),
            content: (
              <Card flush>
                <DataTable
                  columns={activeCols}
                  rows={active.data ?? []}
                  rowKey={(f) => f.rule_id + f.subject}
                  loading={active.isLoading}
                  caption={t('central.alerts.activeCaption')}
                  emptyMessage={t('central.alerts.none')}
                />
              </Card>
            ),
          },
          {
            id: 'rules',
            label: t('central.alerts.rules'),
            content: (
              <Card
                flush
                actions={
                  operator && (
                    <Button size="sm" variant="primary" onClick={() => setDialog('rule')}>
                      {t('central.alerts.newRule')}
                    </Button>
                  )
                }
              >
                <DataTable
                  columns={ruleCols}
                  rows={rules.data ?? []}
                  rowKey={(r) => r.id}
                  loading={rules.isLoading}
                  caption={t('central.alerts.rules')}
                  emptyMessage={t('central.alerts.noRules')}
                />
              </Card>
            ),
          },
          {
            id: 'channels',
            label: t('central.alerts.channels'),
            content: (
              <Card
                flush
                actions={
                  admin && (
                    <Button size="sm" variant="primary" onClick={() => setDialog('channel')}>
                      {t('central.alerts.newChannel')}
                    </Button>
                  )
                }
              >
                <DataTable
                  columns={channelCols}
                  rows={channels.data ?? []}
                  rowKey={(c) => c.id}
                  loading={channels.isLoading}
                  caption={t('central.alerts.channels')}
                  emptyMessage={t('central.alerts.noChannels')}
                />
              </Card>
            ),
          },
          {
            id: 'history',
            label: t('central.alerts.history'),
            content: (
              <Card flush>
                <DataTable
                  columns={eventCols}
                  rows={events.data ?? []}
                  rowKey={(e) => String(e.id)}
                  loading={events.isLoading}
                  caption={t('central.alerts.history')}
                  emptyMessage={t('central.alerts.noEvents')}
                />
              </Card>
            ),
          },
        ]}
      />
      {dialog === 'rule' && (
        <RuleDialog
          channels={channels.data ?? []}
          onClose={() => setDialog(null)}
          onSaved={saved}
        />
      )}
      {dialog === 'channel' && <ChannelDialog onClose={() => setDialog(null)} onSaved={saved} />}
    </>
  )
}
