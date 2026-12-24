import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { saveBlob } from '../../api/client'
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
  PageHeader,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { can } from '../access'
import { api } from '../api'
import type { AlertChannel, CentralReport, Group, ReportTemplateInput } from '../api'
import { useCentralAuth } from '../auth'
import {
  clientError,
  describeContent,
  describeScope,
  FLEET_SECTIONS,
  localZone,
  NAME_RE,
  sectionLabel,
  split,
} from '../reportutil'

function ReportDialog({
  report,
  names,
  groups,
  channels,
  onClose,
  onSaved,
}: {
  report: CentralReport | null
  names: string[]
  groups: Group[]
  channels: AlertChannel[]
  onClose: () => void
  onSaved: () => void
}) {
  const devices = useQuery({ queryKey: ['central', 'devices'], queryFn: api.devices })
  const r = report
  const [name, setName] = useState(r?.name ?? '')
  const [title, setTitle] = useState(r?.title ?? '')
  const [sections, setSections] = useState<string[]>(r?.sections ?? [])
  const [group, setGroup] = useState(r?.group_id ?? '')
  const [deviceIds, setDeviceIds] = useState<string[]>(r?.device_ids ?? [])
  const [clients, setClients] = useState((r?.clients ?? []).join(', '))
  const [users, setUsers] = useState((r?.users ?? []).join(', '))
  const [zones, setZones] = useState((r?.zones ?? []).join(', '))
  const [top, setTop] = useState(r ? String(r.top) : '')
  const [schedule, setSchedule] = useState<ReportTemplateInput['schedule']>(r?.schedule ?? '')
  const [timezone, setTimezone] = useState(r?.timezone ?? localZone())
  const [formats, setFormats] = useState<string[]>(r?.formats ?? ['pdf'])
  const [channelIds, setChannelIds] = useState<string[]>(r?.channel_ids ?? [])
  const [paused, setPaused] = useState(!!r?.paused)
  const [error, setError] = useState<string | null>(null)

  const email = channels.filter((c) => c.kind === 'email')
  const inScope = (devices.data ?? []).filter(
    (d) => d.status !== 'pending' && (!group || d.group_id === group),
  )
  const nameErr = !name
    ? undefined
    : !NAME_RE.test(name)
      ? t('reports.badName')
      : names.some((n) => n === name && n !== r?.name)
        ? t('reports.dupName')
        : undefined
  const clientsErr = split(clients).some(clientError) ? t('reports.badClients') : undefined
  const topErr =
    top && (!/^\d+$/.test(top) || +top < 1 || +top > 100) ? t('reports.badTop') : undefined
  const noChannel = !!schedule && !paused && channelIds.length === 0
  const invalid =
    !name || !!nameErr || !!clientsErr || !!topErr || noChannel || formats.length === 0

  const input = (): ReportTemplateInput => ({
    name,
    title: title.trim(),
    sections: FLEET_SECTIONS.filter((s) => sections.includes(s)),
    clients: split(clients),
    users: split(users),
    zones: split(zones),
    top: top ? Number(top) : 10,
    formats: (['pdf', 'csv'] as const).filter((f) => formats.includes(f)),
    group_id: group || null,
    // Devices outside a newly chosen group are dropped.
    device_ids: deviceIds.filter((id) => inScope.some((d) => d.id === id)),
    schedule,
    timezone: timezone.trim() || 'UTC',
    channel_ids: channelIds,
    paused,
  })
  const save = useMutation({
    mutationFn: () =>
      r ? api.updateReportTemplate(r.id, input()) : api.createReportTemplate(input()),
    onSuccess: onSaved,
    onError: (e) => setError(errorMessage(e)),
  })

  return (
    <Dialog
      open
      onClose={onClose}
      title={r ? t('network.editNamed', { name: r.name }) : t('reports.add')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={() => save.mutate()}
            disabled={save.isPending || invalid}
          >
            {t('central.reports.save')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <div className="gc-form__row">
          <Input
            label={t('reports.name')}
            hint={t('reports.nameHint')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            error={nameErr}
          />
          <Input
            label={t('reports.reportTitle')}
            value={title}
            maxLength={100}
            onChange={(e) => setTitle(e.target.value)}
            placeholder={name}
          />
        </div>
        <Select
          label={t('central.reports.scope')}
          value={group}
          onChange={(e) => setGroup(e.target.value)}
          options={[
            { value: '', label: t('central.reports.wholeFleet') },
            ...groups.map((g) => ({
              value: g.id,
              label: t('central.reports.inGroup', { name: g.name }),
            })),
          ]}
        />
        {inScope.length > 0 && (
          <CheckList
            label={t('central.reports.devices')}
            options={inScope.map((d) => ({ value: d.id, label: d.name }))}
            value={deviceIds.filter((id) => inScope.some((d) => d.id === id))}
            onChange={setDeviceIds}
            emptyLabel={t('central.reports.allDevices')}
          />
        )}
        <CheckList
          label={t('reports.sections')}
          options={FLEET_SECTIONS.map((s) => ({ value: s, label: sectionLabel(s) }))}
          value={sections}
          onChange={setSections}
          emptyLabel={t('reports.allSections')}
        />
        <Input
          label={t('reports.clients')}
          hint={t('reports.clientsHint')}
          value={clients}
          onChange={(e) => setClients(e.target.value)}
          placeholder="10.0.0.0/24, 192.168.1.20"
          error={clientsErr}
        />
        <div className="gc-form__row">
          <Input
            label={t('reports.users')}
            hint={t('reports.usersHint')}
            value={users}
            onChange={(e) => setUsers(e.target.value)}
          />
          <Input
            label={t('reports.zones')}
            hint={t('central.reports.zonesHint')}
            value={zones}
            onChange={(e) => setZones(e.target.value)}
          />
        </div>
        <Input
          label={t('reports.top')}
          hint={t('reports.topHint')}
          inputMode="numeric"
          value={top}
          placeholder="10"
          onChange={(e) => setTop(e.target.value.trim())}
          error={topErr}
        />
        <div className="gc-form__row">
          <Select
            label={t('reports.schedule')}
            value={schedule}
            onChange={(e) => setSchedule(e.target.value as ReportTemplateInput['schedule'])}
            options={[
              { value: '', label: t('reports.onDemand') },
              { value: 'daily', label: t('reports.every.daily') },
              { value: 'weekly', label: t('reports.every.weekly') },
              { value: 'monthly', label: t('reports.every.monthly') },
            ]}
          />
          <Input
            label={t('central.reports.timezone')}
            hint={t('central.reports.timezoneHint')}
            value={timezone}
            onChange={(e) => setTimezone(e.target.value)}
          />
        </div>
        <CheckList
          label={t('reports.formats')}
          options={[
            { value: 'pdf', label: 'PDF' },
            { value: 'csv', label: t('reports.csvFiles') },
          ]}
          value={formats}
          onChange={setFormats}
        />
        {email.length > 0 ? (
          <CheckList
            label={t('central.reports.channels')}
            options={email.map((c) => ({
              value: c.id,
              label: `${c.name} (${((c.config.to as string[] | undefined) ?? []).join(', ')})`,
            }))}
            value={channelIds}
            onChange={setChannelIds}
          />
        ) : (
          <p className="gc-note">{t('central.reports.noChannels')}</p>
        )}
        {schedule && (
          <>
            <Checkbox
              label={t('reports.pause')}
              checked={paused}
              onChange={(e) => setPaused(e.target.checked)}
            />
            <p className="gc-note">{t('central.reports.scheduleNote')}</p>
          </>
        )}
        {noChannel && <Alert tone="warning">{t('central.reports.needChannel')}</Alert>}
      </div>
    </Dialog>
  )
}

function DownloadDialog({ report, onClose }: { report: CentralReport; onClose: () => void }) {
  const [period, setPeriod] = useState<string>(report.schedule || 'weekly')
  const [date, setDate] = useState('')
  const run = useMutation({
    mutationFn: (format: 'pdf' | 'csv') =>
      api.runReportTemplate(report.id, { period, date: date || undefined, format }),
    onSuccess: ({ blob, name }) => saveBlob(blob, name),
  })
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('reports.downloadNamed', { name: report.title || report.name })}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.close')}
          </Button>
          <Button onClick={() => run.mutate('csv')} disabled={run.isPending}>
            {t('reports.downloadCsv')}
          </Button>
          <Button variant="primary" onClick={() => run.mutate('pdf')} disabled={run.isPending}>
            {t('reports.downloadPdf')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {run.error && <Alert tone="danger">{errorMessage(run.error)}</Alert>}
        {run.isPending && <Alert tone="info">{t('reports.generating')}</Alert>}
        <div className="gc-form__row">
          <Select
            label={t('reports.period')}
            value={period}
            onChange={(e) => setPeriod(e.target.value)}
            options={(['daily', 'weekly', 'monthly'] as const).map((p) => ({
              value: p,
              label: t(`reports.periodKind.${p}`),
            }))}
          />
          <Input
            label={t('reports.date')}
            hint={t('central.reports.dateHint', { tz: report.timezone })}
            type="date"
            value={date}
            onChange={(e) => setDate(e.target.value)}
          />
        </div>
      </div>
    </Dialog>
  )
}

/** Fleet reports: templates over the whole fleet, a group or chosen appliances (ADR-0116). */
export function Reports() {
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const list = useQuery({ queryKey: ['central', 'report-templates'], queryFn: api.reportTemplates })
  const groups = useQuery({ queryKey: ['central', 'groups'], queryFn: api.groups })
  const channels = useQuery({ queryKey: ['central', 'alert-channels'], queryFn: api.alertChannels })
  const [editing, setEditing] = useState<CentralReport | 'new' | null>(null)
  const [download, setDownload] = useState<CentralReport | null>(null)
  const [deleting, setDeleting] = useState<CentralReport | null>(null)
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const operator = can(me, 'operator')
  const refresh = () => void qc.invalidateQueries({ queryKey: ['central', 'report-templates'] })
  const onError = (e: unknown) => {
    setNotice({ tone: 'danger', text: errorMessage(e) })
    refresh()
  }
  const send = useMutation({
    mutationFn: (r: CentralReport) => api.sendReportTemplate(r.id),
    onSuccess: (out) => {
      setNotice({
        tone: 'success',
        text: t('central.reports.sent', { period: out.period, n: out.channels }),
      })
      refresh()
    },
    onError,
  })
  const del = useMutation({
    mutationFn: (r: CentralReport) => api.deleteReportTemplate(r.id),
    onSuccess: () => {
      setDeleting(null)
      refresh()
    },
    onError: (e) => {
      setDeleting(null)
      onError(e)
    },
  })
  const gs = groups.data ?? []

  const cols: Column<CentralReport>[] = [
    {
      id: 'report',
      header: t('reports.report'),
      accessor: (r) => r.title || r.name,
      sortable: true,
      cell: (r) => (
        <>
          <strong>{r.title || r.name}</strong>
          <div className="gc-note">{describeContent(r)}</div>
        </>
      ),
    },
    {
      id: 'scope',
      header: t('central.reports.scope'),
      accessor: (r) => describeScope(r, gs),
    },
    {
      id: 'schedule',
      header: t('reports.schedule'),
      accessor: (r) => r.schedule,
      cell: (r) =>
        !r.schedule ? (
          t('reports.onDemand')
        ) : (
          <>
            {t(`reports.every.${r.schedule}`)} <span className="gc-note">({r.timezone})</span>{' '}
            {r.paused && <Badge tone="neutral">{t('reports.paused')}</Badge>}
          </>
        ),
    },
    {
      id: 'delivery',
      header: t('reports.delivery'),
      accessor: (r) => r.last_sent_at ?? '',
      cell: (r) =>
        r.last_error ? (
          <span title={r.last_error}>
            <Badge tone="danger">{t('reports.failed')}</Badge>
          </span>
        ) : r.last_sent_at ? (
          t('reports.lastSent', { period: r.last_period, t: formatDateTime(r.last_sent_at) })
        ) : r.schedule ? (
          t('reports.notYet')
        ) : (
          ''
        ),
    },
    {
      id: 'actions',
      header: '',
      accessor: (r) => r.id,
      cell: (r) => (
        <>
          <Button size="sm" variant="ghost" onClick={() => setDownload(r)}>
            {t('reports.download')}
          </Button>
          {operator && (
            <>
              <Button
                size="sm"
                variant="ghost"
                onClick={() => send.mutate(r)}
                disabled={send.isPending || r.channel_ids.length === 0}
                title={r.channel_ids.length === 0 ? t('central.reports.noChannelSet') : undefined}
              >
                {t('reports.sendNow')}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setEditing(r)}>
                {t('central.config.edit')}
              </Button>
              <Button size="sm" variant="danger" onClick={() => setDeleting(r)}>
                {t('central.config.delete')}
              </Button>
            </>
          )}
        </>
      ),
    },
  ]
  return (
    <>
      <PageHeader title={t('central.reports.title')} subtitle={t('central.reports.subtitle')} />
      {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
      {list.data?.some((r) => r.last_error) && (
        <Alert tone="warning">
          {list.data
            .filter((r) => r.last_error)
            .map((r) => `${r.title || r.name}: ${r.last_error}`)
            .join(' · ')}
        </Alert>
      )}
      <Card
        flush
        title={t('reports.title')}
        actions={
          operator && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('reports.add')}
            </Button>
          )
        }
      >
        <DataTable
          columns={cols}
          rows={list.data ?? []}
          rowKey={(r) => r.id}
          loading={list.isLoading}
          caption={t('reports.title')}
          emptyMessage={t('central.reports.none')}
        />
      </Card>
      <p className="gc-note">{t('central.reports.note')}</p>
      {editing && (
        <ReportDialog
          report={editing === 'new' ? null : editing}
          names={(list.data ?? []).map((r) => r.name)}
          groups={gs}
          channels={channels.data ?? []}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null)
            refresh()
          }}
        />
      )}
      {download && <DownloadDialog report={download} onClose={() => setDownload(null)} />}
      {deleting && (
        <Dialog
          open
          onClose={() => setDeleting(null)}
          title={t('central.reports.deleteNamed', { name: deleting.title || deleting.name })}
          closeLabel={t('common.close')}
          actions={
            <>
              <Button variant="ghost" onClick={() => setDeleting(null)}>
                {t('common.cancel')}
              </Button>
              <Button
                variant="danger"
                onClick={() => del.mutate(deleting)}
                disabled={del.isPending}
              >
                {t('central.config.delete')}
              </Button>
            </>
          }
        >
          <p>{t('central.reports.deleteNote')}</p>
        </Dialog>
      )}
    </>
  )
}
