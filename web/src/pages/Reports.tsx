import { useState } from 'react'
import { useMutation, useQuery } from '@tanstack/react-query'
import { compact, ptr } from '../api/appconfig'
import type { ApplianceConfig, PatchOp } from '../api/appconfig'
import { saveBlob } from '../api/client'
import { reports } from '../api/endpoints'
import type { ReportDelivery, ReportTemplate } from '../api/types'
import { useWorkingConfig } from '../api/hooks'
import { useAuth } from '../auth/AuthProvider'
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
} from '../design/components'
import type { Column } from '../design/components'
import { formatTime, t } from '../i18n'
import type { MessageKey } from '../i18n'
import { CandidateBanner, problemsUnder, RowProblems, useCanEdit, useSave } from './network/shared'
import { errorMessage } from './system/util'

/** Report sections, in report order (appconfig.ReportSections). */
const SECTIONS = [
  'bandwidth',
  'clients',
  'users',
  'applications',
  'categories',
  'sites',
  'blocked',
  'threats',
  'vpn_users',
] as const
const NAME_RE = /^[a-zA-Z0-9_-]{1,32}$/
const EMAIL_RE = /^[^\s@<>]+@[^\s@<>]+$/

type Config = ApplianceConfig & {
  telemetry?: { reports?: ReportTemplate[]; [k: string]: unknown }
  system: ApplianceConfig['system'] & { notifications?: { email?: { to?: string[] } } }
}

interface Row {
  index: number
  report: ReportTemplate
  delivery?: ReportDelivery
}

const split = (s: string) =>
  s
    .split(/[\s,;]+/)
    .map((x) => x.trim())
    .filter(Boolean)

/** Reports: saved templates, run on demand or mailed on a schedule (TEL-15, ADR-0111). */
export function Reports() {
  const working = useWorkingConfig()
  const canEdit = useCanEdit()
  const { can } = useAuth()
  const status = useQuery({
    queryKey: ['reports', 'status'],
    queryFn: reports.status,
    retry: false,
  })
  const [editing, setEditing] = useState<Row | 'new' | null>(null)
  const [downloading, setDownloading] = useState<ReportTemplate | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const del = useSave()
  const send = useMutation({
    mutationFn: reports.send,
    onSuccess: (r) => setNotice(t('reports.sent', { period: r.period, to: r.to.join(', ') })),
    onError: () => setNotice(null),
  })
  if (!working.data) return null
  const cfg = working.data.config as Config
  const list = cfg.telemetry?.reports ?? []
  const problems = working.data.problems ?? []
  const delivery = new Map((status.data?.reports ?? []).map((d) => [d.name, d]))
  const rows: Row[] = list.map((report, index) => ({
    index,
    report,
    delivery: delivery.get(report.name),
  }))
  const zones = (cfg.policy?.zones ?? []).map((z) => z.name)
  const mailTo = cfg.system.notifications?.email?.to

  const columns: Column<Row>[] = [
    {
      id: 'name',
      header: t('reports.report'),
      accessor: (r) => r.report.title || r.report.name,
      cell: (r) => (
        <div>
          <strong>{r.report.title || r.report.name}</strong>
          <div className="gc-muted">{describe(r.report)}</div>
        </div>
      ),
    },
    {
      id: 'schedule',
      header: t('reports.schedule'),
      accessor: (r) => r.report.schedule ?? '',
      cell: (r) =>
        !r.report.schedule ? (
          t('reports.onDemand')
        ) : r.report.disabled ? (
          <Badge tone="neutral">{t('reports.paused')}</Badge>
        ) : (
          <div>
            {t(`reports.every.${r.report.schedule}` as MessageKey)}
            <div className="gc-muted">
              {(r.report.to?.length ? r.report.to : (mailTo ?? [])).join(', ')}
            </div>
          </div>
        ),
    },
    {
      id: 'delivery',
      header: t('reports.delivery'),
      accessor: (r) => r.delivery?.last_sent ?? '',
      cell: (r) => {
        const d = r.delivery
        if (!d) return '—'
        return (
          <div>
            {d.last_error ? (
              <Badge tone="danger">{t('reports.failed')}</Badge>
            ) : d.last_sent ? (
              t('reports.lastSent', { period: d.last_period ?? '', t: formatTime(d.last_sent) })
            ) : (
              t('reports.notYet')
            )}
            {d.last_error && <div className="gc-field__error">{d.last_error}</div>}
            {d.next_due && (
              <div className="gc-muted">{t('reports.nextDue', { t: formatTime(d.next_due) })}</div>
            )}
          </div>
        )
      },
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems problems={problemsUnder(problems, ptr('telemetry', 'reports', r.index))} />
      ),
    },
    {
      id: 'actions',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) => {
        const name = r.report.title || r.report.name
        return (
          <span className="gc-toolbar" style={{ marginBottom: 0 }}>
            <Button
              size="sm"
              onClick={() => setDownloading(r.report)}
              aria-label={t('reports.downloadNamed', { name })}
            >
              {t('reports.download')}
            </Button>
            {can('config:write') && (
              <Button
                size="sm"
                onClick={() => {
                  setNotice(null)
                  send.mutate(r.report.name)
                }}
                disabled={send.isPending}
                aria-label={t('reports.sendNamed', { name })}
              >
                {t('reports.sendNow')}
              </Button>
            )}
            {canEdit && (
              <>
                <Button
                  size="sm"
                  onClick={() => setEditing(r)}
                  aria-label={t('network.editNamed', { name })}
                >
                  {t('network.edit')}
                </Button>
                <Button
                  size="sm"
                  variant="danger"
                  aria-label={t('network.deleteNamed', { name })}
                  onClick={() =>
                    del.save([
                      {
                        op: 'test',
                        path: ptr('telemetry', 'reports', r.index, 'name'),
                        value: r.report.name,
                      },
                      { op: 'remove', path: ptr('telemetry', 'reports', r.index) },
                    ])
                  }
                >
                  {t('common.delete')}
                </Button>
              </>
            )}
          </span>
        )
      },
    },
  ]

  const addOps = (rep: ReportTemplate): PatchOp[] =>
    !cfg.telemetry
      ? [{ op: 'add', path: '/telemetry', value: { reports: [rep] } }]
      : !cfg.telemetry.reports
        ? [{ op: 'add', path: '/telemetry/reports', value: [rep] }]
        : [{ op: 'add', path: '/telemetry/reports/-', value: rep }]

  return (
    <>
      <PageHeader title={t('nav.reports')} subtitle={t('reports.subtitle')} />
      <div className="gc-stack">
        <CandidateBanner working={working.data} />
        {del.error && <Alert tone="danger">{del.error}</Alert>}
        {send.error && <Alert tone="danger">{errorMessage(send.error)}</Alert>}
        {notice && <Alert tone="success">{notice}</Alert>}
        {status.error && <Alert tone="warning">{t('reports.unavailable')}</Alert>}
        <Card
          title={t('reports.title')}
          subtitle={t('reports.cardSubtitle')}
          actions={
            canEdit && (
              <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
                {t('reports.add')}
              </Button>
            )
          }
        >
          <DataTable
            columns={columns}
            rows={rows}
            rowKey={(r) => r.report.name + r.index}
            caption={t('reports.title')}
            emptyMessage={t('reports.none')}
          />
          <p className="gc-note">{t('reports.note')}</p>
        </Card>
      </div>
      {editing && (
        <ReportDialog
          row={editing === 'new' ? null : editing}
          names={list.map((r) => r.name)}
          zones={zones}
          hasMail={!!mailTo}
          addOps={addOps}
          onClose={() => setEditing(null)}
        />
      )}
      {downloading && <DownloadDialog report={downloading} onClose={() => setDownloading(null)} />}
    </>
  )
}

function describe(r: ReportTemplate): string {
  const parts = [
    r.sections?.length
      ? r.sections.map((s) => t(`reports.section.${s}` as MessageKey)).join(', ')
      : t('reports.allSections'),
  ]
  if (r.clients?.length) parts.push(t('reports.forClients', { list: r.clients.join(', ') }))
  if (r.users?.length) parts.push(t('reports.forUsers', { list: r.users.join(', ') }))
  if (r.zones?.length) parts.push(t('reports.forZones', { list: r.zones.join(', ') }))
  return parts.join(' · ')
}

function clientError(s: string): boolean {
  const v4 = /^(\d{1,3})(\.\d{1,3}){3}(\/\d{1,2})?$/
  const v6 = /^[0-9a-fA-F:]+(\/\d{1,3})?$/
  return !(v4.test(s) || (s.includes(':') && v6.test(s)))
}

function ReportDialog({
  row,
  names,
  zones,
  hasMail,
  addOps,
  onClose,
}: {
  row: Row | null
  names: string[]
  zones: string[]
  hasMail: boolean
  addOps: (r: ReportTemplate) => PatchOp[]
  onClose: () => void
}) {
  const r = row?.report
  const [name, setName] = useState(r?.name ?? '')
  const [title, setTitle] = useState(r?.title ?? '')
  const [sections, setSections] = useState<string[]>(r?.sections ?? [])
  const [clients, setClients] = useState((r?.clients ?? []).join(', '))
  const [users, setUsers] = useState((r?.users ?? []).join(', '))
  const [zoneSel, setZoneSel] = useState<string[]>(r?.zones ?? [])
  const [top, setTop] = useState(r?.top ? String(r.top) : '')
  const [schedule, setSchedule] = useState<string>(r?.schedule ?? '')
  const [formats, setFormats] = useState<string[]>(r?.formats ?? ['pdf'])
  const [to, setTo] = useState((r?.to ?? []).join(', '))
  const [paused, setPaused] = useState(!!r?.disabled)
  const { save, busy, error } = useSave(onClose)

  const nameErr = !name
    ? undefined
    : !NAME_RE.test(name)
      ? t('reports.badName')
      : names.some((n, i) => n === name && i !== row?.index)
        ? t('reports.dupName')
        : undefined
  const clientsErr = split(clients).some(clientError) ? t('reports.badClients') : undefined
  const topErr =
    top && (!/^\d+$/.test(top) || +top < 1 || +top > 100) ? t('reports.badTop') : undefined
  const toErr = split(to).some((a) => !EMAIL_RE.test(a)) ? t('reports.badTo') : undefined
  const noMail = !!schedule && !paused && !hasMail
  const invalid =
    !name || !!nameErr || !!clientsErr || !!topErr || !!toErr || noMail || formats.length === 0

  const submit = () => {
    const rep: ReportTemplate = compact({
      name,
      title: title.trim() || undefined,
      sections: sections.length ? SECTIONS.filter((s) => sections.includes(s)) : undefined,
      clients: split(clients).length ? split(clients) : undefined,
      users: split(users).length ? split(users) : undefined,
      zones: zoneSel.length ? zoneSel : undefined,
      top: top ? Number(top) : undefined,
      schedule: (schedule || undefined) as ReportTemplate['schedule'],
      formats:
        formats.length === 1 && formats[0] === 'pdf'
          ? undefined
          : (formats as ReportTemplate['formats']),
      to: split(to).length ? split(to) : undefined,
      disabled: paused || undefined,
    })
    if (row) {
      save([
        {
          op: 'test',
          path: ptr('telemetry', 'reports', row.index, 'name'),
          value: row.report.name,
        },
        { op: 'replace', path: ptr('telemetry', 'reports', row.index), value: rep },
      ])
    } else {
      save(addOps(rep))
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={row ? t('network.editNamed', { name: row.report.name }) : t('reports.add')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || invalid}>
            {t('network.saveToCandidate')}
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
            disabled={!!row}
          />
          <Input
            label={t('reports.reportTitle')}
            value={title}
            maxLength={100}
            onChange={(e) => setTitle(e.target.value)}
            placeholder={name}
          />
        </div>
        <CheckList
          label={t('reports.sections')}
          options={SECTIONS.map((s) => ({
            value: s,
            label: t(`reports.section.${s}` as MessageKey),
          }))}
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
        <Input
          label={t('reports.users')}
          hint={t('reports.usersHint')}
          value={users}
          onChange={(e) => setUsers(e.target.value)}
        />
        {zones.length > 0 && (
          <CheckList
            label={t('reports.zones')}
            options={zones.map((z) => ({ value: z }))}
            value={zoneSel}
            onChange={setZoneSel}
            emptyLabel={t('reports.allZones')}
          />
        )}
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
            onChange={(e) => setSchedule(e.target.value)}
            options={[
              { value: '', label: t('reports.onDemand') },
              { value: 'daily', label: t('reports.every.daily') },
              { value: 'weekly', label: t('reports.every.weekly') },
              { value: 'monthly', label: t('reports.every.monthly') },
            ]}
          />
          <CheckList
            label={t('reports.formats')}
            options={[
              { value: 'pdf', label: 'PDF' },
              { value: 'csv', label: t('reports.csvFiles') },
            ]}
            value={formats}
            onChange={setFormats}
          />
        </div>
        {schedule && (
          <>
            <Input
              label={t('reports.to')}
              hint={t('reports.toHint')}
              value={to}
              onChange={(e) => setTo(e.target.value)}
              error={toErr}
            />
            <Checkbox
              label={t('reports.pause')}
              checked={paused}
              onChange={(e) => setPaused(e.target.checked)}
            />
            <p className="gc-note">{t('reports.scheduleNote')}</p>
          </>
        )}
        {noMail && <Alert tone="warning">{t('reports.noMail')}</Alert>}
      </div>
    </Dialog>
  )
}

function DownloadDialog({ report, onClose }: { report: ReportTemplate; onClose: () => void }) {
  const [period, setPeriod] = useState<string>(report.schedule ?? 'weekly')
  const [date, setDate] = useState('')
  const run = useMutation({
    mutationFn: (format: 'pdf' | 'csv') =>
      reports.run({ report, period, date: date || undefined, format }),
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
            hint={t('reports.dateHint')}
            type="date"
            value={date}
            onChange={(e) => setDate(e.target.value)}
          />
        </div>
      </div>
    </Dialog>
  )
}
