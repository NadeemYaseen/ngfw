import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Dialog,
  PageHeader,
  Select,
  StatTile,
  Textarea,
} from '../../design/components'
import type { BadgeTone, Column } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { can } from '../access'
import { api } from '../api'
import type { CentralLicense, LicenseAssignment, LicenseState } from '../api'
import { useCentralAuth } from '../auth'

const TONE: Record<LicenseState, BadgeTone> = {
  unlicensed: 'neutral',
  not_yet_valid: 'warning',
  valid: 'success',
  expiring: 'warning',
  grace: 'danger',
  expired: 'danger',
}

function StateBadge({ state }: { state: LicenseState }) {
  return <Badge tone={TONE[state]}>{t(`license.state.${state}` as MessageKey)}</Badge>
}

/** Central › Licences (DOC-04, ADR-0132): upload, capacity, assignment to appliances. */
export function Licenses() {
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const admin = !!me && can(me, 'admin')
  const status = useQuery({ queryKey: ['central', 'licensing'], queryFn: api.licensing })
  const licenses = useQuery({ queryKey: ['central', 'licenses'], queryFn: api.licenses })
  const assignments = useQuery({
    queryKey: ['central', 'license-assignments'],
    queryFn: api.licenseAssignments,
  })
  const devices = useQuery({ queryKey: ['central', 'devices'], queryFn: api.devices })
  const [notice, setNotice] = useState<string | null>(null)
  const [upload, setUpload] = useState(false)
  const [text, setText] = useState('')
  const [assign, setAssign] = useState(false)
  const [device, setDevice] = useState('')
  const [licence, setLicence] = useState('')
  const refresh = () => {
    setNotice(null)
    for (const k of ['licensing', 'licenses', 'license-assignments']) {
      void qc.invalidateQueries({ queryKey: ['central', k] })
    }
  }
  const add = useMutation({
    mutationFn: () => api.addLicense(text.trim()),
    onSuccess: () => {
      setUpload(false)
      setText('')
      refresh()
    },
  })
  const del = useMutation({
    mutationFn: api.deleteLicense,
    onSuccess: refresh,
    onError: (e) => setNotice(errorMessage(e)),
  })
  const doAssign = useMutation({
    mutationFn: () => api.assignLicense(device, licence),
    onSuccess: () => {
      setAssign(false)
      refresh()
    },
  })
  const unassign = useMutation({
    mutationFn: api.unassignLicense,
    onSuccess: refresh,
    onError: (e) => setNotice(errorMessage(e)),
  })
  const st = status.data

  const licenceColumns: Column<CentralLicense>[] = [
    {
      id: 'id',
      header: t('central.licenses.id'),
      accessor: (l) => l.id,
      sortable: true,
      cell: (l) => (
        <>
          <span className="mono">{l.id}</span>{' '}
          {(l.dev || l.dev_key) && <Badge tone="warning">{t('central.licenses.dev')}</Badge>}
        </>
      ),
    },
    { id: 'customer', header: t('central.licenses.customer'), accessor: (l) => l.customer },
    {
      id: 'kind',
      header: t('central.licenses.kind'),
      accessor: (l) => l.kind,
      cell: (l) => `${t(`license.kind.${l.kind}` as MessageKey)} · ${l.tier}`,
    },
    {
      id: 'seats',
      header: t('central.licenses.seats'),
      accessor: (l) => l.assigned,
      cell: (l) => `${l.assigned}/${l.appliances}`,
    },
    {
      id: 'expires',
      header: t('central.licenses.expires'),
      accessor: (l) => l.expires_at,
      sortable: true,
      cell: (l) => l.expires_at.slice(0, 10),
    },
    {
      id: 'state',
      header: t('central.licenses.state'),
      accessor: (l) => l.status.state,
      cell: (l) => <StateBadge state={l.status.state} />,
    },
    ...(admin
      ? [
          {
            id: 'actions',
            header: '',
            accessor: (l: CentralLicense) => l.id,
            cell: (l: CentralLicense) => (
              <Button
                size="sm"
                variant="danger"
                onClick={() => del.mutate(l.id)}
                disabled={del.isPending || l.assigned > 0}
              >
                {t('central.licenses.delete')}
              </Button>
            ),
          },
        ]
      : []),
  ]
  const assignmentColumns: Column<LicenseAssignment>[] = [
    {
      id: 'device',
      header: t('central.licenses.device'),
      accessor: (a) => a.device_name,
      sortable: true,
    },
    {
      id: 'licence',
      header: t('central.licenses.id'),
      accessor: (a) => a.license_id,
      cell: (a) => <span className="mono">{a.license_id}</span>,
    },
    {
      id: 'at',
      header: t('central.licenses.assignedAt'),
      accessor: (a) => a.assigned_at,
      cell: (a) => `${formatDateTime(a.assigned_at)} · ${a.assigned_by}`,
    },
    ...(admin
      ? [
          {
            id: 'actions',
            header: '',
            accessor: (a: LicenseAssignment) => a.device_id,
            cell: (a: LicenseAssignment) => (
              <Button
                size="sm"
                onClick={() => unassign.mutate(a.device_id)}
                disabled={unassign.isPending}
              >
                {t('central.licenses.unassign')}
              </Button>
            ),
          },
        ]
      : []),
  ]
  const usable = (licenses.data ?? []).filter(
    (l) => l.status.state !== 'expired' && l.assigned < l.appliances,
  )

  return (
    <>
      <PageHeader
        title={t('central.licenses.title')}
        subtitle={t('central.licenses.subtitle')}
        actions={
          admin && (
            <>
              <Button
                onClick={() => {
                  setDevice(devices.data?.[0]?.id ?? '')
                  setLicence(usable[0]?.id ?? '')
                  doAssign.reset()
                  setAssign(true)
                }}
                disabled={usable.length === 0}
              >
                {t('central.licenses.assign')}
              </Button>
              <Button
                variant="primary"
                onClick={() => {
                  add.reset()
                  setUpload(true)
                }}
              >
                {t('central.licenses.upload')}
              </Button>
            </>
          )
        }
      />
      {status.isError && <Alert tone="danger">{errorMessage(status.error)}</Alert>}
      {notice && <Alert tone="danger">{notice}</Alert>}
      {st?.warnings.map((w) => (
        <Alert key={w} tone={st.enforced ? 'warning' : 'info'}>
          {w}
        </Alert>
      ))}
      {st && (
        <div className="gc-grid gc-grid--stats">
          <StatTile label={t('central.licenses.state')} value={<StateBadge state={st.state} />} />
          <StatTile
            label={t('central.licenses.capacity')}
            value={st.capacity ?? t('central.licenses.unlimited')}
          />
          <StatTile label={t('central.licenses.managed')} value={st.managed} />
          <StatTile label={t('central.licenses.withoutLicence')} value={st.unlicensed} />
        </div>
      )}
      <p className="gc-note">{t('central.licenses.traffic')}</p>
      <Card flush>
        <DataTable
          columns={licenceColumns}
          rows={licenses.data ?? []}
          rowKey={(l) => l.id}
          loading={licenses.isLoading}
          caption={t('central.licenses.title')}
          emptyMessage={t('central.licenses.empty')}
        />
      </Card>
      <Card flush title={t('central.licenses.assignments')}>
        <DataTable
          columns={assignmentColumns}
          rows={assignments.data ?? []}
          rowKey={(a) => a.device_id}
          loading={assignments.isLoading}
          caption={t('central.licenses.assignments')}
          emptyMessage={t('central.licenses.noAssignments')}
        />
      </Card>
      <Dialog
        open={upload}
        title={t('central.licenses.upload')}
        onClose={() => setUpload(false)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setUpload(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              onClick={() => add.mutate()}
              disabled={add.isPending || !text.trim()}
            >
              {t('central.licenses.upload')}
            </Button>
          </>
        }
      >
        {add.isError && <Alert tone="danger">{errorMessage(add.error)}</Alert>}
        <p className="gc-note">{t('central.licenses.uploadHelp')}</p>
        <label>
          {t('central.licenses.file')}{' '}
          <input
            type="file"
            accept=".lic,.json,application/json,text/plain"
            aria-label={t('central.licenses.file')}
            onChange={(e) => {
              const f = e.target.files?.[0]
              if (f) void f.text().then(setText)
            }}
          />
        </label>
        <Textarea
          label={t('central.licenses.text')}
          value={text}
          onChange={(e) => setText(e.target.value)}
          rows={6}
        />
      </Dialog>
      <Dialog
        open={assign}
        title={t('central.licenses.assign')}
        onClose={() => setAssign(false)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setAssign(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              onClick={() => doAssign.mutate()}
              disabled={doAssign.isPending || !device || !licence}
            >
              {t('central.licenses.assign')}
            </Button>
          </>
        }
      >
        {doAssign.isError && <Alert tone="danger">{errorMessage(doAssign.error)}</Alert>}
        <p className="gc-note">{t('central.licenses.assignHelp')}</p>
        <Select
          label={t('central.licenses.device')}
          value={device}
          onChange={(e) => setDevice(e.target.value)}
          options={(devices.data ?? []).map((d) => ({ value: d.id, label: d.name }))}
        />
        <Select
          label={t('central.licenses.id')}
          value={licence}
          onChange={(e) => setLicence(e.target.value)}
          options={usable.map((l) => ({
            value: l.id,
            label: `${l.id} (${l.assigned}/${l.appliances})`,
          }))}
        />
      </Dialog>
    </>
  )
}
