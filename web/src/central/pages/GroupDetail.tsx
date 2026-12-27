import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link, useParams } from 'react-router'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Dialog,
  Input,
  PageHeader,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from '../../pages/system/util'
import { can } from '../access'
import { api } from '../api'
import type { DeployResult, Device } from '../api'
import { useCentralAuth } from '../auth'
import { AssignmentCard } from './AssignmentCard'
import { ConfigRolloutsCard } from './ConfigRollouts'
import { configBadge } from './deviceState'

/** One group: its configuration assignment, its devices and a group-wide deploy. */
export function GroupDetail() {
  const { id = '' } = useParams()
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const writable = can(me, 'operator', id)
  const groups = useQuery({ queryKey: ['central', 'groups'], queryFn: api.groups })
  const devices = useQuery({ queryKey: ['central', 'devices'], queryFn: api.devices })
  const [open, setOpen] = useState(false)
  const [message, setMessage] = useState('')
  const [results, setResults] = useState<DeployResult[] | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const deploy = useMutation({
    mutationFn: () => api.groupDeploy(id, message.trim()),
    onSuccess: (r) => {
      setResults(r)
      setOpen(false)
      setMessage('')
      void qc.invalidateQueries({ queryKey: ['central', 'devices'] })
    },
    onError: (e) => setNotice(errorMessage(e)),
  })
  const group = groups.data?.find((g) => g.id === id)
  const members = (devices.data ?? []).filter((d) => d.group_id === id)
  const overridden = members.filter((d) => d.local_override).length
  const columns: Column<Device>[] = [
    {
      id: 'name',
      header: t('central.devices.name'),
      accessor: (d) => d.name,
      sortable: true,
      cell: (d) => <Link to={`/devices/${d.id}`}>{d.name}</Link>,
    },
    {
      id: 'config',
      header: t('central.devices.config'),
      accessor: (d) => d.config.status,
      cell: (d) => {
        const b = configBadge(d)
        return <Badge tone={b.tone}>{b.label}</Badge>
      },
    },
  ]
  const resultColumns: Column<DeployResult>[] = [
    { id: 'name', header: t('central.devices.name'), accessor: (r) => r.name },
    {
      id: 'result',
      header: t('central.groups.result'),
      accessor: (r) => (r.error ? 1 : 0),
      cell: (r) =>
        r.error ? (
          <Badge tone="danger">{r.error}</Badge>
        ) : (
          <Badge tone="success">
            {t('central.config.pending', { n: r.version?.version ?? 0 })}
          </Badge>
        ),
    },
  ]
  return (
    <>
      <PageHeader
        title={group?.name ?? t('common.loading')}
        subtitle={<Link to="/groups">{t('central.groups.title')}</Link>}
        actions={
          writable && (
            <Button variant="primary" onClick={() => setOpen(true)} disabled={members.length === 0}>
              {t('central.groups.deploy')}
            </Button>
          )
        }
      />
      {notice && <Alert tone="danger">{notice}</Alert>}
      {results && (
        <Card title={t('central.groups.deployResults')} flush>
          <DataTable
            columns={resultColumns}
            rows={results}
            rowKey={(r) => r.device_id}
            caption={t('central.groups.deployResults')}
          />
        </Card>
      )}
      <div className="gc-grid gc-grid--2">
        <AssignmentCard scope="group" id={id} writable={writable} />
        <Card title={t('central.groups.members')} flush>
          <DataTable
            columns={columns}
            rows={members}
            rowKey={(d) => d.id}
            loading={devices.isLoading}
            caption={t('central.groups.members')}
            emptyMessage={t('central.groups.noMembers')}
          />
        </Card>
      </div>
      <ConfigRolloutsCard groupId={id} writable={writable} members={members.length} />
      <Dialog
        open={open}
        title={t('central.groups.deployTitle', { name: group?.name ?? '' })}
        onClose={() => setOpen(false)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              onClick={() => deploy.mutate()}
              disabled={deploy.isPending || !message.trim()}
            >
              {t('central.deploy.submit')}
            </Button>
          </>
        }
      >
        <p>{t('central.groups.deployHelp', { n: members.length })}</p>
        {overridden > 0 && (
          <Alert tone="warning">{t('central.override.groupWarning', { n: overridden })}</Alert>
        )}
        <Input
          label={t('central.deploy.message')}
          value={message}
          onChange={(e) => setMessage(e.target.value)}
          maxLength={512}
          required
        />
      </Dialog>
    </>
  )
}
