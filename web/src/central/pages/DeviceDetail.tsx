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
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { api } from '../api'
import type { ConfigVersion, Device, Preview } from '../api'
import { can } from '../access'
import { useCentralAuth } from '../auth'
import { AssignmentCard } from './AssignmentCard'
import { configBadge, haBadge, isOnline } from './deviceState'
import { OverrideNotice } from './OverrideNotice'

/** One device: identity and health, enrolment approval, configuration preview/deploy, versions. */
export function DeviceDetail() {
  const { id = '' } = useParams()
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const device = useQuery({
    queryKey: ['central', 'device', id],
    queryFn: () => api.device(id),
    refetchInterval: 15_000,
  })
  const versions = useQuery({
    queryKey: ['central', 'versions', id],
    queryFn: () => api.versions(id),
  })
  const [preview, setPreview] = useState<Preview | null>(null)
  const [message, setMessage] = useState('')
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['central', 'device', id] })
    void qc.invalidateQueries({ queryKey: ['central', 'versions', id] })
    void qc.invalidateQueries({ queryKey: ['central', 'devices'] })
  }
  const onError = (e: unknown) => setNotice({ tone: 'danger', text: errorMessage(e) })
  const approve = useMutation({ mutationFn: () => api.approve(id), onSuccess: refresh, onError })
  const doPreview = useMutation({
    mutationFn: () => api.preview(id),
    onSuccess: (p) => setPreview(p),
    onError,
  })
  const deploy = useMutation({
    mutationFn: () => api.deploy(id, message.trim()),
    onSuccess: (v) => {
      setPreview(null)
      setMessage('')
      setNotice({ tone: 'success', text: t('central.deploy.done', { n: v.version }) })
      refresh()
    },
    onError,
  })
  const redeploy = useMutation({
    mutationFn: (n: number) => api.redeploy(id, n, t('central.versions.rollbackMessage', { n })),
    onSuccess: (v) => {
      setNotice({ tone: 'success', text: t('central.deploy.done', { n: v.version }) })
      refresh()
    },
    onError,
  })

  const d = device.data
  if (device.isLoading) return <p className="gc-empty">{t('common.loading')}</p>
  if (!d) return <Alert tone="danger">{errorMessage(device.error)}</Alert>
  const operator = can(me, 'operator', d.group_id)
  const cfg = configBadge(d)
  const errors = (preview?.problems ?? []).filter((p) => p.severity === 'error')

  const columns: Column<ConfigVersion>[] = [
    {
      id: 'v',
      header: t('central.versions.version'),
      accessor: (v) => v.version,
      numeric: true,
      sortable: true,
    },
    { id: 'msg', header: t('central.versions.message'), accessor: (v) => v.message },
    { id: 'author', header: t('central.versions.author'), accessor: (v) => v.author },
    {
      id: 'when',
      header: t('central.versions.created'),
      accessor: (v) => v.created_at,
      cell: (v) => formatDateTime(v.created_at),
    },
    {
      id: 'state',
      header: '',
      accessor: (v) => v.version,
      cell: (v) =>
        v.version === d.config.applied_version ? (
          <Badge tone="success">{t('central.versions.running')}</Badge>
        ) : operator ? (
          <Button
            size="sm"
            variant="ghost"
            onClick={() => redeploy.mutate(v.version)}
            disabled={redeploy.isPending}
          >
            {t('central.versions.redeploy')}
          </Button>
        ) : null,
    },
  ]

  return (
    <>
      <PageHeader
        title={d.name}
        subtitle={<Link to="/devices">{t('central.devices.title')}</Link>}
        actions={
          <>
            {d.awaiting_approval && operator && (
              <Button
                variant="primary"
                onClick={() => approve.mutate()}
                disabled={approve.isPending}
              >
                {t('central.devices.approve')}
              </Button>
            )}
            {operator && (
              <Button onClick={() => doPreview.mutate()} disabled={doPreview.isPending}>
                {t('central.deploy.preview')}
              </Button>
            )}
          </>
        }
      />
      {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
      {d.local_override && <OverrideNotice o={d.local_override} />}
      <div className="gc-grid gc-grid--2">
        <Card title={t('central.device.identity')}>
          <dl className="gc-kv">
            <dt>{t('central.device.id')}</dt>
            <dd className="mono">{d.id}</dd>
            <dt>{t('central.device.serial')}</dt>
            <dd className="mono">{d.serial || '–'}</dd>
            <dt>{t('central.device.state')}</dt>
            <dd>
              {d.awaiting_approval ? (
                <Badge tone="warning">{t('central.devices.awaitingApproval')}</Badge>
              ) : (
                <Badge tone={isOnline(d) ? 'success' : 'danger'}>
                  {isOnline(d) ? t('central.devices.online') : t('central.devices.offline')}
                </Badge>
              )}
            </dd>
            <dt>{t('central.devices.lastSeen')}</dt>
            <dd>{formatDateTime(d.last_seen ?? undefined)}</dd>
            <dt>{t('central.devices.agent')}</dt>
            <dd className="mono">{d.agent_version || '–'}</dd>
            <dt>{t('central.device.cert')}</dt>
            <dd>{formatDateTime(d.cert_not_after ?? undefined)}</dd>
            <HARow d={d} />
            <dt>{t('central.device.health')}</dt>
            <dd>
              {d.health.healthy ? (
                <Badge tone="success">{t('central.device.healthy')}</Badge>
              ) : (
                <span>
                  {Object.entries(d.health.checks ?? {}).map(([k, v]) => (
                    <Badge key={k} tone="danger">{`${k}: ${v}`}</Badge>
                  ))}
                </span>
              )}
            </dd>
          </dl>
        </Card>
        <Card title={t('central.device.configuration')}>
          <dl className="gc-kv">
            <dt>{t('central.devices.config')}</dt>
            <dd>
              <Badge tone={cfg.tone}>{cfg.label}</Badge>
            </dd>
            <dt>{t('central.device.desired')}</dt>
            <dd>{d.config.desired_version || '–'}</dd>
            <dt>{t('central.device.applied')}</dt>
            <dd>{d.config.applied_version || '–'}</dd>
            {d.config.error && (
              <>
                <dt>{t('central.device.lastError')}</dt>
                <dd className="mono">{d.config.error}</dd>
              </>
            )}
          </dl>
          {d.config.drift && <Alert tone="warning">{t('central.config.driftHelp')}</Alert>}
        </Card>
      </div>
      <AssignmentCard scope="device" id={d.id} writable={operator} />
      <Card title={t('central.versions.title')} flush>
        <DataTable
          columns={columns}
          rows={versions.data ?? []}
          rowKey={(v) => String(v.version)}
          loading={versions.isLoading}
          caption={t('central.versions.title')}
          emptyMessage={t('central.versions.empty')}
          initialSort={{ column: 'v', dir: 'desc' }}
        />
      </Card>
      <Dialog
        open={preview !== null}
        title={t('central.deploy.title', { name: d.name })}
        onClose={() => setPreview(null)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setPreview(null)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              onClick={() => deploy.mutate()}
              disabled={deploy.isPending || errors.length > 0 || !message.trim()}
            >
              {t('central.deploy.submit')}
            </Button>
          </>
        }
      >
        {d.local_override && <Alert tone="warning">{t('central.override.deployWarning')}</Alert>}
        {errors.length > 0 && (
          <Alert tone="danger">
            {t('central.deploy.problems', { n: errors.length })}
            <ul>
              {errors.map((p) => (
                <li key={p.path + p.code}>
                  <span className="mono">{p.path}</span> {p.message}
                </li>
              ))}
            </ul>
          </Alert>
        )}
        {preview?.diff ? (
          preview.diff.unified ? (
            <pre className="gc-pre" aria-label={t('central.deploy.diff')}>
              {preview.diff.unified}
            </pre>
          ) : (
            <p>{t('central.deploy.noChanges')}</p>
          )
        ) : (
          <p>{t('central.deploy.first')}</p>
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

/** The device's part in an HA pair (ADR-0122): nothing for a standalone device. */
function HARow({ d }: { d: Device }) {
  const b = haBadge(d)
  if (!d.ha || !b) return null
  return (
    <>
      <dt>{t('central.ha.column')}</dt>
      <dd>
        <Badge tone={b.tone}>{b.label}</Badge>{' '}
        {d.ha.peer && (
          <span>
            {t('central.ha.peer')} <span className="mono">{d.ha.peer}</span>{' '}
          </span>
        )}
        {d.ha.sync_error ? (
          <Badge tone="danger">{t('central.ha.syncFailing', { error: d.ha.sync_error })}</Badge>
        ) : (
          d.ha.in_sync && <Badge tone="success">{t('central.ha.inSync')}</Badge>
        )}
      </dd>
    </>
  )
}
