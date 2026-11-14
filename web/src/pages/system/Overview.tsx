import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { config } from '../../api/endpoints'
import { useBuildInfo, useConfigStatus, useHealth } from '../../api/hooks'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Badge, Button, Card, StatTile } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime, VersionBadge } from './util'

export function Overview() {
  const { session, can } = useAuth()
  const status = useConfigStatus()
  const health = useHealth()
  const build = useBuildInfo()
  const qc = useQueryClient()
  const [msg, setMsg] = useState<string | null>(null)
  const confirm = useMutation({
    mutationFn: config.confirm,
    onSuccess: () => {
      setMsg(t('config.confirmed'))
      void qc.invalidateQueries({ queryKey: ['config'] })
    },
    onError: (e) => setMsg(errorMessage(e)),
  })

  const st = status.data
  return (
    <div className="gc-stack">
      {st?.pending && (
        <Alert
          tone="warning"
          title={t('config.pendingTitle', { n: st.pending.version })}
          actions={
            can('config:commit') && (
              <Button
                variant="primary"
                size="sm"
                onClick={() => confirm.mutate()}
                disabled={confirm.isPending}
              >
                {t('config.confirm')}
              </Button>
            )
          }
        >
          {t('config.pendingBody', { deadline: formatDateTime(st.pending.deadline) })}
        </Alert>
      )}
      {st?.degraded && (
        <Alert tone="danger" title={t('config.degradedTitle')}>
          {st.degraded}
        </Alert>
      )}
      {msg && <Alert tone="info">{msg}</Alert>}
      <div className="gc-grid gc-grid--stats">
        <StatTile
          label={t('overview.runningVersion')}
          value={st ? `v${st.running.n}` : '…'}
          meta={st ? formatDateTime(st.running.created_at) : undefined}
        />
        <StatTile label={t('overview.versions')} value={st ? String(st.versions) : '…'} />
        <StatTile
          label={t('overview.health')}
          value={
            health.data
              ? t(health.data.status === 'ready' ? 'overview.ready' : 'overview.notReady')
              : '…'
          }
        />
        <StatTile label={t('overview.user')} value={session?.user ?? ''} meta={session?.role} />
      </div>
      <div className="gc-grid gc-grid--2">
        <Card title={t('overview.appliance')}>
          {build.isError && <Alert tone="danger">{errorMessage(build.error)}</Alert>}
          <dl className="gc-kv">
            <dt>{t('overview.agentVersion')}</dt>
            <dd className="mono">{build.data?.version ?? '…'}</dd>
            <dt>{t('overview.commit')}</dt>
            <dd className="mono">{build.data?.commit ?? '…'}</dd>
            <dt>{t('overview.buildDate')}</dt>
            <dd>
              {build.data ? formatDateTime(build.data.build_date) || build.data.build_date : '…'}
            </dd>
            <dt>{t('overview.schemaVersion')}</dt>
            <dd>{st?.schema_version ?? '…'}</dd>
            <dt>{t('overview.runningSince')}</dt>
            <dd>{st ? formatDateTime(st.running.created_at) : '…'}</dd>
            <dt>{t('overview.lastChange')}</dt>
            <dd>
              {st ? (
                <>
                  <VersionBadge v={st.running} /> {st.running.kind}{' '}
                  {st.running.author && `· ${st.running.author}`}{' '}
                  {st.running.message && `· ${st.running.message}`}
                </>
              ) : (
                '…'
              )}
            </dd>
          </dl>
        </Card>
        <Card title={t('overview.readiness')} subtitle={t('overview.readinessSub')}>
          {health.isError && <Alert tone="danger">{errorMessage(health.error)}</Alert>}
          <ul className="gc-checks">
            {health.data?.checks.map((c) => (
              <li key={c.name}>
                <Badge tone={c.ok ? 'success' : 'danger'}>
                  {c.ok ? t('overview.ok') : t('overview.failing')}
                </Badge>{' '}
                <code>{c.name}</code>
                {c.error && <span className="gc-note"> — {c.error}</span>}
              </li>
            ))}
            {health.data && health.data.checks.length === 0 && <li>{t('overview.noChecks')}</li>}
          </ul>
        </Card>
      </div>
    </div>
  )
}
