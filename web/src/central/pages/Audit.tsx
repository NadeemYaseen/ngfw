import { useMutation, useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Input,
  PageHeader,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { api, downloadAuditExport } from '../api'
import { useCentralAuth } from '../auth'
import type { AuditEntry, AuditQuery, Compliance } from '../api'

/** Findings worth an operator's attention, derived from the compliance summary. */
function findings(c: Compliance): string[] {
  const out: string[] = []
  if (c.admins_without_mfa > 0)
    out.push(t('central.compliance.adminsNoMfa', { n: c.admins_without_mfa }))
  if (!c.require_admin_mfa) out.push(t('central.compliance.mfaNotRequired'))
  if (c.api_tokens_without_expiry > 0)
    out.push(t('central.compliance.tokensNoExpiry', { n: c.api_tokens_without_expiry }))
  if (c.auto_approve_enrollment_tokens > 0)
    out.push(t('central.compliance.autoApprove', { n: c.auto_approve_enrollment_tokens }))
  if (c.devices_with_drift > 0) out.push(t('central.compliance.drift', { n: c.devices_with_drift }))
  if (c.device_certs_expiring_30d > 0)
    out.push(t('central.compliance.certs', { n: c.device_certs_expiring_30d }))
  if (c.devices_offline_24h > 0)
    out.push(t('central.compliance.offline', { n: c.devices_offline_24h }))
  if (c.security_keys_compromised > 0)
    out.push(t('central.compliance.keysCompromised', { n: c.security_keys_compromised }))
  if (c.require_attestation && c.security_keys_unattested > 0)
    out.push(t('central.compliance.keysUnattested', { n: c.security_keys_unattested }))
  if (c.fido_metadata_stale) out.push(t('central.compliance.fidoStale'))
  if (c.saml_cert_expiring) out.push(t('central.compliance.samlCert'))
  return out
}

/** The hash-chained audit log with filters, export, chain verification and a compliance summary. */
export function Audit() {
  const { me } = useCentralAuth()
  // Provider principals read either the current tenant's chain or the provider's own (ADR-0136).
  const [chain, setChain] = useState<'tenant' | 'provider'>('tenant')
  const provider = !!me?.provider && chain === 'provider'
  const [before, setBefore] = useState<number | undefined>(undefined)
  const [draft, setDraft] = useState<AuditQuery>({})
  const [filter, setFilter] = useState<AuditQuery>({})
  const page = useQuery({
    queryKey: ['central', 'audit', provider, before, filter],
    queryFn: () => api.audit(before, filter, provider),
  })
  const compliance = useQuery({ queryKey: ['central', 'compliance'], queryFn: api.compliance })
  const verify = useMutation({ mutationFn: () => api.verifyAudit(provider) })
  const download = useMutation({
    mutationFn: (format: 'csv' | 'ndjson') => downloadAuditExport(format, filter, provider),
  })
  const tenantName = me?.tenants?.find((x) => x.id === me.tenant)?.name ?? me?.tenant ?? ''
  const entries = page.data?.entries ?? []
  const columns: Column<AuditEntry>[] = [
    { id: 'seq', header: '#', accessor: (e) => e.seq, numeric: true },
    { id: 'ts', header: t('table.time'), accessor: (e) => e.ts, cell: (e) => formatDateTime(e.ts) },
    {
      id: 'actor',
      header: t('central.audit.actor'),
      accessor: (e) => e.actor,
      cell: (e) => <span className="mono">{`${e.actor} (${e.method})`}</span>,
    },
    {
      id: 'action',
      header: t('central.audit.action'),
      accessor: (e) => e.action,
      cell: (e) => <span className="mono">{e.action}</span>,
    },
    {
      id: 'target',
      header: t('central.audit.target'),
      accessor: (e) => e.target,
      cell: (e) => <span className="mono">{e.target}</span>,
    },
    {
      id: 'result',
      header: t('central.audit.result'),
      accessor: (e) => e.result,
      cell: (e) => (
        <Badge
          tone={e.result === 'success' ? 'success' : e.result === 'denied' ? 'warning' : 'danger'}
        >{`${e.result} ${e.status || ''}`}</Badge>
      ),
    },
    {
      id: 'src',
      header: t('table.source'),
      accessor: (e) => e.src_ip,
      cell: (e) => <span className="mono">{e.src_ip}</span>,
    },
  ]
  const oldest = entries.length ? entries[entries.length - 1].seq : undefined
  const issues = compliance.data ? findings(compliance.data) : []
  return (
    <>
      <PageHeader
        title={t('central.audit.title')}
        subtitle={t('central.audit.subtitle')}
        actions={
          <>
            {me?.provider && (
              <Select
                label={t('central.audit.chain')}
                value={chain}
                onChange={(e) => {
                  setChain(e.target.value as 'tenant' | 'provider')
                  setBefore(undefined)
                  verify.reset()
                }}
                options={[
                  { value: 'tenant', label: t('central.audit.chainTenant', { name: tenantName }) },
                  { value: 'provider', label: t('central.audit.chainProvider') },
                ]}
              />
            )}
            <Button
              variant="secondary"
              onClick={() => download.mutate('csv')}
              disabled={download.isPending}
            >
              {t('central.audit.exportCsv')}
            </Button>
            <Button
              variant="secondary"
              onClick={() => download.mutate('ndjson')}
              disabled={download.isPending}
            >
              {t('central.audit.exportJson')}
            </Button>
            <Button onClick={() => verify.mutate()} disabled={verify.isPending}>
              {t('central.audit.verify')}
            </Button>
          </>
        }
      />
      {verify.data &&
        (verify.data.valid ? (
          <Alert tone="success">{t('central.audit.valid', { n: verify.data.entries })}</Alert>
        ) : (
          <Alert tone="danger">{verify.data.error ?? t('common.error')}</Alert>
        ))}
      {verify.error && <Alert tone="danger">{errorMessage(verify.error)}</Alert>}
      {download.error && <Alert tone="danger">{errorMessage(download.error)}</Alert>}
      {compliance.data && (
        <Card
          title={t('central.compliance.title')}
          subtitle={t('central.compliance.subtitle', {
            changes: compliance.data.changes_30d,
            denied: compliance.data.denied_30d,
          })}
        >
          {issues.length === 0 ? (
            <p>{t('central.compliance.clean')}</p>
          ) : (
            <ul aria-label={t('central.compliance.findings')}>
              {issues.map((i) => (
                <li key={i}>{i}</li>
              ))}
            </ul>
          )}
        </Card>
      )}
      <Card>
        <form
          className="gc-form__row"
          onSubmit={(e) => {
            e.preventDefault()
            setBefore(undefined)
            setFilter({ ...draft })
          }}
        >
          <Input
            label={t('central.audit.action')}
            value={draft.action ?? ''}
            onChange={(e) => setDraft({ ...draft, action: e.target.value })}
            placeholder="devices."
          />
          <Input
            label={t('central.audit.actor')}
            value={draft.actor ?? ''}
            onChange={(e) => setDraft({ ...draft, actor: e.target.value })}
          />
          <Select
            label={t('central.audit.result')}
            value={draft.result ?? ''}
            onChange={(e) => setDraft({ ...draft, result: e.target.value })}
            options={[
              { value: '', label: t('central.audit.any') },
              { value: 'success', label: 'success' },
              { value: 'failure', label: 'failure' },
              { value: 'denied', label: 'denied' },
            ]}
          />
          <div className="gc-form__actions">
            <Button type="submit">{t('central.audit.apply')}</Button>
          </div>
        </form>
      </Card>
      <Card flush>
        <DataTable
          columns={columns}
          rows={entries}
          rowKey={(e) => String(e.seq)}
          loading={page.isLoading}
          caption={t('central.audit.title')}
          emptyMessage={t('central.audit.empty')}
        />
      </Card>
      <div className="gc-form__actions">
        {before !== undefined && (
          <Button variant="ghost" onClick={() => setBefore(undefined)}>
            {t('central.audit.newest')}
          </Button>
        )}
        {entries.length === 100 && oldest !== undefined && (
          <Button variant="ghost" onClick={() => setBefore(oldest)}>
            {t('central.audit.older')}
          </Button>
        )}
      </div>
    </>
  )
}
