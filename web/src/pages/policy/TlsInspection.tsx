import { useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { splitList } from '../../api/appconfig'
import type { ApplianceConfig, TLSInspection } from '../../api/appconfig'
import { secrets } from '../../api/endpoints'
import { Alert, Badge, Button, Card, Checkbox, Dialog, Textarea } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from '../system/util'
import { downloadCert } from '../network/vpnutil'
import { problemsUnder, RowProblems, useCanEdit, useSave } from '../network/shared'
import { usePolicy } from './common'
import { WebInspected } from '../explore/WebInspected'

import { TLS_PATH as PATH, tlsPatch } from './tlsutil'

/** The default bypass categories (appconfig.DefaultTLSBypassCategories). */
const DEFAULT_BYPASS = ['bank', 'financial']

/** Policy › TLS inspection (DPI-10, ADR-0181): which clients' HTTPS is decrypted, what never
 *  is, and the CA the clients install. */
export function TlsInspectionPage() {
  const data = usePolicy()
  if (!data) return null
  return <TlsInspectionCard config={data.config} problems={data.problems} />
}

export function TlsInspectionCard({
  config,
  problems,
}: {
  config: ApplianceConfig
  problems: Parameters<typeof problemsUnder>[0]
}) {
  const canEdit = useCanEdit()
  const ti = config.security?.tls_inspection ?? {}
  const [editing, setEditing] = useState(false)
  const dpiOff = !!config.security?.dpi?.disabled
  return (
    <>
      <Card
        title={t('tls.title')}
        subtitle={t('tls.subtitle')}
        actions={
          canEdit && (
            <Button
              size="sm"
              variant={ti.enabled ? undefined : 'primary'}
              onClick={() => setEditing(true)}
            >
              {ti.enabled ? t('tls.edit') : t('tls.setUp')}
            </Button>
          )
        }
      >
        <RowProblems problems={problemsUnder(problems, PATH)} />
        {dpiOff && <Alert tone="warning">{t('tls.dpiOff')}</Alert>}
        {!ti.enabled ? (
          <p className="gc-note">{t('tls.off')}</p>
        ) : (
          <dl className="gc-kv">
            <dt>{t('tls.state')}</dt>
            <dd>
              <Badge tone="success">{t('tls.on')}</Badge>
            </dd>
            <dt>{t('tls.sources')}</dt>
            <dd className="mono">{(ti.sources ?? []).join(', ') || '—'}</dd>
            <dt>{t('tls.exclude')}</dt>
            <dd className="mono">{(ti.exclude_clients ?? []).join(', ') || '—'}</dd>
            <dt>{t('tls.bypassCategories')}</dt>
            <dd className="mono">
              {(ti.bypass_categories?.length ? ti.bypass_categories : DEFAULT_BYPASS).join(', ')}
            </dd>
            <dt>{t('tls.bypassDomains')}</dt>
            <dd className="mono">{(ti.bypass_domains ?? []).join(', ') || '—'}</dd>
            <dt>{t('tls.whenDown')}</dt>
            <dd>{ti.fail_closed ? t('tls.failClosed') : t('tls.failOpen')}</dd>
            <dt>{t('tls.quic')}</dt>
            <dd>{ti.allow_quic ? t('tls.quicAllowed') : t('tls.quicBlocked')}</dd>
            <dt>{t('tls.logUrls')}</dt>
            <dd>{ti.log_urls ? t('tls.logFull') : t('tls.logHost')}</dd>
          </dl>
        )}
        {editing && <EditDialog config={config} ti={ti} onClose={() => setEditing(false)} />}
      </Card>
      <CACard canEdit={canEdit} />
      {ti.enabled && <WebInspected window="24h" />}
    </>
  )
}

function EditDialog({
  config,
  ti,
  onClose,
}: {
  config: ApplianceConfig
  ti: TLSInspection
  onClose: () => void
}) {
  const [enabled, setEnabled] = useState(ti.enabled ?? true)
  const [notice, setNotice] = useState(!!ti.notice_accepted)
  const [sources, setSources] = useState((ti.sources ?? []).join('\n'))
  const [exclude, setExclude] = useState((ti.exclude_clients ?? []).join('\n'))
  const [cats, setCats] = useState((ti.bypass_categories ?? []).join('\n'))
  const [domains, setDomains] = useState((ti.bypass_domains ?? []).join('\n'))
  const [failClosed, setFailClosed] = useState(!!ti.fail_closed)
  const [quic, setQuic] = useState(!!ti.allow_quic)
  const [logUrls, setLogUrls] = useState(!!ti.log_urls)
  const { save, busy, error } = useSave(onClose)
  const needNotice = enabled && !notice
  const submit = () => {
    const ops = tlsPatch(config, {
      enabled,
      notice_accepted: notice,
      sources: splitList(sources),
      exclude_clients: splitList(exclude),
      bypass_categories: splitList(cats),
      bypass_domains: splitList(domains),
      fail_closed: failClosed,
      allow_quic: quic,
      log_urls: logUrls,
    })
    if (ops.length) save(ops)
    else onClose()
  }
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('tls.title')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || needNotice}>
            {t('tls.save')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <Checkbox
          label={t('tls.enable')}
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
        <Alert tone="warning">{t('tls.noticeText')}</Alert>
        <Checkbox
          label={t('tls.notice')}
          checked={notice}
          onChange={(e) => setNotice(e.target.checked)}
        />
        <Textarea
          label={t('tls.sources')}
          hint={t('tls.sourcesHint')}
          rows={3}
          value={sources}
          onChange={(e) => setSources(e.target.value)}
        />
        <Textarea
          label={t('tls.exclude')}
          hint={t('tls.excludeHint')}
          rows={2}
          value={exclude}
          onChange={(e) => setExclude(e.target.value)}
        />
        <Textarea
          label={t('tls.bypassCategories')}
          hint={t('tls.bypassCategoriesHint')}
          rows={2}
          value={cats}
          onChange={(e) => setCats(e.target.value)}
        />
        <Textarea
          label={t('tls.bypassDomains')}
          hint={t('tls.bypassDomainsHint')}
          rows={4}
          value={domains}
          onChange={(e) => setDomains(e.target.value)}
        />
        <Checkbox
          label={t('tls.failClosedLabel')}
          checked={failClosed}
          onChange={(e) => setFailClosed(e.target.checked)}
        />
        <Checkbox
          label={t('tls.quicLabel')}
          checked={quic}
          onChange={(e) => setQuic(e.target.checked)}
        />
        <Checkbox
          label={t('tls.logUrlsLabel')}
          checked={logUrls}
          onChange={(e) => setLogUrls(e.target.checked)}
        />
      </div>
    </Dialog>
  )
}

/** The inspection CA: download for clients, import an enterprise sub-CA, renew. */
function CACard({ canEdit }: { canEdit: boolean }) {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['security', 'tls-ca'], queryFn: secrets.tlsCA, retry: false })
  const [importing, setImporting] = useState(false)
  const [renewing, setRenewing] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const ca = q.data
  const renew = async () => {
    setErr(null)
    try {
      qc.setQueryData(['security', 'tls-ca'], await secrets.tlsCARenew())
      setRenewing(false)
    } catch (e) {
      setErr(errorMessage(e))
    }
  }
  return (
    <Card
      title={t('tls.caTitle')}
      subtitle={t('tls.caSubtitle')}
      actions={
        <>
          <Button
            size="sm"
            variant="primary"
            disabled={!ca}
            onClick={() => ca && downloadCert('gencore-inspection-ca.crt', ca.pem)}
          >
            {t('tls.caDownload')}
          </Button>
          {canEdit && (
            <>
              <Button size="sm" onClick={() => setImporting(true)}>
                {t('tls.caImport')}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setRenewing(true)}>
                {t('tls.caRenew')}
              </Button>
            </>
          )}
        </>
      }
    >
      {q.error && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      {err && <Alert tone="danger">{err}</Alert>}
      {ca && (
        <dl className="gc-kv">
          <dt>{t('tls.caSubject')}</dt>
          <dd className="mono">{ca.subject}</dd>
          <dt>{t('tls.caFingerprint')}</dt>
          <dd className="mono">{ca.sha256.match(/../g)?.join(':')}</dd>
          <dt>{t('tls.caExpires')}</dt>
          <dd>{new Date(ca.expires).toLocaleDateString()}</dd>
        </dl>
      )}
      <p className="gc-note">{t('tls.caInstall')}</p>
      {importing && (
        <ImportDialog
          onClose={() => setImporting(false)}
          onDone={(c) => {
            qc.setQueryData(['security', 'tls-ca'], c)
            setImporting(false)
          }}
        />
      )}
      {renewing && (
        <Dialog
          open
          onClose={() => setRenewing(false)}
          title={t('tls.caRenew')}
          closeLabel={t('common.close')}
          actions={
            <>
              <Button variant="ghost" onClick={() => setRenewing(false)}>
                {t('common.cancel')}
              </Button>
              <Button variant="danger" onClick={renew}>
                {t('tls.caRenew')}
              </Button>
            </>
          }
        >
          <p>{t('tls.caRenewWarning')}</p>
        </Dialog>
      )}
    </Card>
  )
}

function ImportDialog({
  onClose,
  onDone,
}: {
  onClose: () => void
  onDone: (c: Awaited<ReturnType<typeof secrets.tlsCA>>) => void
}) {
  const [cert, setCert] = useState('')
  const [key, setKey] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const submit = async () => {
    setErr(null)
    setBusy(true)
    try {
      onDone(await secrets.tlsCAImport(cert, key))
    } catch (e) {
      setErr(errorMessage(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('tls.caImport')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || !cert || !key}>
            {t('tls.caImport')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {err && <Alert tone="danger">{err}</Alert>}
        <p className="gc-note">{t('tls.caImportHint')}</p>
        <Textarea
          label={t('tls.caCert')}
          rows={6}
          className="mono"
          value={cert}
          onChange={(e) => setCert(e.target.value)}
        />
        <Textarea
          label={t('tls.caKey')}
          rows={6}
          className="mono"
          value={key}
          onChange={(e) => setKey(e.target.value)}
        />
      </div>
    </Dialog>
  )
}
