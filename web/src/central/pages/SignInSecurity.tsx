import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import type { ChangeEvent } from 'react'
import { Alert, Badge, Button, Card, Checkbox, Dialog, Textarea } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { api } from '../api'
import type { AttestationPolicy, SAMLKeyInfo } from '../api'
import { parseAAGUIDs, shortFingerprint } from '../signinutil'

function KeyRow({ label, k }: { label: string; k: SAMLKeyInfo }) {
  return (
    <>
      <dt>{label}</dt>
      <dd>
        <span className="mono" title={k.sha256}>
          {shortFingerprint(k.sha256)}
        </span>{' '}
        {t('central.samlKeys.expires', { date: formatDateTime(k.not_after) })}{' '}
        {k.expiring && <Badge tone="warning">{t('central.samlKeys.expiring')}</Badge>}
      </dd>
    </>
  )
}

/** Central's SAML key and its three-step rotation (ADR-0114). */
export function SAMLKeysCard() {
  const qc = useQueryClient()
  const keys = useQuery({ queryKey: ['central', 'saml-keys'], queryFn: api.samlKeys, retry: false })
  const [confirm, setConfirm] = useState(false)
  const step = useMutation({
    mutationFn: api.samlKeyStep,
    onSuccess: (data) => {
      qc.setQueryData(['central', 'saml-keys'], data)
      setConfirm(false)
    },
  })
  if (keys.error) {
    return (
      <Card title={t('central.samlKeys.title')}>
        <Alert tone="info">{errorMessage(keys.error)}</Alert>
      </Card>
    )
  }
  const k = keys.data
  if (!k) return null
  const stage = k.next ? 'prepared' : k.previous ? 'activated' : 'steady'
  return (
    <Card
      title={t('central.samlKeys.title')}
      actions={
        <>
          {stage !== 'prepared' && (
            <Button size="sm" onClick={() => step.mutate('prepare')} disabled={step.isPending}>
              {t('central.samlKeys.prepare')}
            </Button>
          )}
          {stage === 'prepared' && (
            <>
              <Button size="sm" onClick={() => step.mutate('cancel')} disabled={step.isPending}>
                {t('central.samlKeys.cancel')}
              </Button>
              <Button size="sm" variant="primary" onClick={() => setConfirm(true)}>
                {t('central.samlKeys.activate')}
              </Button>
            </>
          )}
          {k.previous && (
            <Button size="sm" onClick={() => step.mutate('retire')} disabled={step.isPending}>
              {t('central.samlKeys.retire')}
            </Button>
          )}
        </>
      }
    >
      {step.error && <Alert tone="danger">{errorMessage(step.error)}</Alert>}
      <dl className="gc-kv">
        <KeyRow label={t('central.samlKeys.current')} k={k.current} />
        {k.next && <KeyRow label={t('central.samlKeys.next')} k={k.next} />}
        {k.previous && <KeyRow label={t('central.samlKeys.previous')} k={k.previous} />}
        <dt>{t('central.samlKeys.metadata')}</dt>
        <dd className="mono">{k.metadata_url}</dd>
      </dl>
      <p className="gc-note">
        {stage === 'prepared'
          ? t('central.samlKeys.hintPrepared')
          : stage === 'activated'
            ? t('central.samlKeys.hintActivated', {
                date: formatDateTime(k.retire_at ?? undefined),
              })
            : t('central.samlKeys.hintSteady')}
      </p>
      {confirm && (
        <Dialog
          open
          onClose={() => setConfirm(false)}
          title={t('central.samlKeys.activateTitle')}
          closeLabel={t('common.close')}
          actions={
            <>
              <Button onClick={() => setConfirm(false)}>{t('common.cancel')}</Button>
              <Button
                variant="primary"
                onClick={() => step.mutate('activate')}
                disabled={step.isPending}
              >
                {t('central.samlKeys.activate')}
              </Button>
            </>
          }
        >
          <p>{t('central.samlKeys.activateWarning', { url: k.metadata_url })}</p>
        </Dialog>
      )}
    </Card>
  )
}

/** Which authenticators may be registered, and the FIDO metadata behind it (ADR-0115). */
export function AttestationCard() {
  const qc = useQueryClient()
  const policy = useQuery({ queryKey: ['central', 'attestation'], queryFn: api.attestationPolicy })
  const mds = useQuery({ queryKey: ['central', 'fido-metadata'], queryFn: api.fidoMetadata })
  const [edit, setEdit] = useState<AttestationPolicy | null>(null)
  const [allow, setAllow] = useState('')
  const refreshed = (data: unknown) => {
    qc.setQueryData(['central', 'fido-metadata'], data)
  }
  const refresh = useMutation({ mutationFn: api.refreshFidoMetadata, onSuccess: refreshed })
  const upload = useMutation({ mutationFn: api.uploadFidoMetadata, onSuccess: refreshed })
  const save = useMutation({
    mutationFn: api.setAttestationPolicy,
    onSuccess: (data) => {
      qc.setQueryData(['central', 'attestation'], data)
      void qc.invalidateQueries({ queryKey: ['central', 'fido-metadata'] })
      setEdit(null)
    },
  })
  const onFile = (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0]
    if (f) void f.text().then((text) => upload.mutate(text.trim()))
    e.target.value = ''
  }
  const p = policy.data
  const m = mds.data
  const allowList = parseAAGUIDs(allow)
  const err = refresh.error ?? upload.error
  return (
    <Card
      title={t('central.attest.title')}
      actions={
        p && (
          <Button
            size="sm"
            onClick={() => {
              setEdit(p)
              setAllow(p.allowed_aaguids.join('\n'))
            }}
          >
            {t('central.attest.edit')}
          </Button>
        )
      }
    >
      {err && <Alert tone="danger">{errorMessage(err)}</Alert>}
      {p && (
        <dl className="gc-kv">
          <dt>{t('central.attest.policy')}</dt>
          <dd>
            {p.require_attestation
              ? p.allowed_aaguids.length > 0
                ? t('central.attest.requiredListed', { n: p.allowed_aaguids.length })
                : t('central.attest.required')
              : t('central.attest.any')}
          </dd>
          <dt>{t('central.attest.metadata')}</dt>
          <dd>
            {m?.loaded ? (
              <>
                {t('central.attest.metadataLoaded', {
                  number: m.number ?? 0,
                  entries: m.entries,
                  date: formatDateTime(m.next_update),
                })}{' '}
                {!m.current && <Badge tone="danger">{t('central.attest.stale')}</Badge>}
              </>
            ) : (
              t('central.attest.metadataNone')
            )}
          </dd>
        </dl>
      )}
      <div className="gc-actions">
        <Button size="sm" onClick={() => refresh.mutate()} disabled={refresh.isPending}>
          {t('central.attest.download')}
        </Button>
        <label className="gc-btn gc-btn--secondary gc-btn--sm">
          {t('central.attest.upload')}
          <input
            type="file"
            accept=".jwt,.txt,application/jwt"
            hidden
            onChange={onFile}
            aria-label={t('central.attest.upload')}
          />
        </label>
      </div>
      {edit && (
        <Dialog
          open
          onClose={() => setEdit(null)}
          title={t('central.attest.title')}
          closeLabel={t('common.close')}
          actions={
            <>
              <Button onClick={() => setEdit(null)}>{t('common.cancel')}</Button>
              <Button
                variant="primary"
                disabled={save.isPending || allowList === null}
                onClick={() =>
                  save.mutate({
                    ...edit,
                    allowed_aaguids: edit.require_attestation ? (allowList ?? []) : [],
                  })
                }
              >
                {t('central.config.save')}
              </Button>
            </>
          }
        >
          <div className="gc-form">
            {save.error && <Alert tone="danger">{errorMessage(save.error)}</Alert>}
            <Checkbox
              label={t('central.attest.require')}
              hint={t('central.attest.requireHint')}
              checked={edit.require_attestation}
              onChange={(e) => setEdit({ ...edit, require_attestation: e.target.checked })}
            />
            {edit.require_attestation && (
              <Textarea
                label={t('central.attest.allowed')}
                hint={t('central.attest.allowedHint')}
                value={allow}
                rows={4}
                error={allowList === null ? t('central.attest.allowedBad') : undefined}
                onChange={(e) => setAllow(e.target.value)}
              />
            )}
            <Checkbox
              label={t('central.attest.downloadAuto')}
              hint={t('central.attest.downloadHint', { url: m?.url ?? '' })}
              checked={edit.download_metadata}
              onChange={(e) => setEdit({ ...edit, download_metadata: e.target.checked })}
            />
          </div>
        </Dialog>
      )}
    </Card>
  )
}
