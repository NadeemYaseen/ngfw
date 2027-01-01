import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  DataTable,
  Dialog,
  Input,
  PageHeader,
  Select,
  Textarea,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { api } from '../api'
import type { Group, IdPCertificate, IdPMapping, OIDCProvider, Role, SAMLProvider } from '../api'
import { AttestationCard, SAMLKeysCard } from './SignInSecurity'

const ROLES: Role[] = ['ipdr', 'auditor', 'operator', 'admin']
const DAY = 86_400_000

/** Identity providers for single sign-on: OIDC and SAML (CEN-03, ADR-0017, ADR-0025). */
export function SignIn() {
  const qc = useQueryClient()
  const oidc = useQuery({ queryKey: ['central', 'oidc'], queryFn: api.oidcProviders })
  const saml = useQuery({ queryKey: ['central', 'saml'], queryFn: api.samlProviders })
  const groups = useQuery({ queryKey: ['central', 'groups'], queryFn: api.groups })
  const [editOIDC, setEditOIDC] = useState<OIDCProvider | 'new' | null>(null)
  const [editSAML, setEditSAML] = useState<SAMLProvider | 'new' | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['central', 'oidc'] })
    void qc.invalidateQueries({ queryKey: ['central', 'saml'] })
  }
  const remove = useMutation({
    mutationFn: ({ kind, id }: { kind: 'oidc' | 'saml'; id: string }) =>
      kind === 'oidc' ? api.deleteOIDCProvider(id) : api.deleteSAMLProvider(id),
    onSuccess: refresh,
    onError: (e) => setNotice(errorMessage(e)),
  })
  const actions = (kind: 'oidc' | 'saml', p: OIDCProvider | SAMLProvider, edit: () => void) => (
    <>
      <Button size="sm" variant="ghost" onClick={edit}>
        {t('central.config.edit')}
      </Button>
      <Button
        size="sm"
        variant="danger"
        disabled={remove.isPending}
        aria-label={t('central.idp.deleteFor', { name: p.name })}
        onClick={() => {
          if (window.confirm(t('central.idp.deleteConfirm', { name: p.name })))
            remove.mutate({ kind, id: p.id })
        }}
      >
        {t('central.config.delete')}
      </Button>
    </>
  )
  const state = (p: { enabled: boolean }) =>
    p.enabled ? (
      <Badge tone="success">{t('central.idp.enabled')}</Badge>
    ) : (
      <Badge tone="neutral">{t('central.idp.disabled')}</Badge>
    )
  const oidcColumns: Column<OIDCProvider>[] = [
    { id: 'name', header: t('central.config.name'), accessor: (p) => p.name, sortable: true },
    { id: 'issuer', header: t('central.idp.issuer'), accessor: (p) => p.issuer },
    {
      id: 'mappings',
      header: t('central.idp.mappings'),
      accessor: (p) => p.mappings.length,
      numeric: true,
    },
    {
      id: 'state',
      header: t('central.idp.state'),
      accessor: (p) => String(p.enabled),
      cell: state,
    },
    {
      id: 'actions',
      header: '',
      accessor: (p) => p.id,
      cell: (p) => actions('oidc', p, () => setEditOIDC(p)),
    },
  ]
  const samlColumns: Column<SAMLProvider>[] = [
    { id: 'name', header: t('central.config.name'), accessor: (p) => p.name, sortable: true },
    { id: 'entity', header: t('central.idp.entityId'), accessor: (p) => p.entity_id },
    {
      id: 'certs',
      header: t('central.idp.certificates'),
      accessor: (p) => earliest(p.certificates),
      cell: (p) => <CertSummary certs={p.certificates} />,
    },
    {
      id: 'state',
      header: t('central.idp.state'),
      accessor: (p) => String(p.enabled),
      cell: state,
    },
    {
      id: 'actions',
      header: '',
      accessor: (p) => p.id,
      cell: (p) => actions('saml', p, () => setEditSAML(p)),
    },
  ]
  return (
    <>
      <PageHeader title={t('central.idp.title')} subtitle={t('central.idp.subtitle')} />
      {notice && <Alert tone="danger">{notice}</Alert>}
      <Card
        title={t('central.idp.oidc')}
        flush
        actions={
          <Button size="sm" variant="primary" onClick={() => setEditOIDC('new')}>
            {t('central.idp.addOIDC')}
          </Button>
        }
      >
        <DataTable
          columns={oidcColumns}
          rows={oidc.data ?? []}
          rowKey={(p) => p.id}
          loading={oidc.isLoading}
          caption={t('central.idp.oidc')}
          emptyMessage={t('central.idp.none')}
        />
      </Card>
      <Card
        title={t('central.idp.saml')}
        flush
        actions={
          <Button size="sm" variant="primary" onClick={() => setEditSAML('new')}>
            {t('central.idp.addSAML')}
          </Button>
        }
      >
        <DataTable
          columns={samlColumns}
          rows={saml.data ?? []}
          rowKey={(p) => p.id}
          loading={saml.isLoading}
          caption={t('central.idp.saml')}
          emptyMessage={t('central.idp.none')}
        />
      </Card>
      <SAMLKeysCard />
      <AttestationCard />
      {editOIDC && (
        <OIDCDialog
          provider={editOIDC === 'new' ? null : editOIDC}
          groups={groups.data ?? []}
          onClose={() => setEditOIDC(null)}
          onSaved={() => {
            setEditOIDC(null)
            refresh()
          }}
        />
      )}
      {editSAML && (
        <SAMLDialog
          provider={editSAML === 'new' ? null : editSAML}
          groups={groups.data ?? []}
          onClose={() => setEditSAML(null)}
          onSaved={() => {
            setEditSAML(null)
            refresh()
          }}
        />
      )}
    </>
  )
}

const earliest = (certs: IdPCertificate[]) =>
  certs.reduce((m, c) => (m === '' || c.not_after < m ? c.not_after : m), '')

/** The soonest certificate expiry, flagged within 30 days. */
function CertSummary({ certs }: { certs: IdPCertificate[] }) {
  const [now] = useState(() => Date.now())
  const first = earliest(certs)
  if (!first) return <>—</>
  const left = new Date(first).getTime() - now
  const tone = left < 0 ? 'danger' : left < 30 * DAY ? 'warning' : 'neutral'
  return (
    <Badge tone={tone}>
      {left < 0
        ? t('central.idp.certExpired', { when: formatDateTime(first) })
        : t('central.idp.certExpires', { when: formatDateTime(first) })}
    </Badge>
  )
}

/** Rows of group value → role (globally or on a device group). */
function MappingsEditor({
  value,
  onChange,
  groups,
  claimLabel,
}: {
  value: IdPMapping[]
  onChange: (v: IdPMapping[]) => void
  groups: Group[]
  claimLabel: string
}) {
  const set = (i: number, patch: Partial<IdPMapping>) =>
    onChange(value.map((m, k) => (k === i ? { ...m, ...patch } : m)))
  return (
    <fieldset className="gc-fieldset">
      <legend>{t('central.idp.mappings')}</legend>
      <p className="gc-note">{t('central.idp.mappingsHint')}</p>
      {value.map((m, i) => (
        <div className="gc-form__row" key={i}>
          <Input
            label={claimLabel}
            value={m.claim}
            onChange={(e) => set(i, { claim: e.target.value })}
          />
          <Select
            label={t('central.users.role')}
            value={m.role}
            onChange={(e) => set(i, { role: e.target.value as Role })}
            options={ROLES.map((r) => ({ value: r, label: r }))}
          />
          <Select
            label={t('central.users.scope')}
            value={m.group_id ?? ''}
            onChange={(e) => set(i, { group_id: e.target.value || null })}
            options={[
              { value: '', label: t('central.users.global') },
              ...groups.map((g) => ({ value: g.id, label: g.name })),
            ]}
          />
          <Button
            size="sm"
            variant="ghost"
            aria-label={t('central.idp.removeMapping', { n: String(i + 1) })}
            onClick={() => onChange(value.filter((_, k) => k !== i))}
          >
            {t('central.config.delete')}
          </Button>
        </div>
      ))}
      <Button
        size="sm"
        onClick={() => onChange([...value, { claim: '', role: 'auditor', group_id: null }])}
      >
        {t('central.idp.addMapping')}
      </Button>
    </fieldset>
  )
}

const mappingsOk = (ms: IdPMapping[]) => ms.every((m) => m.claim.trim() !== '')

/** Read-only value to copy into the IdP's configuration. */
function CopyField({ label, value }: { label: string; value: string }) {
  return <Input label={label} value={value || t('central.idp.needPublicURL')} readOnly />
}

function OIDCDialog({
  provider,
  groups,
  onClose,
  onSaved,
}: {
  provider: OIDCProvider | null
  groups: Group[]
  onClose: () => void
  onSaved: () => void
}) {
  const [name, setName] = useState(provider?.name ?? '')
  const [issuer, setIssuer] = useState(provider?.issuer ?? '')
  const [clientID, setClientID] = useState(provider?.client_id ?? '')
  const [secret, setSecret] = useState('')
  const [scopes, setScopes] = useState(
    (provider?.scopes ?? ['openid', 'profile', 'email']).join(' '),
  )
  const [userClaim, setUserClaim] = useState(provider?.username_claim ?? 'preferred_username')
  const [groupsClaim, setGroupsClaim] = useState(provider?.groups_claim ?? 'groups')
  const [mappings, setMappings] = useState<IdPMapping[]>(provider?.mappings ?? [])
  const [mfa, setMfa] = useState(provider?.trust_idp_mfa ?? false)
  const [enabled, setEnabled] = useState(provider?.enabled ?? true)
  const save = useMutation({
    mutationFn: () =>
      api.saveOIDCProvider(provider?.id ?? null, {
        name: name.trim(),
        issuer: issuer.trim(),
        client_id: clientID.trim(),
        ...(secret ? { client_secret: secret } : {}),
        scopes: scopes.split(/\s+/).filter(Boolean),
        username_claim: userClaim.trim(),
        groups_claim: groupsClaim.trim(),
        mappings,
        trust_idp_mfa: mfa,
        enabled,
      }),
    onSuccess: onSaved,
  })
  const ok =
    name.trim() && /^https:\/\//.test(issuer.trim()) && clientID.trim() && mappingsOk(mappings)
  return (
    <Dialog
      open
      onClose={onClose}
      title={
        provider ? t('central.idp.editTitle', { name: provider.name }) : t('central.idp.addOIDC')
      }
      closeLabel={t('common.close')}
      actions={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" onClick={() => save.mutate()} disabled={!ok || save.isPending}>
            {t('central.config.save')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {save.error && <Alert tone="danger">{errorMessage(save.error)}</Alert>}
        {provider && (
          <CopyField label={t('central.idp.redirectURI')} value={provider.redirect_uri} />
        )}
        <Input
          label={t('central.config.name')}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <Input
          label={t('central.idp.issuer')}
          value={issuer}
          placeholder="https://login.example.com/realms/corp"
          hint={t('central.idp.issuerHint')}
          onChange={(e) => setIssuer(e.target.value)}
        />
        <Input
          label={t('central.idp.clientId')}
          value={clientID}
          onChange={(e) => setClientID(e.target.value)}
        />
        <Input
          label={t('central.idp.clientSecret')}
          type="password"
          autoComplete="new-password"
          value={secret}
          hint={
            provider?.has_client_secret
              ? t('central.idp.secretKept')
              : t('central.idp.secretPublic')
          }
          onChange={(e) => setSecret(e.target.value)}
        />
        <Input
          label={t('central.idp.scopes')}
          value={scopes}
          onChange={(e) => setScopes(e.target.value)}
        />
        <Input
          label={t('central.idp.usernameClaim')}
          value={userClaim}
          onChange={(e) => setUserClaim(e.target.value)}
        />
        <Input
          label={t('central.idp.groupsClaim')}
          value={groupsClaim}
          onChange={(e) => setGroupsClaim(e.target.value)}
        />
        <MappingsEditor
          value={mappings}
          onChange={setMappings}
          groups={groups}
          claimLabel={t('central.idp.groupValue')}
        />
        <Checkbox
          label={t('central.idp.trustMFA')}
          hint={t('central.idp.trustMFAHint')}
          checked={mfa}
          onChange={(e) => setMfa(e.target.checked)}
        />
        <Checkbox
          label={t('central.idp.enabled')}
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
      </div>
    </Dialog>
  )
}

function SAMLDialog({
  provider,
  groups,
  onClose,
  onSaved,
}: {
  provider: SAMLProvider | null
  groups: Group[]
  onClose: () => void
  onSaved: () => void
}) {
  const [name, setName] = useState(provider?.name ?? '')
  const [metadata, setMetadata] = useState(provider?.metadata_xml ?? '')
  const [userAttr, setUserAttr] = useState(provider?.username_attribute ?? '')
  const [emailAttr, setEmailAttr] = useState(provider?.email_attribute ?? 'email')
  const [displayAttr, setDisplayAttr] = useState(provider?.display_name_attribute ?? 'displayName')
  const [groupsAttr, setGroupsAttr] = useState(provider?.groups_attribute ?? 'groups')
  const [mappings, setMappings] = useState<IdPMapping[]>(provider?.mappings ?? [])
  const [mfa, setMfa] = useState(provider?.trust_idp_mfa ?? false)
  const [enabled, setEnabled] = useState(provider?.enabled ?? true)
  const save = useMutation({
    mutationFn: () =>
      api.saveSAMLProvider(provider?.id ?? null, {
        name: name.trim(),
        metadata_xml: metadata.trim(),
        username_attribute: userAttr.trim(),
        email_attribute: emailAttr.trim(),
        display_name_attribute: displayAttr.trim(),
        groups_attribute: groupsAttr.trim(),
        mappings,
        trust_idp_mfa: mfa,
        enabled,
      }),
    onSuccess: onSaved,
  })
  const ok = name.trim() && metadata.includes('EntityDescriptor') && mappingsOk(mappings)
  return (
    <Dialog
      open
      onClose={onClose}
      title={
        provider ? t('central.idp.editTitle', { name: provider.name }) : t('central.idp.addSAML')
      }
      closeLabel={t('common.close')}
      actions={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button variant="primary" onClick={() => save.mutate()} disabled={!ok || save.isPending}>
            {t('central.config.save')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {save.error && <Alert tone="danger">{errorMessage(save.error)}</Alert>}
        {provider && (
          <>
            <CopyField label={t('central.idp.spEntityId')} value={provider.sp_entity_id} />
            <CopyField label={t('central.idp.acsURL')} value={provider.acs_url} />
            {provider.certificates.map((c) => (
              <p key={c.sha256} className="gc-note">
                {t('central.idp.certLine', {
                  subject: c.subject,
                  when: formatDateTime(c.not_after),
                })}{' '}
                <span className="mono">{c.sha256.slice(0, 16)}…</span>
              </p>
            ))}
          </>
        )}
        <Input
          label={t('central.config.name')}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
        <Textarea
          label={t('central.idp.metadata')}
          hint={t('central.idp.metadataHint')}
          rows={8}
          value={metadata}
          onChange={(e) => setMetadata(e.target.value)}
        />
        <Input
          label={t('central.idp.usernameAttr')}
          hint={t('central.idp.usernameAttrHint')}
          value={userAttr}
          onChange={(e) => setUserAttr(e.target.value)}
        />
        <Input
          label={t('central.idp.emailAttr')}
          value={emailAttr}
          onChange={(e) => setEmailAttr(e.target.value)}
        />
        <Input
          label={t('central.idp.displayAttr')}
          value={displayAttr}
          onChange={(e) => setDisplayAttr(e.target.value)}
        />
        <Input
          label={t('central.idp.groupsAttr')}
          value={groupsAttr}
          onChange={(e) => setGroupsAttr(e.target.value)}
        />
        <MappingsEditor
          value={mappings}
          onChange={setMappings}
          groups={groups}
          claimLabel={t('central.idp.groupValue')}
        />
        <Checkbox
          label={t('central.idp.trustMFA')}
          hint={t('central.idp.trustMFAHint')}
          checked={mfa}
          onChange={(e) => setMfa(e.target.checked)}
        />
        <Checkbox
          label={t('central.idp.enabled')}
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
        />
      </div>
    </Dialog>
  )
}
