import { useState } from 'react'
import { api } from '../../api/client'
import { compact } from '../../api/appconfig'
import type { ApplianceConfig, LDAPSettings } from '../../api/appconfig'
import { secrets } from '../../api/endpoints'
import type { Problem } from '../../api/types'
import { Alert, Badge, Button, Card, Checkbox, Input, Textarea } from '../../design/components'
import { t } from '../../i18n'
import { useSave } from '../network/shared'
import { errorMessage, formatDateTime, ProblemList } from '../system/util'

/** The directory's state, from GET /api/v1/identity/logins (ADR-0152). */
export interface DirectoryStatus {
  cached: number
  error?: string
  error_since?: string
}

interface LookupResult {
  found: boolean
  dn?: string
  groups: string[]
  detail?: string
}

/** The secret the bind password is stored under. */
const BIND_SECRET = 'ldap-bind'

const lines = (s: string) =>
  s
    .split(/[\n,]/)
    .map((x) => x.trim())
    .filter(Boolean)

/** Policy › Users › Directory: identity.ldap, LDAP or Active Directory (ADR-0152). */
export function Directory({
  cfg,
  canEdit,
  problems,
  status,
}: {
  cfg: ApplianceConfig
  canEdit: boolean
  problems: Problem[]
  status?: DirectoryStatus
}) {
  const cur = cfg.identity?.ldap
  const [enabled, setEnabled] = useState(!!cur)
  const [servers, setServers] = useState((cur?.servers ?? []).join('\n'))
  const [startTLS, setStartTLS] = useState(!!cur?.start_tls)
  const [ca, setCa] = useState(cur?.ca ?? '')
  const [bindDN, setBindDN] = useState(cur?.bind_dn ?? '')
  const [password, setPassword] = useState('')
  // The password was stored in this form (by a test), though not saved yet.
  const [stored, setStored] = useState(false)
  const [baseDN, setBaseDN] = useState(cur?.base_dn ?? '')
  const [attr, setAttr] = useState(cur?.user_attribute ?? '')
  const [filter, setFilter] = useState(cur?.user_filter ?? '')
  const [nested, setNested] = useState(!!cur?.nested)
  const [refresh, setRefresh] = useState(cur?.refresh ?? '')
  const [saved, setSaved] = useState(false)
  const [secretError, setSecretError] = useState<string | null>(null)
  const [testUser, setTestUser] = useState('')
  const [testing, setTesting] = useState(false)
  const [result, setResult] = useState<LookupResult | null>(null)
  const [testError, setTestError] = useState<string | null>(null)
  const { save, busy, error } = useSave(() => setSaved(true))
  const mine = problems.filter((p) => p.path.startsWith('/identity/ldap'))

  const settings = (): LDAPSettings =>
    compact({
      servers: lines(servers),
      start_tls: startTLS || undefined,
      ca: ca.trim() || undefined,
      bind_dn: bindDN.trim(),
      bind_password: `secret://${BIND_SECRET}`,
      base_dn: baseDN.trim(),
      user_attribute: attr.trim() || undefined,
      user_filter: filter.trim() || undefined,
      nested: nested || undefined,
      refresh: refresh.trim() || undefined,
    })

  /** The bind password goes to the secret store; the configuration keeps a reference. */
  const storePassword = async () => {
    if (!password) return true
    setSecretError(null)
    try {
      await secrets.set(BIND_SECRET, password)
      setPassword('')
      setStored(true)
      return true
    } catch (e) {
      setSecretError(errorMessage(e))
      return false
    }
  }

  const submit = async () => {
    setSaved(false)
    if (!enabled) {
      if (cur) save([{ op: 'remove', path: '/identity/ldap' }])
      return
    }
    if (!(await storePassword())) return
    const value = settings()
    save([
      cfg.identity
        ? { op: cur ? 'replace' : 'add', path: '/identity/ldap', value }
        : { op: 'add', path: '/identity', value: { ldap: value } },
    ])
  }

  const test = async () => {
    setTesting(true)
    setResult(null)
    setTestError(null)
    try {
      if (await storePassword()) {
        setResult(
          await api<LookupResult>('/api/v1/identity/ldap/test', {
            method: 'POST',
            body: { ldap: settings(), user: testUser.trim() },
          }),
        )
      }
    } catch (e) {
      setTestError(errorMessage(e))
    } finally {
      setTesting(false)
    }
  }

  const missing =
    !lines(servers).length || !bindDN.trim() || !baseDN.trim() || (!cur && !password && !stored)

  return (
    <Card title={t('directory.title')} subtitle={t('directory.subtitle')}>
      <div className="gc-form">
        {(error || secretError) && <Alert tone="danger">{error ?? secretError}</Alert>}
        {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
        {status?.error && (
          <Alert tone="warning">
            {t('directory.down', {
              since: status.error_since ? formatDateTime(status.error_since) : '',
              error: status.error,
            })}
          </Alert>
        )}
        {status && !status.error && (
          <p className="gc-note">{t('directory.cached', { n: status.cached })}</p>
        )}
        <ProblemList problems={mine} />
        <Checkbox
          label={t('directory.enable')}
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
          disabled={!canEdit}
        />
        {enabled && (
          <>
            <Textarea
              label={t('directory.servers')}
              hint={t('directory.serversHint')}
              value={servers}
              onChange={(e) => setServers(e.target.value)}
              rows={2}
              disabled={!canEdit}
            />
            <Checkbox
              label={t('directory.startTLS')}
              checked={startTLS}
              onChange={(e) => setStartTLS(e.target.checked)}
              disabled={!canEdit}
            />
            <Textarea
              label={t('directory.ca')}
              hint={t('directory.caHint')}
              value={ca}
              onChange={(e) => setCa(e.target.value)}
              rows={3}
              disabled={!canEdit}
            />
            <Input
              label={t('directory.bindDN')}
              hint={t('directory.bindDNHint')}
              value={bindDN}
              onChange={(e) => setBindDN(e.target.value)}
              disabled={!canEdit}
            />
            <Input
              label={t('directory.password')}
              hint={cur ? t('directory.passwordKeep') : undefined}
              type="password"
              autoComplete="new-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              disabled={!canEdit}
            />
            <Input
              label={t('directory.baseDN')}
              value={baseDN}
              onChange={(e) => setBaseDN(e.target.value)}
              disabled={!canEdit}
            />
            <Input
              label={t('directory.attribute')}
              hint={t('directory.attributeHint')}
              placeholder="sAMAccountName"
              value={attr}
              onChange={(e) => setAttr(e.target.value)}
              disabled={!canEdit}
            />
            <Input
              label={t('directory.filter')}
              placeholder="(objectClass=person)"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
              disabled={!canEdit}
            />
            <Checkbox
              label={t('directory.nested')}
              hint={t('directory.nestedHint')}
              checked={nested}
              onChange={(e) => setNested(e.target.checked)}
              disabled={!canEdit}
            />
            <Input
              label={t('directory.refresh')}
              placeholder="15m"
              value={refresh}
              onChange={(e) => setRefresh(e.target.value)}
              disabled={!canEdit}
            />
            {canEdit && (
              <div className="gc-toolbar">
                <Input
                  label={t('directory.testUser')}
                  value={testUser}
                  onChange={(e) => setTestUser(e.target.value)}
                />
                <Button
                  onClick={() => void test()}
                  disabled={testing || missing || !testUser.trim()}
                >
                  {t('directory.test')}
                </Button>
              </div>
            )}
            {testError && <Alert tone="danger">{testError}</Alert>}
            {result &&
              (result.found ? (
                <Alert tone="success">
                  <span className="mono">{result.dn}</span>{' '}
                  {result.groups.length === 0
                    ? t('directory.noGroups')
                    : result.groups.map((g) => <Badge key={g}>{g}</Badge>)}
                </Alert>
              ) : (
                <Alert tone="warning">{result.detail ?? t('directory.notFound')}</Alert>
              ))}
          </>
        )}
        {canEdit && (
          <div>
            <Button
              variant="primary"
              onClick={() => void submit()}
              disabled={busy || (enabled && missing)}
            >
              {t('network.saveToCandidate')}
            </Button>
          </div>
        )}
      </div>
    </Card>
  )
}
