import { useState } from 'react'
import { compact } from '../../api/appconfig'
import type { ApplianceConfig } from '../../api/appconfig'
import { secrets } from '../../api/endpoints'
import { useWorkingConfig } from '../../api/hooks'
import { Alert, Button, Card, Checkbox, Input, Select } from '../../design/components'
import { t } from '../../i18n'
import { CandidateBanner, useCanEdit, useSave } from '../network/shared'
import { snmpSecretProblem } from './snmpcheck'
import { errorMessage } from './util'

/** system.snmp (ENG-06, ADR-0080). */
export interface SnmpConfig {
  enabled?: boolean
  location?: string
  contact?: string
  communities?: Array<{ community: string; sources: string[] }>
  users?: Array<{
    name: string
    auth?: 'sha' | 'sha256' | 'sha512'
    auth_password: string
    privacy_password: string
  }>
}

const USER_RE = /^[a-zA-Z0-9_.-]{1,32}$/
const TEXT_BAD = /["\\\p{Cc}]/u

interface CommunityRow {
  ref?: string // the stored secret:// reference; a typed value replaces it
  value: string
  sources: string
}

interface UserRow {
  name: string
  auth: 'sha' | 'sha256' | 'sha512'
  authRef?: string
  privRef?: string
  authPw: string
  privPw: string
}

const randomId = () =>
  Array.from(crypto.getRandomValues(new Uint8Array(4)), (b) =>
    b.toString(16).padStart(2, '0'),
  ).join('')

/** System › SNMP: read-only monitoring for the site's monitoring system. */
export function Snmp() {
  const working = useWorkingConfig()
  if (!working.data) return null
  const cfg = working.data.config as ApplianceConfig & { system: { snmp?: SnmpConfig } }
  const s = cfg.system.snmp ?? {}
  return (
    <div className="gc-stack">
      <CandidateBanner working={working.data} />
      <SnmpForm key={JSON.stringify(s)} initial={s} />
    </div>
  )
}

function SnmpForm({ initial }: { initial: SnmpConfig }) {
  const canEdit = useCanEdit()
  const [enabled, setEnabled] = useState(!!initial.enabled)
  const [location, setLocation] = useState(initial.location ?? '')
  const [contact, setContact] = useState(initial.contact ?? '')
  const [communities, setCommunities] = useState<CommunityRow[]>(
    (initial.communities ?? []).map((c) => ({
      ref: c.community,
      value: '',
      sources: c.sources.join(', '),
    })),
  )
  const [users, setUsers] = useState<UserRow[]>(
    (initial.users ?? []).map((u) => ({
      name: u.name,
      auth: u.auth ?? 'sha256',
      authRef: u.auth_password,
      privRef: u.privacy_password,
      authPw: '',
      privPw: '',
    })),
  )
  const [saved, setSaved] = useState(false)
  const [failure, setFailure] = useState<string | null>(null)
  const { save, busy, error } = useSave(() => setSaved(true))

  const split = (s: string) =>
    s
      .split(/[\s,;]+/)
      .map((x) => x.trim())
      .filter(Boolean)
  const communityProblem = (c: CommunityRow) =>
    (!c.ref || c.value ? snmpSecretProblem(c.value, 1) : null) ??
    (split(c.sources).length === 0 ? t('snmp.needSources') : null)
  const names = users.map((u) => u.name)
  const userProblem = (u: UserRow, k: number) =>
    !USER_RE.test(u.name)
      ? t('snmp.badUser')
      : names.indexOf(u.name) !== k
        ? t('snmp.dupUser')
        : ((!u.authRef || u.authPw ? snmpSecretProblem(u.authPw, 8) : null) ??
          (!u.privRef || u.privPw ? snmpSecretProblem(u.privPw, 8) : null))
  const textBad = TEXT_BAD.test(location) || TEXT_BAD.test(contact)
  const invalid =
    textBad ||
    communities.some((c) => communityProblem(c)) ||
    users.some((u, k) => userProblem(u, k))

  const submit = async () => {
    setSaved(false)
    setFailure(null)
    try {
      const outCommunities = []
      for (const c of communities) {
        let ref = c.ref
        if (c.value) {
          const id = ref?.startsWith('secret://') ? ref.slice(9) : `snmp-community-${randomId()}`
          await secrets.set(id, c.value)
          ref = `secret://${id}`
        }
        outCommunities.push({ community: ref!, sources: split(c.sources) })
      }
      const outUsers = []
      for (const u of users) {
        let authRef = u.authRef
        let privRef = u.privRef
        if (u.authPw) {
          await secrets.set(`snmp-${u.name}-auth`, u.authPw)
          authRef = `secret://snmp-${u.name}-auth`
        }
        if (u.privPw) {
          await secrets.set(`snmp-${u.name}-priv`, u.privPw)
          privRef = `secret://snmp-${u.name}-priv`
        }
        outUsers.push(
          compact({
            name: u.name,
            auth: u.auth === 'sha256' ? undefined : u.auth,
            auth_password: authRef!,
            privacy_password: privRef!,
          }),
        )
      }
      const value: SnmpConfig = compact({
        enabled: enabled || undefined,
        location: location.trim() || undefined,
        contact: contact.trim() || undefined,
        communities: outCommunities.length ? outCommunities : undefined,
        users: outUsers.length ? outUsers : undefined,
      })
      save([{ op: 'add', path: '/system/snmp', value }])
    } catch (err) {
      setFailure(errorMessage(err))
    }
  }

  const setCommunity = (k: number, patch: Partial<CommunityRow>) =>
    setCommunities(communities.map((c, i) => (i === k ? { ...c, ...patch } : c)))
  const setUser = (k: number, patch: Partial<UserRow>) =>
    setUsers(users.map((u, i) => (i === k ? { ...u, ...patch } : u)))

  return (
    <Card title={t('snmp.title')} subtitle={t('snmp.subtitle')}>
      <div className="gc-form">
        {(error || failure) && <Alert tone="danger">{error ?? failure}</Alert>}
        {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
        <Checkbox
          label={t('snmp.enabled')}
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
          disabled={!canEdit}
        />
        <div className="gc-form__row">
          <Input
            label={t('snmp.location')}
            value={location}
            onChange={(e) => setLocation(e.target.value)}
            maxLength={255}
            error={TEXT_BAD.test(location) ? t('snmp.badText') : undefined}
            disabled={!canEdit}
          />
          <Input
            label={t('snmp.contact')}
            value={contact}
            onChange={(e) => setContact(e.target.value)}
            maxLength={255}
            error={TEXT_BAD.test(contact) ? t('snmp.badText') : undefined}
            disabled={!canEdit}
          />
        </div>

        <fieldset className="gc-fieldset">
          <legend>{t('snmp.communities')}</legend>
          <p className="gc-muted">{t('snmp.communitiesHint')}</p>
          {communities.map((c, k) => (
            <div className="gc-form__row" key={k}>
              <Input
                label={t('snmp.community')}
                type="password"
                autoComplete="new-password"
                value={c.value}
                placeholder={c.ref ? t('notify.passwordKept') : ''}
                onChange={(e) => setCommunity(k, { value: e.target.value })}
                error={
                  (c.value || !c.ref) && c.value !== ''
                    ? (snmpSecretProblem(c.value, 1) ?? undefined)
                    : undefined
                }
                disabled={!canEdit}
              />
              <Input
                label={t('snmp.sources')}
                value={c.sources}
                placeholder="10.10.0.5, 10.10.1.0/24"
                onChange={(e) => setCommunity(k, { sources: e.target.value })}
                disabled={!canEdit}
              />
              {canEdit && (
                <Button
                  variant="ghost"
                  aria-label={t('snmp.removeCommunity', { n: k + 1 })}
                  onClick={() => setCommunities(communities.filter((_, i) => i !== k))}
                >
                  {t('common.delete')}
                </Button>
              )}
            </div>
          ))}
          {canEdit && (
            <Button onClick={() => setCommunities([...communities, { value: '', sources: '' }])}>
              {t('snmp.addCommunity')}
            </Button>
          )}
        </fieldset>

        <fieldset className="gc-fieldset">
          <legend>{t('snmp.users')}</legend>
          <p className="gc-muted">{t('snmp.usersHint')}</p>
          {users.map((u, k) => (
            <div className="gc-form__row" key={k}>
              <Input
                label={t('snmp.userName')}
                value={u.name}
                onChange={(e) => setUser(k, { name: e.target.value.trim() })}
                error={
                  u.name && userProblem(u, k) === t('snmp.badUser') ? t('snmp.badUser') : undefined
                }
                disabled={!canEdit || !!u.authRef}
              />
              <Select
                label={t('snmp.auth')}
                value={u.auth}
                onChange={(e) => setUser(k, { auth: e.target.value as UserRow['auth'] })}
                options={[
                  { value: 'sha256', label: 'SHA-256' },
                  { value: 'sha512', label: 'SHA-512' },
                  { value: 'sha', label: 'SHA-1' },
                ]}
                disabled={!canEdit}
              />
              <Input
                label={t('snmp.authPassword')}
                type="password"
                autoComplete="new-password"
                value={u.authPw}
                placeholder={u.authRef ? t('notify.passwordKept') : ''}
                onChange={(e) => setUser(k, { authPw: e.target.value })}
                error={u.authPw ? (snmpSecretProblem(u.authPw, 8) ?? undefined) : undefined}
                disabled={!canEdit}
              />
              <Input
                label={t('snmp.privPassword')}
                type="password"
                autoComplete="new-password"
                value={u.privPw}
                placeholder={u.privRef ? t('notify.passwordKept') : ''}
                onChange={(e) => setUser(k, { privPw: e.target.value })}
                error={u.privPw ? (snmpSecretProblem(u.privPw, 8) ?? undefined) : undefined}
                disabled={!canEdit}
              />
              {canEdit && (
                <Button
                  variant="ghost"
                  aria-label={t('snmp.removeUser', { name: u.name || String(k + 1) })}
                  onClick={() => setUsers(users.filter((_, i) => i !== k))}
                >
                  {t('common.delete')}
                </Button>
              )}
            </div>
          ))}
          {canEdit && (
            <Button
              onClick={() =>
                setUsers([...users, { name: '', auth: 'sha256', authPw: '', privPw: '' }])
              }
            >
              {t('snmp.addUser')}
            </Button>
          )}
        </fieldset>
        <p className="gc-note">{t('snmp.note')}</p>
        {canEdit && (
          <div className="gc-form__actions">
            <Button variant="primary" onClick={submit} disabled={busy || invalid}>
              {t('network.saveToCandidate')}
            </Button>
          </div>
        )}
      </div>
    </Card>
  )
}
