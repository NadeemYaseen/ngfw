import { useState } from 'react'
import { compact } from '../../api/appconfig'
import type { ApplianceConfig } from '../../api/appconfig'
import { api } from '../../api/client'
import { secrets } from '../../api/endpoints'
import { useWorkingConfig } from '../../api/hooks'
import { Alert, Button, Card, Checkbox, Input, Select } from '../../design/components'
import { t } from '../../i18n'
import { CandidateBanner, useCanEdit, useSave } from '../network/shared'
import { errorMessage } from './util'

/** system.notifications (AGT-12, ADR-0044). */
export interface NotificationsConfig {
  email?: {
    host: string
    port: number
    tls?: 'starttls' | 'implicit' | 'none'
    username?: string
    password?: string
    from: string
    to: string[]
  }
  events?: string[]
  ids_severity?: number
}

const EVENTS = ['health', 'vpn', 'network', 'ids', 'l2', 'subscribers', 'license', 'ipdr'] as const
const PASSWORD_SECRET = 'smtp-password'

/** System › Notifications: e-mail about problems that need attention. */
export function Notifications() {
  const working = useWorkingConfig()
  if (!working.data) return null
  const cfg = working.data.config as ApplianceConfig & {
    system: { notifications?: NotificationsConfig }
  }
  const n = cfg.system.notifications ?? {}
  return (
    <div className="gc-stack">
      <CandidateBanner working={working.data} />
      <NotificationsForm key={JSON.stringify(n)} initial={n} />
    </div>
  )
}

function NotificationsForm({ initial }: { initial: NotificationsConfig }) {
  const canEdit = useCanEdit()
  const e = initial.email
  const [host, setHost] = useState(e?.host ?? '')
  const [port, setPort] = useState(String(e?.port ?? 587))
  const [tls, setTls] = useState<string>(e?.tls ?? 'starttls')
  const [username, setUsername] = useState(e?.username ?? '')
  const [password, setPassword] = useState('')
  const [from, setFrom] = useState(e?.from ?? '')
  const [to, setTo] = useState((e?.to ?? []).join(', '))
  const [events, setEvents] = useState<string[]>(
    initial.events?.length ? initial.events : [...EVENTS],
  )
  const [severity, setSeverity] = useState(String(initial.ids_severity ?? 1))
  const [testing, setTesting] = useState(false)
  const [testResult, setTestResult] = useState<{ ok: boolean; text: string } | null>(null)
  const [saved, setSaved] = useState(false)
  const { save, busy, error } = useSave(() => setSaved(true))
  const recipients = to
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  const portNum = Number(port)
  const valid =
    host.trim() !== '' &&
    Number.isInteger(portNum) &&
    portNum > 0 &&
    portNum < 65536 &&
    from.includes('@') &&
    recipients.length > 0 &&
    recipients.every((r) => r.includes('@'))

  /** Stores a newly typed password and returns the settings to save or test. */
  const settings = async (): Promise<NotificationsConfig> => {
    let pw = e?.password
    if (password) {
      await secrets.set(PASSWORD_SECRET, password)
      pw = `secret://${PASSWORD_SECRET}`
    }
    if (!username) pw = undefined
    return compact({
      email: compact({
        host: host.trim(),
        port: portNum,
        tls: tls === 'starttls' ? undefined : (tls as 'implicit' | 'none'),
        username: username.trim() || undefined,
        password: pw,
        from: from.trim(),
        to: recipients,
      }),
      events: events.length === EVENTS.length ? undefined : events,
      ids_severity: severity === '1' ? undefined : Number(severity),
    })
  }

  const test = async () => {
    setTesting(true)
    setTestResult(null)
    try {
      await api(`/api/v1/system/notifications/test`, { method: 'POST', body: await settings() })
      setTestResult({ ok: true, text: t('notify.testSent', { to: recipients.join(', ') }) })
    } catch (err) {
      setTestResult({ ok: false, text: errorMessage(err) })
    }
    setTesting(false)
  }

  const submit = async () => {
    setSaved(false)
    try {
      save([{ op: 'add', path: '/system/notifications', value: await settings() }])
    } catch (err) {
      setTestResult({ ok: false, text: errorMessage(err) })
    }
  }

  return (
    <Card title={t('notify.title')} subtitle={t('notify.subtitle')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
        {testResult && <Alert tone={testResult.ok ? 'success' : 'danger'}>{testResult.text}</Alert>}
        <div className="gc-form__row">
          <Input
            label={t('notify.host')}
            value={host}
            onChange={(ev) => setHost(ev.target.value)}
            placeholder="smtp.office365.com"
            disabled={!canEdit}
          />
          <Input
            label={t('notify.port')}
            inputMode="numeric"
            value={port}
            onChange={(ev) => setPort(ev.target.value.replace(/\D/g, ''))}
            disabled={!canEdit}
          />
          <Select
            label={t('notify.tls')}
            value={tls}
            onChange={(ev) => setTls(ev.target.value)}
            options={[
              { value: 'starttls', label: t('notify.tlsStart') },
              { value: 'implicit', label: t('notify.tlsImplicit') },
              { value: 'none', label: t('notify.tlsNone') },
            ]}
            disabled={!canEdit}
          />
        </div>
        <div className="gc-form__row">
          <Input
            label={t('notify.username')}
            value={username}
            onChange={(ev) => setUsername(ev.target.value)}
            autoComplete="off"
            disabled={!canEdit}
          />
          <Input
            label={t('notify.password')}
            type="password"
            value={password}
            onChange={(ev) => setPassword(ev.target.value)}
            placeholder={e?.password ? t('notify.passwordKept') : ''}
            autoComplete="new-password"
            disabled={!canEdit}
          />
        </div>
        <div className="gc-form__row">
          <Input
            label={t('notify.from')}
            value={from}
            onChange={(ev) => setFrom(ev.target.value)}
            placeholder="firewall@example.com"
            disabled={!canEdit}
          />
          <Input
            label={t('notify.to')}
            value={to}
            onChange={(ev) => setTo(ev.target.value)}
            placeholder="noc@example.com, it@example.com"
            disabled={!canEdit}
          />
        </div>
        <fieldset className="gc-fieldset">
          <legend>{t('notify.events')}</legend>
          {EVENTS.map((ev) => (
            <Checkbox
              key={ev}
              label={t(`notify.event.${ev}`)}
              checked={events.includes(ev)}
              onChange={(x) =>
                setEvents(x.target.checked ? [...events, ev] : events.filter((y) => y !== ev))
              }
              disabled={!canEdit}
            />
          ))}
          {events.includes('ids') && (
            <Select
              label={t('notify.idsSeverity')}
              value={severity}
              onChange={(ev) => setSeverity(ev.target.value)}
              options={[
                { value: '1', label: t('notify.sev1') },
                { value: '2', label: t('notify.sev2') },
                { value: '3', label: t('notify.sev3') },
              ]}
              disabled={!canEdit}
            />
          )}
        </fieldset>
        <p className="gc-note">{t('notify.batching')}</p>
        {canEdit && (
          <div className="gc-form__actions">
            <Button onClick={test} disabled={testing || !valid}>
              {t('notify.test')}
            </Button>
            <Button
              variant="primary"
              onClick={submit}
              disabled={busy || !valid || events.length === 0}
            >
              {t('network.saveToCandidate')}
            </Button>
          </div>
        )}
      </div>
    </Card>
  )
}
