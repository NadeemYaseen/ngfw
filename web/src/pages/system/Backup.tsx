import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import type { ChangeEvent } from 'react'
import { saveBlob } from '../../api/client'
import { system } from '../../api/endpoints'
import type { BackupManifest, RestoreResponse } from '../../api/types'
import { useAuth } from '../../auth/AuthProvider'
import {
  Alert,
  Badge,
  Button,
  Card,
  Checkbox,
  Dialog,
  Input,
  Select,
} from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime, ProblemList } from './util'

export function Backup() {
  const qc = useQueryClient()
  const { can, logout } = useAuth()
  const [includeSecrets, setIncludeSecrets] = useState(false)
  const [includeHistory, setIncludeHistory] = useState(false)
  const [passphrase, setPassphrase] = useState('')
  const [password, setPassword] = useState('')
  const [notice, setNotice] = useState<{
    tone: 'success' | 'danger' | 'info'
    text: string
  } | null>(null)

  const [bundle, setBundle] = useState<string | null>(null)
  const [bundleName, setBundleName] = useState('')
  const [manifest, setManifest] = useState<BackupManifest | null>(null)
  const [restorePass, setRestorePass] = useState('')
  const [mode, setMode] = useState<'candidate' | 'commit'>('candidate')
  const [restoreSecrets, setRestoreSecrets] = useState(false)
  const [restoreKeys, setRestoreKeys] = useState(false)
  const [restored, setRestored] = useState<RestoreResponse | null>(null)

  const [resetOpen, setResetOpen] = useState(false)
  const [resetPw, setResetPw] = useState('')
  const [resetConfirm, setResetConfirm] = useState('')

  const fail = (e: unknown) => setNotice({ tone: 'danger', text: errorMessage(e) })
  const download = useMutation({
    mutationFn: () =>
      system.backup({
        include_secrets: includeSecrets,
        include_history: includeHistory,
        passphrase: passphrase || undefined,
        password: includeSecrets ? password : undefined,
      }),
    onSuccess: ({ blob, name }) => {
      saveBlob(blob, name)
      setNotice({ tone: 'success', text: t('backup.downloaded', { name }) })
      setPassword('')
    },
    onError: fail,
  })
  const inspect = useMutation({
    mutationFn: system.inspectBackup,
    onSuccess: setManifest,
    onError: fail,
  })
  const restore = useMutation({
    mutationFn: () =>
      system.restore(bundle!, {
        mode,
        secrets: restoreSecrets,
        api_keys: restoreKeys,
        passphrase: restorePass || undefined,
      }),
    onSuccess: (r) => {
      setRestored(r)
      void qc.invalidateQueries({ queryKey: ['config'] })
    },
    onError: fail,
  })
  const reset = useMutation({
    mutationFn: () => system.factoryReset(resetPw),
    onSuccess: async () => {
      setResetOpen(false)
      await logout()
    },
    onError: fail,
  })

  const onFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0]
    setManifest(null)
    setRestored(null)
    if (!f) {
      setBundle(null)
      return
    }
    const text = await f.text()
    setBundle(text)
    setBundleName(f.name)
    inspect.mutate(text)
  }

  const secretsOk = !includeSecrets || (passphrase.length >= 12 && password.length > 0)
  const passOk = !passphrase || passphrase.length >= 12

  return (
    <div className="gc-stack">
      {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
      <div className="gc-grid gc-grid--2">
        <Card title={t('backup.createTitle')} subtitle={t('backup.createSub')}>
          <div className="gc-form">
            <Checkbox
              label={t('backup.includeHistory')}
              hint={t('backup.includeHistoryHint')}
              checked={includeHistory}
              onChange={(e) => setIncludeHistory(e.target.checked)}
            />
            <Checkbox
              label={t('backup.includeSecrets')}
              hint={t('backup.includeSecretsHint')}
              checked={includeSecrets}
              onChange={(e) => setIncludeSecrets(e.target.checked)}
            />
            <Input
              label={t('backup.passphrase')}
              type="password"
              autoComplete="off"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              hint={t('backup.passphraseHint')}
              error={!passOk ? t('setup.passwordShort', { min: 12 }) : undefined}
              required={includeSecrets}
            />
            {includeSecrets && (
              <Input
                label={t('backup.yourPassword')}
                type="password"
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                hint={t('backup.yourPasswordHint')}
              />
            )}
            <div className="gc-form__actions">
              <Button
                variant="primary"
                onClick={() => download.mutate()}
                disabled={!secretsOk || !passOk || download.isPending}
              >
                {t('backup.download')}
              </Button>
            </div>
          </div>
        </Card>

        <Card title={t('backup.restoreTitle')} subtitle={t('backup.restoreSub')}>
          <div className="gc-form">
            <Input
              label={t('backup.file')}
              type="file"
              accept="application/json,.json"
              onChange={onFile}
            />
            {manifest && (
              <dl className="gc-kv">
                <dt>{t('backup.bundleHost')}</dt>
                <dd>{manifest.hostname}</dd>
                <dt>{t('backup.bundleCreated')}</dt>
                <dd>{formatDateTime(manifest.created_at)}</dd>
                <dt>{t('config.version')}</dt>
                <dd>
                  v{manifest.running.n} · {manifest.versions} {t('config.versions').toLowerCase()}
                </dd>
                <dt>{t('backup.contents')}</dt>
                <dd>
                  <span className="gc-toolbar" style={{ marginBottom: 0 }}>
                    {manifest.encrypted && <Badge tone="info">{t('backup.encrypted')}</Badge>}
                    {manifest.has_secrets && <Badge tone="warning">{t('backup.secrets')}</Badge>}
                    {manifest.has_api_keys && <Badge tone="warning">{t('system.apiKeys')}</Badge>}
                    {manifest.has_history && <Badge>{t('backup.history')}</Badge>}
                    {manifest.snapshots > 0 && (
                      <Badge>
                        {t('config.snapshots')}: {manifest.snapshots}
                      </Badge>
                    )}
                  </span>
                </dd>
              </dl>
            )}
            {manifest?.encrypted && (
              <Input
                label={t('backup.passphrase')}
                type="password"
                autoComplete="off"
                value={restorePass}
                onChange={(e) => setRestorePass(e.target.value)}
              />
            )}
            {manifest && (
              <>
                <Select
                  label={t('backup.mode')}
                  value={mode}
                  onChange={(e) => setMode(e.target.value as 'candidate' | 'commit')}
                  options={[
                    { value: 'candidate', label: t('backup.modeCandidate') },
                    {
                      value: 'commit',
                      label: t('backup.modeCommit'),
                      disabled: !can('config:commit'),
                    },
                  ]}
                />
                {manifest.has_secrets && (
                  <Checkbox
                    label={t('backup.restoreSecrets')}
                    checked={restoreSecrets}
                    onChange={(e) => setRestoreSecrets(e.target.checked)}
                  />
                )}
                {manifest.has_api_keys && (
                  <Checkbox
                    label={t('backup.restoreKeys')}
                    checked={restoreKeys}
                    onChange={(e) => setRestoreKeys(e.target.checked)}
                  />
                )}
              </>
            )}
            <div className="gc-form__actions">
              <Button
                variant="primary"
                onClick={() => restore.mutate()}
                disabled={
                  !bundle || !manifest || (manifest.encrypted && !restorePass) || restore.isPending
                }
              >
                {t('backup.restore')}
              </Button>
            </div>
            {restored && (
              <Alert tone="success" title={t('backup.restoredTitle', { name: bundleName })}>
                <p>
                  {restored.result.version
                    ? t('backup.restoredCommitted', { n: restored.result.version.n })
                    : t('backup.restoredCandidate')}{' '}
                  {t('backup.restoredCounts', {
                    s: restored.result.secrets_restored,
                    k: restored.result.api_keys_restored,
                    sn: restored.result.snapshots_restored,
                  })}
                </p>
                <ProblemList problems={restored.result.problems} />
              </Alert>
            )}
          </div>
        </Card>
      </div>

      {can('system:reset') && (
        <Card title={t('backup.resetTitle')} subtitle={t('backup.resetSub')}>
          <p className="gc-note">{t('backup.resetBody')}</p>
          <Button variant="danger" onClick={() => setResetOpen(true)}>
            {t('backup.resetButton')}
          </Button>
        </Card>
      )}
      <Dialog
        open={resetOpen}
        onClose={() => setResetOpen(false)}
        title={t('backup.resetTitle')}
        closeLabel={t('common.close')}
        actions={
          <>
            <Button variant="ghost" onClick={() => setResetOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="danger"
              onClick={() => reset.mutate()}
              disabled={resetConfirm !== 'RESET' || !resetPw || reset.isPending}
            >
              {t('backup.resetButton')}
            </Button>
          </>
        }
      >
        <div className="gc-form">
          <Alert tone="danger">{t('backup.resetWarning')}</Alert>
          <Input
            label={t('backup.yourPassword')}
            type="password"
            autoComplete="current-password"
            value={resetPw}
            onChange={(e) => setResetPw(e.target.value)}
          />
          <Input
            label={t('backup.typeReset')}
            value={resetConfirm}
            onChange={(e) => setResetConfirm(e.target.value)}
            autoComplete="off"
          />
        </div>
      </Dialog>
    </div>
  )
}
