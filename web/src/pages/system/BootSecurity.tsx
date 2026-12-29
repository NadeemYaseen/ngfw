import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { system } from '../../api/endpoints'
import type { BootSecurityStatus } from '../../api/types'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Badge, Button, Card, Dialog } from '../../design/components'
import type { BadgeTone } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { errorMessage } from './util'

const SB_TONE: Record<BootSecurityStatus['secure_boot'], BadgeTone> = {
  on: 'success',
  off: 'warning',
  setup: 'danger',
  unknown: 'neutral',
}

function yesNo(v?: boolean): string {
  return v === undefined ? t('boot.unknown') : v ? t('boot.yes') : t('boot.no')
}

/**
 * System › Boot security: Secure Boot, the TPM and the encrypted data partition, the recovery
 * key waiting to be recorded, and replacing the ESP's loaders (OS-10, ADR-0131).
 */
export function BootSecurity() {
  const qc = useQueryClient()
  const { can } = useAuth()
  const admin = can('system:reset')
  const q = useQuery({ queryKey: ['system', 'boot-security'], queryFn: system.bootSecurity })
  const [key, setKey] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [espConfirm, setEspConfirm] = useState(false)
  const [message, setMessage] = useState('')
  const refresh = () => qc.invalidateQueries({ queryKey: ['system', 'boot-security'] })
  const show = useMutation({ mutationFn: system.recoveryKey, onSuccess: (r) => setKey(r.key) })
  const recorded = useMutation({
    mutationFn: system.confirmRecoveryKey,
    onSuccess: () => {
      setConfirm(false)
      setKey('')
      setMessage(t('boot.keyRecorded'))
      void refresh()
    },
  })
  const esp = useMutation({
    mutationFn: system.updateESP,
    onSuccess: () => {
      setEspConfirm(false)
      setMessage(t('boot.espDone'))
      void refresh()
    },
  })
  const st = q.data
  const d = st?.data

  return (
    <div className="gc-stack">
      {q.isError && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      {message && <Alert tone="success">{message}</Alert>}
      {st?.notes?.map((n) => (
        <Alert key={n} tone="warning">
          {n}
        </Alert>
      ))}
      {st && d && (
        <div className="gc-grid gc-grid--2">
          <Card
            title={t('boot.title')}
            subtitle={t('boot.subtitle')}
            actions={
              <Badge tone={SB_TONE[st.secure_boot]}>
                {t(`boot.sb.${st.secure_boot}` as MessageKey)}
              </Badge>
            }
          >
            <dl className="gc-kv">
              <dt>{t('boot.firmware')}</dt>
              <dd>{st.uefi ? t('boot.uefi') : t('boot.bios')}</dd>
              <dt>{t('boot.secureBoot')}</dt>
              <dd>{t(`boot.sb.${st.secure_boot}` as MessageKey)}</dd>
              {st.lockdown && (
                <>
                  <dt>{t('boot.lockdown')}</dt>
                  <dd>{st.lockdown}</dd>
                </>
              )}
              <dt>{t('boot.mok')}</dt>
              <dd>{yesNo(st.mok_enrolled)}</dd>
              {st.shim_on_esp !== undefined && (
                <>
                  <dt>{t('boot.shim')}</dt>
                  <dd>{st.shim_on_esp ? t('boot.shimYes') : t('boot.shimNo')}</dd>
                </>
              )}
              {st.cpu_isolation && (
                <>
                  <dt>{t('boot.cpuIsolation')}</dt>
                  <dd>
                    {t(`boot.iso.${st.cpu_isolation.mode}` as MessageKey, {
                      cpus: st.cpu_isolation.isolated ?? '',
                    })}
                  </dd>
                </>
              )}
              <dt>{t('boot.tpm')}</dt>
              <dd>
                {st.tpm.present
                  ? t('boot.tpmVersion', { version: st.tpm.version ?? '?' })
                  : t('boot.tpmNone')}
              </dd>
            </dl>
            {admin && st.shim_on_esp === false && (
              <div>
                <Button onClick={() => setEspConfirm(true)}>{t('boot.esp')}</Button>
              </div>
            )}
          </Card>
          <Card title={t('boot.data')} subtitle={t('boot.dataHelp')}>
            {!d.managed ? (
              <p className="gc-note">{t('boot.notManaged')}</p>
            ) : (
              <dl className="gc-kv">
                <dt>{t('boot.state')}</dt>
                <dd>
                  <Badge tone={d.state === 'encrypted' ? 'success' : 'neutral'}>
                    {t(`boot.state.${d.state ?? 'plain'}` as MessageKey)}
                  </Badge>
                </dd>
                {d.unlock && (
                  <>
                    <dt>{t('boot.unlock')}</dt>
                    <dd>{t(`boot.unlock.${d.unlock}` as MessageKey)}</dd>
                  </>
                )}
                {d.resealed && (
                  <>
                    <dt>{t('boot.resealed')}</dt>
                    <dd>{d.resealed}</dd>
                  </>
                )}
                {d.policy && (
                  <>
                    <dt>{t('boot.policy')}</dt>
                    <dd className="mono">DATA_ENCRYPTION={d.policy}</dd>
                  </>
                )}
              </dl>
            )}
          </Card>
        </div>
      )}
      {d?.managed && d.state === 'encrypted' && (
        <Card title={t('boot.recoveryTitle')}>
          {d.recovery_key_pending ? (
            <div className="gc-stack">
              <Alert tone="warning">{t('boot.recoveryPending')}</Alert>
              {show.isError && <Alert tone="danger">{errorMessage(show.error)}</Alert>}
              {key && (
                <p className="mono" aria-label={t('boot.recoveryTitle')}>
                  {key}
                </p>
              )}
              {admin && (
                <div>
                  {!key ? (
                    <Button onClick={() => show.mutate()} disabled={show.isPending}>
                      {t('boot.showKey')}
                    </Button>
                  ) : (
                    <Button variant="primary" onClick={() => setConfirm(true)}>
                      {t('boot.confirmKey')}
                    </Button>
                  )}
                </div>
              )}
            </div>
          ) : (
            <p className="gc-note">{t('boot.recoveryNone')}</p>
          )}
        </Card>
      )}
      <Dialog
        open={confirm}
        title={t('boot.confirmTitle')}
        onClose={() => setConfirm(false)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setConfirm(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="danger"
              onClick={() => recorded.mutate()}
              disabled={recorded.isPending}
            >
              {t('boot.confirmKey')}
            </Button>
          </>
        }
      >
        {recorded.isError && <Alert tone="danger">{errorMessage(recorded.error)}</Alert>}
        <p>{t('boot.confirmHelp')}</p>
      </Dialog>
      <Dialog
        open={espConfirm}
        title={t('boot.espTitle')}
        onClose={() => setEspConfirm(false)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setEspConfirm(false)}>
              {t('common.cancel')}
            </Button>
            <Button variant="primary" onClick={() => esp.mutate()} disabled={esp.isPending}>
              {t('boot.esp')}
            </Button>
          </>
        }
      >
        {esp.isError && <Alert tone="danger">{errorMessage(esp.error)}</Alert>}
        <p>{t('boot.espHelp')}</p>
      </Dialog>
    </div>
  )
}
