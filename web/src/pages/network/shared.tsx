/* eslint-disable react-refresh/only-export-components -- layout plus helpers shared by the network pages */
import { useState } from 'react'
import { Link, NavLink, Outlet } from 'react-router'
import type { PatchOp } from '../../api/appconfig'
import { usePatchCandidate, useWorkingConfig } from '../../api/hooks'
import type { WorkingConfig } from '../../api/hooks'
import type { Problem } from '../../api/types'
import { usePolicyAccess, usePolicySource } from '../policy/source'
import { Alert, Badge, PageHeader } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { errorMessage } from '../system/util'

const SECTIONS: Array<{ to: string; key: MessageKey; end?: boolean }> = [
  { to: '/network', key: 'network.interfaces', end: true },
  { to: '/network/routes', key: 'network.routes' },
  { to: '/network/routing', key: 'network.routingTab' },
  { to: '/network/dhcp', key: 'network.dhcp' },
  { to: '/network/dns', key: 'network.dns' },
  { to: '/network/vpn', key: 'network.vpn' },
  { to: '/network/advanced', key: 'network.advanced' },
]

/** Network area frame: secondary navigation and the candidate banner. */
export function NetworkLayout() {
  const working = useWorkingConfig()
  return (
    <>
      <PageHeader title={t('nav.network')} subtitle={t('network.subtitle')} />
      <nav className="gc-subnav" aria-label={t('network.sections')}>
        {SECTIONS.map((s) => (
          <NavLink
            key={s.to}
            to={s.to}
            end={s.end}
            className={({ isActive }) => (isActive ? 'is-active' : undefined)}
          >
            {t(s.key)}
          </NavLink>
        ))}
      </nav>
      {working.isError && <Alert tone="danger">{errorMessage(working.error)}</Alert>}
      {working.data && <CandidateBanner working={working.data} />}
      <Outlet />
    </>
  )
}

export function CandidateBanner({ working }: { working: WorkingConfig }) {
  if (working.source !== 'candidate') {
    return <p className="gc-note">{t('network.editingRunning')}</p>
  }
  const errors = working.problems.filter((p) => p.severity === 'error').length
  return (
    <Alert
      tone={errors > 0 ? 'warning' : 'info'}
      title={t('network.candidateTitle')}
      actions={<Link to="/system/config">{t('network.reviewCommit')}</Link>}
    >
      {errors > 0 ? t('network.candidateErrors', { n: errors }) : t('network.candidateClean')}
    </Alert>
  )
}

/** Problems whose JSON Pointer is the given path or lies below it. */
export function problemsUnder(problems: Problem[], path: string): Problem[] {
  return problems.filter((p) => p.path === path || p.path.startsWith(path + '/'))
}

/** Inline badges for problems under a path (used in table rows). */
export function RowProblems({ problems }: { problems: Problem[] }) {
  if (problems.length === 0) return null
  const errors = problems.filter((p) => p.severity === 'error')
  return (
    <span title={problems.map((p) => `${p.path}: ${p.message}`).join('\n')}>
      <Badge tone={errors.length ? 'danger' : 'warning'}>
        {errors.length
          ? t('network.errors', { n: errors.length })
          : t('network.warnings', { n: problems.length })}
      </Badge>
    </span>
  )
}

/** Saves a patch, exposing busy/error state for dialogs. */
export function useSave(onDone?: () => void) {
  const src = usePolicySource()
  const patch = usePatchCandidate()
  const [error, setError] = useState<string | null>(null)
  const [srcBusy, setSrcBusy] = useState(false)
  const save = (ops: PatchOp[]) => {
    setError(null)
    if (src) {
      // A Central policy package (ADR-0162).
      setSrcBusy(true)
      src
        .patch(ops)
        .then(
          () => onDone?.(),
          (e: unknown) => setError(errorMessage(e)),
        )
        .finally(() => setSrcBusy(false))
      return
    }
    patch.mutate(ops, {
      onSuccess: () => onDone?.(),
      onError: (e) => setError(errorMessage(e)),
    })
  }
  return { save, busy: src ? srcBusy : patch.isPending, error, clearError: () => setError(null) }
}

/** True when the session may edit the configuration. */
export function useCanEdit() {
  return usePolicyAccess('config:write')
}
