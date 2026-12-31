/* eslint-disable react-refresh/only-export-components -- layout plus helpers shared by the policy pages */
import { useState } from 'react'
import { NavLink, Outlet } from 'react-router'
import type { ApplianceConfig } from '../../api/appconfig'
import { useWorkingConfig } from '../../api/hooks'
import type { WorkingConfig } from '../../api/hooks'
import { starterPolicy } from '../../api/policy'
import type { Action, Policy } from '../../api/policy'
import { Alert, Badge, Button, Card, Input, PageHeader } from '../../design/components'
import type { BadgeTone } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { CandidateBanner, useCanEdit, useSave } from '../network/shared'
import { usePolicySource, useSaveLabel } from './source'
import { errorMessage } from '../system/util'

const SECTIONS: Array<{ to: string; key: MessageKey; end?: boolean }> = [
  { to: '/policy', key: 'policy.rules', end: true },
  { to: '/policy/zones', key: 'policy.zones' },
  { to: '/policy/objects', key: 'policy.objects' },
  { to: '/policy/nat', key: 'policy.nat' },
  { to: '/policy/users', key: 'policy.usersTab' },
  { to: '/policy/profiles', key: 'policy.profiles' },
  { to: '/policy/queues', key: 'policy.queues' },
  { to: '/policy/wan-routes', key: 'policy.wanRoutes' },
  { to: '/policy/connections', key: 'policy.connections' },
  { to: '/policy/tls-inspection', key: 'tls.tab' },
  { to: '/policy/defaults', key: 'policy.defaults' },
]

/** Policy area frame; shows a starter card while the appliance has no policy yet. */
export function PolicyLayout() {
  const working = useWorkingConfig()
  const policy = working.data?.config.policy
  return (
    <>
      <PageHeader title={t('nav.policy')} subtitle={t('policy.subtitle')} />
      <nav className="gc-subnav" aria-label={t('policy.sections')}>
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
      {working.data && !policy && <StarterCard working={working.data} />}
      {policy && <Outlet />}
    </>
  )
}

function StarterCard({ working }: { working: WorkingConfig }) {
  const canEdit = useCanEdit()
  const [zone, setZone] = useState('lan')
  const { save, busy, error } = useSave()
  const ifaces = dataInterfaces(working.config)
  return (
    <Card title={t('policy.noneTitle')} subtitle={t('policy.noneSub')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <p>{t('policy.noneBody', { n: ifaces.length })}</p>
        {canEdit && (
          <>
            <Input
              label={t('policy.firstZone')}
              value={zone}
              onChange={(e) => setZone(e.target.value)}
            />
            <div className="gc-form__actions">
              <Button
                variant="primary"
                disabled={busy || !/^[a-zA-Z0-9_-]{1,32}$/.test(zone)}
                onClick={() =>
                  save([{ op: 'add', path: '/policy', value: starterPolicy(zone, ifaces) }])
                }
              >
                {t('policy.create')}
              </Button>
            </div>
          </>
        )}
      </div>
    </Card>
  )
}

/** Interfaces that can be placed in zones: data-plane L3 interfaces and tunnels (not management). */
export function dataInterfaces(cfg: ApplianceConfig): string[] {
  const n = cfg.network
  const vpn =
    (cfg.vpn as
      { wireguard?: Array<{ name: string }>; ipsec?: Array<{ interface?: string }> } | undefined) ??
    {}
  const names = [
    ...(n.interfaces ?? []).filter((i) => !i.management),
    ...(n.bonds ?? []),
    ...(n.vlans ?? []),
    ...(n.bridges ?? []),
  ]
    // Bond members, bridge members and PPPoE sources are not zone interfaces themselves.
    .filter((i) => !(n.bonds ?? []).some((b) => b.members.includes(i.name)))
    .filter((i) => !(n.bridges ?? []).some((b) => b.members.includes(i.name)))
    .filter((i) => !(n.pppoe ?? []).some((p) => p.source === i.name))
    .map((i) => i.name)
  for (const p of n.pppoe ?? []) names.push(p.name)
  for (const w of vpn.wireguard ?? []) names.push(w.name)
  for (const c of vpn.ipsec ?? []) if (c.interface) names.push(c.interface)
  return [...new Set(names)]
}

/** The policy of the working document (pages render only when it exists). */
export function usePolicy(): {
  policy: Policy
  config: ApplianceConfig
  problems: WorkingConfig['problems']
} | null {
  const src = usePolicySource()
  const working = useWorkingConfig(!src)
  if (src) {
    const policy = src.config.policy
    return policy ? { policy, config: src.config, problems: src.problems } : null
  }
  const policy = working.data?.config.policy
  if (!working.data || !policy) return null
  return { policy, config: working.data.config, problems: working.data.problems }
}

const ACTION_TONE: Record<Action, BadgeTone> = {
  allow: 'success',
  deny: 'danger',
  reject: 'warning',
}

export function ActionBadge({ action }: { action: Action }) {
  return <Badge tone={ACTION_TONE[action]}>{action}</Badge>
}

/** Renders a list of names, or "any" when empty. */
export function Names({ list }: { list?: string[] }) {
  if (!list || list.length === 0) return <span className="gc-note">{t('policy.any')}</span>
  return <span className="mono">{list.join(', ')}</span>
}

export const ACTIONS: Array<{ value: Action; label: string }> = [
  { value: 'allow', label: 'allow' },
  { value: 'deny', label: 'deny' },
  { value: 'reject', label: 'reject' },
]

export const LOG_MODES = [
  { value: 'none', label: t('policy.log.none') },
  { value: 'start', label: t('policy.log.start') },
  { value: 'end', label: t('policy.log.end') },
  { value: 'both', label: t('policy.log.both') },
]

export const NAME_RE = /^[a-zA-Z0-9_.-]{1,64}$/

/** The save button's label for the current policy source. */
export function SaveLabel() {
  return useSaveLabel()
}
