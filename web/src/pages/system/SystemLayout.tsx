import { NavLink, Outlet } from 'react-router'
import { useAuth } from '../../auth/AuthProvider'
import { PageHeader } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'

const SECTIONS: Array<{ to: string; key: MessageKey; perm?: string; end?: boolean }> = [
  { to: '/system', key: 'system.overview', end: true },
  { to: '/system/config', key: 'system.config', perm: 'config:read' },
  { to: '/system/users', key: 'system.users', perm: 'users:manage' },
  { to: '/system/api-keys', key: 'system.apiKeys', perm: 'apikeys:manage' },
  { to: '/system/backup', key: 'system.backup', perm: 'system:backup' },
  { to: '/system/audit', key: 'system.audit', perm: 'audit:read' },
  { to: '/system/notifications', key: 'system.notifications', perm: 'config:read' },
  { to: '/system/management', key: 'system.management', perm: 'config:read' },
  { to: '/system/snmp', key: 'system.snmp', perm: 'config:read' },
  { to: '/system/ha', key: 'system.ha', perm: 'config:read' },
  { to: '/system/logging', key: 'system.logging', perm: 'config:read' },
  { to: '/system/retention', key: 'system.retention', perm: 'config:read' },
  { to: '/system/account', key: 'system.account' },
  { to: '/system/hardware', key: 'system.hardware' },
  { to: '/system/central', key: 'system.central' },
  { to: '/system/license', key: 'system.license' },
  { to: '/system/boot-security', key: 'system.bootSecurity' },
  { to: '/system/updates', key: 'system.updates' },
  { to: '/system/support', key: 'system.support' },
  { to: '/system/about', key: 'system.about' },
]

/** System area: secondary navigation + routed sections (UI-02). */
export function SystemLayout() {
  const { can } = useAuth()
  return (
    <>
      <PageHeader title={t('nav.system')} subtitle={t('system.subtitle')} />
      <nav className="gc-subnav" aria-label={t('system.sections')}>
        {SECTIONS.filter((s) => !s.perm || can(s.perm)).map((s) => (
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
      <Outlet />
    </>
  )
}
