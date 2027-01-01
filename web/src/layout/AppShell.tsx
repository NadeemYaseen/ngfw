import type { ReactNode } from 'react'
import { NavLink, Outlet } from 'react-router'
import { useAuth } from '../auth/AuthProvider'
import { Badge, Button } from '../design/components'
import { useTheme } from '../design/theme/ThemeProvider'
import { t } from '../i18n'
import type { MessageKey } from '../i18n'
import './shell.css'

const NAV: Array<{ to: string; key: MessageKey; need?: string }> = [
  { to: '/dashboard', key: 'nav.dashboard' },
  { to: '/network', key: 'nav.network' },
  { to: '/policy', key: 'nav.policy' },
  { to: '/applications', key: 'nav.applications' },
  { to: '/threats', key: 'nav.threats' },
  { to: '/clients', key: 'nav.clients' },
  { to: '/forensics', key: 'nav.forensics' },
  { to: '/reports', key: 'nav.reports' },
  { to: '/ipdr', key: 'nav.ipdr', need: 'ipdr:use' },
  { to: '/system', key: 'nav.system' },
]

/** Application frame: skip link, sidebar navigation, header with theme toggle, routed content. */
export function AppShell({ children }: { children?: ReactNode }) {
  const { resolved, toggle } = useTheme()
  const { session, logout, can } = useAuth()
  return (
    <div className="gc-shell">
      <a className="gc-skip" href="#main">
        {t('app.skipToContent')}
      </a>
      <aside className="gc-sidebar">
        <div className="gc-brand">
          <span className="gc-brand__mark" aria-hidden="true" />
          <span className="gc-brand__name">{t('app.name')}</span>
        </div>
        <nav aria-label={t('nav.primary')}>
          <ul className="gc-nav">
            {NAV.filter((item) => !item.need || can(item.need)).map((item) => (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  className={({ isActive }) =>
                    isActive ? 'gc-nav__link is-active' : 'gc-nav__link'
                  }
                >
                  {t(item.key)}
                </NavLink>
              </li>
            ))}
          </ul>
        </nav>
      </aside>
      <header className="gc-header">
        <Badge tone="info">{t('app.mode.standalone')}</Badge>
        <div className="gc-header__spacer" />
        {session && (
          <NavLink to="/system/account" className="gc-header__user">
            <span className="mono">{session.user}</span>
            <Badge>{session.role}</Badge>
          </NavLink>
        )}
        {session && (
          <Button variant="ghost" size="sm" onClick={() => void logout()}>
            {t('app.logout')}
          </Button>
        )}
        <Button variant="ghost" size="sm" onClick={toggle} title={t('app.theme.toggle')}>
          {resolved === 'dark' ? t('app.theme.light') : t('app.theme.dark')}
        </Button>
      </header>
      <main id="main" className="gc-main" tabIndex={-1}>
        {children ?? <Outlet />}
      </main>
    </div>
  )
}
