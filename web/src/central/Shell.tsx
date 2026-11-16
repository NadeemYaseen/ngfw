import { NavLink, Navigate, Outlet, useLocation } from 'react-router'
import { Badge, Button } from '../design/components'
import { useTheme } from '../design/theme/ThemeProvider'
import { t } from '../i18n'
import type { MessageKey } from '../i18n'
import '../layout/shell.css'
import { useCentralAuth } from './auth'

const NAV: Array<{ to: string; key: MessageKey }> = [
  { to: '/devices', key: 'central.nav.devices' },
  { to: '/groups', key: 'central.nav.groups' },
  { to: '/enrollment', key: 'central.nav.enrollment' },
]

/** Requires a session; restricted sessions (admin without MFA) see a notice instead of pages. */
export function CentralShell() {
  const { status, me, logout } = useCentralAuth()
  const { resolved, toggle } = useTheme()
  const location = useLocation()
  if (status === 'loading') return <p className="gc-empty">{t('common.loading')}</p>
  if (status === 'anonymous')
    return <Navigate to="/login" replace state={{ from: location.pathname }} />
  return (
    <div className="gc-shell">
      <a className="gc-skip" href="#main">
        {t('app.skipToContent')}
      </a>
      <aside className="gc-sidebar">
        <div className="gc-brand">
          <span className="gc-brand__mark" aria-hidden="true" />
          <span className="gc-brand__name">{t('central.name')}</span>
        </div>
        <nav aria-label={t('nav.primary')}>
          <ul className="gc-nav">
            {NAV.map((item) => (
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
        <Badge tone="info">{t('app.mode.central')}</Badge>
        <div className="gc-header__spacer" />
        {me && (
          <span className="gc-header__user">
            <span className="mono">{me.name}</span>
            <Badge>{me.role || t('central.role.scoped')}</Badge>
          </span>
        )}
        <Button variant="ghost" size="sm" onClick={() => void logout()}>
          {t('app.logout')}
        </Button>
        <Button
          variant="ghost"
          size="sm"
          onClick={toggle}
          aria-label={t('app.theme.toggle')}
          aria-pressed={resolved === 'dark'}
        >
          {resolved === 'dark' ? t('app.theme.light') : t('app.theme.dark')}
        </Button>
      </header>
      <main id="main" className="gc-main" tabIndex={-1}>
        {me?.restricted ? <p className="gc-empty">{t('central.restricted')}</p> : <Outlet />}
      </main>
    </div>
  )
}
