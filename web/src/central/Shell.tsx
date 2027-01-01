import { Link, NavLink, Navigate, Outlet, useLocation } from 'react-router'
import { Badge, Button, Select } from '../design/components'
import { useTheme } from '../design/theme/ThemeProvider'
import { t } from '../i18n'
import type { MessageKey } from '../i18n'
import '../layout/shell.css'
import { can, canIPDR } from './access'
import type { Me } from './api'
import { useCentralAuth } from './auth'
import { ReauthProvider } from './Reauth'

/** Navigation; `need` hides entries the caller cannot use (the API enforces it regardless). */
const NAV: Array<{ to: string; key: MessageKey; need?: (me: Me) => boolean }> = [
  { to: '/devices', key: 'central.nav.devices' },
  { to: '/groups', key: 'central.nav.groups' },
  { to: '/config', key: 'central.nav.config' },
  { to: '/alerts', key: 'central.nav.alerts' },
  { to: '/reports', key: 'central.nav.reports', need: (me) => can(me, 'auditor') },
  { to: '/flows', key: 'central.nav.flows', need: (me) => can(me, 'auditor') },
  { to: '/ipdr', key: 'nav.ipdr', need: canIPDR },
  // Release and rollout routes need a global role (they are not group-scoped).
  { to: '/releases', key: 'central.nav.releases', need: (me) => can(me, 'auditor') },
  {
    to: '/enrollment',
    key: 'central.nav.enrollment',
    need: (me) => can(me, 'operator') || me.bindings.some((b) => b.role !== 'auditor'),
  },
  { to: '/users', key: 'central.nav.users', need: (me) => can(me, 'admin') },
  // Tenants and sign-in settings belong to the provider operating Central (ADR-0136).
  { to: '/tenants', key: 'central.nav.tenants', need: (me) => !!me.provider && can(me, 'auditor') },
  { to: '/sign-in', key: 'central.nav.signIn', need: (me) => !!me.provider && can(me, 'admin') },
  { to: '/licenses', key: 'central.nav.licenses', need: (me) => can(me, 'auditor') },
  { to: '/audit', key: 'central.nav.audit', need: (me) => can(me, 'auditor') },
  { to: '/account', key: 'central.nav.account' },
]

/** Requires a session; restricted sessions (admin without MFA) see a notice instead of pages. */
export function CentralShell() {
  const { status, me, logout, switchTenant } = useCentralAuth()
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
            {NAV.filter((item) => !item.need || (me && item.need(me))).map((item) => (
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
        {me?.provider && (me.tenants?.length ?? 0) > 1 && (
          <Select
            label={t('central.tenant.switch')}
            value={me.tenant ?? ''}
            onChange={(e) => {
              const next = me.tenants?.find((x) => x.id === e.target.value)
              void switchTenant(next && !next.default ? next.id : null)
            }}
            options={(me.tenants ?? []).map((x) => ({
              value: x.id,
              label: x.disabled ? `${x.name} (${t('central.tenants.disabled')})` : x.name,
            }))}
          />
        )}
        {me && !me.provider && me.tenants?.[0] && (
          <Badge tone="neutral">{me.tenants[0].name}</Badge>
        )}
        {me && (
          <span className="gc-header__user">
            <span className="mono">{me.name}</span>
            <Badge>{me.role || t('central.role.scoped')}</Badge>
          </span>
        )}
        <Button variant="ghost" size="sm" onClick={() => void logout()}>
          {t('app.logout')}
        </Button>
        <Button variant="ghost" size="sm" onClick={toggle} title={t('app.theme.toggle')}>
          {resolved === 'dark' ? t('app.theme.light') : t('app.theme.dark')}
        </Button>
      </header>
      <main id="main" className="gc-main" tabIndex={-1}>
        {me?.restricted && location.pathname !== '/account' ? (
          <p className="gc-empty">
            {t('central.restricted')} <Link to="/account">{t('central.account.title')}</Link>
          </p>
        ) : (
          <Outlet />
        )}
      </main>
      <ReauthProvider />
    </div>
  )
}
