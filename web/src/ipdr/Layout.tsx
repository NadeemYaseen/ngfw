import { NavLink, Outlet } from 'react-router'
import type { ReactNode } from 'react'
import { Alert, Button } from '../design/components'
import { useTheme } from '../design/theme/ThemeProvider'
import { t } from '../i18n'
import type { MessageKey } from '../i18n'
import '../layout/shell.css'
import { MeProvider, errorText, useMeQuery } from './client'
import './ipdr.css'
import { PurposeProvider } from './purpose'
import type { Branding, Me } from './types'

const NAV: Array<{ to: string; key: MessageKey; admin?: boolean; end?: boolean }> = [
  { to: '/ipdr', key: 'ipdr.nav.overview', end: true },
  { to: '/ipdr/search', key: 'ipdr.nav.search' },
  { to: '/ipdr/subscribers', key: 'ipdr.nav.subscribers' },
  { to: '/ipdr/cases', key: 'ipdr.nav.cases' },
  { to: '/ipdr/searches', key: 'ipdr.nav.searches' },
  { to: '/ipdr/capacity', key: 'ipdr.nav.capacity' },
  { to: '/ipdr/verify', key: 'ipdr.nav.verify' },
  { to: '/ipdr/settings', key: 'ipdr.nav.settings', admin: true },
]

export interface NavExtra {
  to: string
  label: string
  admin?: boolean
}

function Nav({ me, extra = [], inner }: { me?: Me; extra?: NavExtra[]; inner?: boolean }) {
  const items = [
    ...NAV.map((n) => ({ ...n, label: t(n.key) })),
    ...extra.map((n) => ({ ...n, end: false })),
  ]
  return (
    <nav aria-label={t('ipdr.nav.label')}>
      <ul className={inner ? 'ipdr-nav ipdr-nav--inner' : 'ipdr-nav'}>
        {items
          .filter((n) => !n.admin || me?.admin)
          .map((n) => (
            <li key={n.to}>
              <NavLink
                to={n.to}
                end={n.end}
                className={({ isActive }) => (isActive ? 'gc-nav__link is-active' : 'gc-nav__link')}
              >
                {n.label}
              </NavLink>
            </li>
          ))}
      </ul>
    </nav>
  )
}

/** The operator's logo and name. */
export function Brand({ b }: { b?: Partial<Branding> }) {
  return (
    <div className="ipdr-portal__brand">
      {b?.logo && b.logo_type ? (
        <img className="ipdr-logo" src={`data:${b.logo_type};base64,${b.logo}`} alt="" />
      ) : (
        <span
          className="gc-brand__mark"
          style={b?.color ? { background: b.color } : undefined}
          aria-hidden="true"
        />
      )}
      <span>
        {b?.organisation ? `${b.organisation} · ${t('ipdr.title')}` : t('ipdr.portalName')}
      </span>
    </div>
  )
}

/** Loads who the caller is, then shows the pages. */
function Body({ q }: { q: ReturnType<typeof useMeQuery> }) {
  if (q.isError) return <Alert tone="danger">{errorText(q.error)}</Alert>
  if (!q.data) return <p className="gc-empty">{t('common.loading')}</p>
  return (
    <MeProvider value={q.data}>
      <PurposeProvider>
        <Outlet />
      </PurposeProvider>
    </MeProvider>
  )
}

/** The IPDR pages inside the main console, for administrators. */
export function IPDRSection({ extra }: { extra?: NavExtra[] }) {
  const q = useMeQuery()
  return (
    <>
      <Nav me={q.data} extra={extra} inner />
      <Body q={q} />
    </>
  )
}

/** The portal: the same pages and nothing else of the product (ADR-0183 §2). */
export function PortalShell({
  user,
  onLogout,
  actions,
}: {
  user: string
  onLogout: () => void
  actions?: ReactNode
}) {
  const q = useMeQuery()
  const { resolved, toggle } = useTheme()
  return (
    <div className="ipdr-portal">
      <a className="gc-skip" href="#main">
        {t('app.skipToContent')}
      </a>
      <header
        className="ipdr-portal__header"
        style={
          q.data?.settings.color ? { borderTop: `4px solid ${q.data.settings.color}` } : undefined
        }
      >
        <Brand b={q.data?.settings} />
        <div className="gc-header__spacer" />
        {actions}
        <NavLink to="/ipdr/account" className="gc-header__user">
          <span className="mono">{user}</span>
        </NavLink>
        <Button variant="ghost" size="sm" onClick={onLogout}>
          {t('app.logout')}
        </Button>
        <Button variant="ghost" size="sm" onClick={toggle} title={t('app.theme.toggle')}>
          {resolved === 'dark' ? t('app.theme.light') : t('app.theme.dark')}
        </Button>
      </header>
      <Nav me={q.data} />
      <main id="main" className="ipdr-portal__main" tabIndex={-1}>
        <Body q={q} />
      </main>
    </div>
  )
}
