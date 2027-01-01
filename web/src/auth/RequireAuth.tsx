import { Navigate, Outlet, useLocation } from 'react-router'
import { t } from '../i18n'
import { useAuth } from './AuthProvider'

/** Route guard: sends unauthenticated visitors to /login and fresh appliances to /setup. */
export function RequireAuth() {
  const { status, session } = useAuth()
  const location = useLocation()
  if (status === 'loading') {
    return (
      <div className="gc-centered" role="status">
        {t('common.loading')}
      </div>
    )
  }
  if (status === 'setup') return <Navigate to="/setup" replace />
  if (status === 'anonymous') {
    const portal = /^\/ipdr(\/|$)/.test(location.pathname)
    return (
      <Navigate
        to={portal ? '/ipdr/login' : '/login'}
        replace
        state={{ from: location.pathname }}
      />
    )
  }
  const only = session?.role === 'ipdr'
  // Policy requires a second factor this admin has not enrolled: only enrolment is reachable.
  const account = only ? '/ipdr/account' : '/system/account'
  if (session?.mfa_enrollment_required && location.pathname !== account) {
    return <Navigate to={account} replace />
  }
  // The ipdr role has the IPDR portal and nothing else (ADR-0183; the API enforces it).
  if (only && !/^\/ipdr(\/|$)/.test(location.pathname)) return <Navigate to="/ipdr" replace />
  return <Outlet />
}
