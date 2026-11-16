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
    return <Navigate to="/login" replace state={{ from: location.pathname }} />
  }
  // Policy requires a second factor this admin has not enrolled: only enrolment is reachable.
  if (session?.mfa_enrollment_required && location.pathname !== '/system/account') {
    return <Navigate to="/system/account" replace />
  }
  return <Outlet />
}
