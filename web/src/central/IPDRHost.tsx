import { useMemo } from 'react'
import type { ReactNode } from 'react'
import { Navigate, Outlet, useLocation } from 'react-router'
import { t } from '../i18n'
import { IPDRClientProvider } from '../ipdr/client'
import type { IPDRClient } from '../ipdr/client'
import { IPDRSection, PortalShell } from '../ipdr/Layout'
import type { NavExtra } from '../ipdr/Layout'
import { ipdrOnly } from './access'
import { call, download } from './api'
import { useCentralAuth } from './auth'
import { ReauthProvider } from './Reauth'

const BASE = '/api/v1/ipdr'

const base: Omit<IPDRClient, 'portal'> = {
  call: (path, opts) => call(BASE + path, opts),
  download: (path) => download(BASE + path, 'ipdr'),
}

function useClient(): IPDRClient {
  const { me } = useCentralAuth()
  return useMemo(() => {
    const other = me?.tenants?.find((x) => x.id === me.tenant && !x.default)
    const portal = `${window.location.origin}/ipdr/login${other ? `?tenant=${other.id}` : ''}`
    return { ...base, portal }
  }, [me])
}

/** The IPDR pages inside Central's console, for administrators. */
export function CentralIPDRSection({ extra }: { extra?: NavExtra[] }) {
  const client = useClient()
  return (
    <IPDRClientProvider client={client}>
      <IPDRSection extra={extra} />
    </IPDRClientProvider>
  )
}

/**
 * Chooses the frame of everything below it: a user with the ipdr role alone gets the portal and
 * nothing else; the others get the console, which is this component's child route.
 */
export function PortalGate({ console }: { console: ReactNode }) {
  const { status, me, logout } = useCentralAuth()
  const location = useLocation()
  const client = useClient()
  const inPortal = location.pathname === '/ipdr' || location.pathname.startsWith('/ipdr/')
  if (status === 'loading') return <p className="gc-empty">{t('common.loading')}</p>
  if (status === 'anonymous' && inPortal)
    return <Navigate to="/ipdr/login" replace state={{ from: location.pathname }} />
  if (!me || !ipdrOnly(me)) return console
  if (!inPortal)
    return <Navigate to={location.pathname === '/account' ? '/ipdr/account' : '/ipdr'} replace />
  return (
    <IPDRClientProvider client={client}>
      <PortalShell user={me.name} onLogout={() => void logout()} />
      <ReauthProvider />
    </IPDRClientProvider>
  )
}

/** Below the console the pages sit in their section; in the portal the shell already has it. */
export function IPDRFrame({ extra }: { extra?: NavExtra[] }) {
  const { me } = useCentralAuth()
  return me && ipdrOnly(me) ? <Outlet /> : <CentralIPDRSection extra={extra} />
}
