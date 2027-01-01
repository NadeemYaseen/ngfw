import { Navigate, Route, Routes } from 'react-router'
import { useLiveInvalidation } from './api/hooks'
import { useAuth } from './auth/AuthProvider'
import { RequireAuth } from './auth/RequireAuth'
import { IPDRHost } from './ipdr/Host'
import { ipdrRoutes } from './ipdr/routes'
import { AppShell } from './layout/AppShell'
import { Login } from './pages/auth/Login'
import { Setup } from './pages/auth/Setup'
import { Dashboard } from './pages/Dashboard'
import { ClientDetail } from './pages/explore/ClientDetail'
import { Clients } from './pages/explore/Clients'
import { UserDetail } from './pages/explore/UserDetail'
import { Threats } from './pages/explore/Threats'
import { Placeholder } from './pages/Placeholder'
import { Advanced } from './pages/network/Advanced'
import { Dhcp } from './pages/network/Dhcp'
import { Dns } from './pages/network/Dns'
import { Interfaces } from './pages/network/Interfaces'
import { NetworkLayout } from './pages/network/shared'
import { Routing } from './pages/network/Routing'
import { StaticRoutes } from './pages/network/StaticRoutes'
import { Vpn } from './pages/network/Vpn'
import { PolicyLayout } from './pages/policy/common'
import { Connections } from './pages/policy/Connections'
import { Defaults } from './pages/policy/Defaults'
import { TlsInspectionPage } from './pages/policy/TlsInspection'
import { Users as PolicyUsers } from './pages/policy/Users'
import { Nat } from './pages/policy/Nat'
import { Profiles } from './pages/policy/Profiles'
import { Queues } from './pages/policy/Queues'
import { WanRoutes } from './pages/policy/WanRoutes'
import { Objects } from './pages/policy/Objects'
import { Rules } from './pages/policy/Rules'
import { Zones } from './pages/policy/Zones'
import { Account } from './pages/system/Account'
import { ApiKeys } from './pages/system/ApiKeys'
import { Audit } from './pages/system/Audit'
import { Notifications } from './pages/system/Notifications'
import { Diagnostics } from './pages/diagnostics/Diagnostics'
import { Applications } from './pages/explore/Applications'
import { Backup } from './pages/system/Backup'
import { CentralLink } from './pages/system/CentralLink'
import { License } from './pages/system/License'
import { BootSecurity } from './pages/system/BootSecurity'
import { Configuration } from './pages/system/Configuration'
import { Hardware } from './pages/system/Hardware'
import { About } from './pages/system/About'
import { ManagementAccess } from './pages/system/ManagementAccess'
import { Snmp } from './pages/system/Snmp'
import { HighAvailability } from './pages/system/HighAvailability'
import { Logging } from './pages/system/Logging'
import { Retention } from './pages/system/Retention'
import { Reports } from './pages/Reports'
import { Overview } from './pages/system/Overview'
import { Support } from './pages/system/Support'
import { SystemLayout } from './pages/system/SystemLayout'
import { Updates } from './pages/system/Updates'
import { Users } from './pages/system/Users'
import { t } from './i18n'

/** Route table. Every primary navigation entry has a page; unbuilt areas render a Placeholder
 *  pointing at the task that delivers them (docs/plan/03-tasks.md). */
export default function App() {
  const { status, can } = useAuth()
  useLiveInvalidation(status === 'authenticated' && can('events:read'))
  return (
    <Routes>
      <Route path="login" element={<Login />} />
      <Route path="setup" element={<Setup />} />
      <Route path="ipdr/login" element={<Login portal />} />
      <Route element={<RequireAuth />}>
        <Route path="ipdr" element={<IPDRHost />}>
          <Route path="account" element={<Account />} />
          {ipdrRoutes}
        </Route>
        <Route element={<AppShell />}>
          <Route index element={<Navigate to="/dashboard" replace />} />
          <Route path="dashboard" element={<Dashboard />} />
          <Route path="network" element={<NetworkLayout />}>
            <Route index element={<Interfaces />} />
            <Route path="routes" element={<StaticRoutes />} />
            <Route path="routing" element={<Routing />} />
            <Route path="vpn" element={<Vpn />} />
            <Route path="dhcp" element={<Dhcp />} />
            <Route path="dns" element={<Dns />} />
            <Route path="advanced" element={<Advanced />} />
          </Route>
          <Route path="policy" element={<PolicyLayout />}>
            <Route index element={<Rules />} />
            <Route path="zones" element={<Zones />} />
            <Route path="objects" element={<Objects />} />
            <Route path="nat" element={<Nat />} />
            <Route path="profiles" element={<Profiles />} />
            <Route path="queues" element={<Queues />} />
            <Route path="wan-routes" element={<WanRoutes />} />
            <Route path="connections" element={<Connections />} />
            <Route path="tls-inspection" element={<TlsInspectionPage />} />
            <Route path="defaults" element={<Defaults />} />
            <Route path="users" element={<PolicyUsers />} />
          </Route>
          <Route path="applications" element={<Applications />} />
          <Route path="threats" element={<Threats />} />
          <Route path="reports" element={<Reports />} />
          <Route path="clients" element={<Clients />} />
          <Route path="clients/:ip" element={<ClientDetail />} />
          <Route path="clients/users/:user" element={<UserDetail />} />
          <Route path="forensics" element={<Diagnostics />} />
          <Route path="system" element={<SystemLayout />}>
            <Route index element={<Overview />} />
            <Route path="config" element={<Configuration />} />
            <Route path="users" element={<Users />} />
            <Route path="api-keys" element={<ApiKeys />} />
            <Route path="backup" element={<Backup />} />
            <Route path="audit" element={<Audit />} />
            <Route path="notifications" element={<Notifications />} />
            <Route path="account" element={<Account />} />
            <Route path="hardware" element={<Hardware />} />
            <Route path="about" element={<About />} />
            <Route path="management" element={<ManagementAccess />} />
            <Route path="snmp" element={<Snmp />} />
            <Route path="ha" element={<HighAvailability />} />
            <Route path="logging" element={<Logging />} />
            <Route path="retention" element={<Retention />} />
            <Route path="central" element={<CentralLink />} />
            <Route path="license" element={<License />} />
            <Route path="boot-security" element={<BootSecurity />} />
            <Route path="updates" element={<Updates />} />
            <Route path="support" element={<Support />} />
          </Route>
          <Route path="*" element={<Placeholder title={t('app.notFound')} />} />
        </Route>
      </Route>
    </Routes>
  )
}
