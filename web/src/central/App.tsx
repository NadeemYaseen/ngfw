import { Navigate, Route, Routes } from 'react-router'
import { t } from '../i18n'
import { ipdrRoutes } from '../ipdr/routes'
import { IPDRFrame, PortalGate } from './IPDRHost'
import { CentralShell } from './Shell'
import { DeviceDetail } from './pages/DeviceDetail'
import { Devices } from './pages/Devices'
import { Account } from './pages/Account'
import { Alerts } from './pages/Alerts'
import { Audit } from './pages/Audit'
import { Nat } from '../pages/policy/Nat'
import { Objects } from '../pages/policy/Objects'
import { Rules } from '../pages/policy/Rules'
import { WanRoutes } from '../pages/policy/WanRoutes'
import { Zones } from '../pages/policy/Zones'
import { ConfigObjects } from './pages/ConfigObjects'
import { PackagePolicy } from './pages/PackagePolicy'
import { Enrollment } from './pages/Enrollment'
import { GroupDetail } from './pages/GroupDetail'
import { Groups } from './pages/Groups'
import { Licenses } from './pages/Licenses'
import { CentralLogin } from './pages/Login'
import { Releases } from './pages/Releases'
import { FlowSourceDetail } from './pages/FlowSourceDetail'
import { FlowSources } from './pages/FlowSources'
import { Reports } from './pages/Reports'
import { RolloutDetail } from './pages/RolloutDetail'
import { Routers } from './pages/Routers'
import { SignIn } from './pages/SignIn'
import { Tenants } from './pages/Tenants'
import { Users } from './pages/Users'

/** Central's own page among the IPDR ones. */
const ROUTERS = [{ to: '/ipdr/routers', label: t('central.routers.title'), admin: true }]

/** Gencore Central routes (UI-08). */
export function CentralApp() {
  return (
    <Routes>
      <Route path="login" element={<CentralLogin />} />
      <Route path="ipdr/login" element={<CentralLogin portal />} />
      <Route element={<PortalGate console={<CentralShell />} />}>
        <Route path="ipdr" element={<IPDRFrame extra={ROUTERS} />}>
          {ipdrRoutes}
          <Route path="routers" element={<Routers />} />
          <Route path="account" element={<Account />} />
        </Route>
        <Route index element={<Navigate to="/devices" replace />} />
        <Route path="devices" element={<Devices />} />
        <Route path="devices/:id" element={<DeviceDetail />} />
        <Route path="groups" element={<Groups />} />
        <Route path="groups/:id" element={<GroupDetail />} />
        <Route path="config" element={<ConfigObjects />} />
        <Route path="config/packages/:id/policy" element={<PackagePolicy />}>
          <Route index element={<Rules />} />
          <Route path="zones" element={<Zones />} />
          <Route path="objects" element={<Objects />} />
          <Route path="nat" element={<Nat />} />
          <Route path="wan-routes" element={<WanRoutes />} />
        </Route>
        <Route path="users" element={<Users />} />
        <Route path="tenants" element={<Tenants />} />
        <Route path="sign-in" element={<SignIn />} />
        <Route path="audit" element={<Audit />} />
        <Route path="alerts" element={<Alerts />} />
        <Route path="reports" element={<Reports />} />
        <Route path="flows" element={<FlowSources />} />
        <Route path="flows/:id" element={<FlowSourceDetail />} />
        <Route path="account" element={<Account />} />
        <Route path="releases" element={<Releases />} />
        <Route path="releases/rollouts/:id" element={<RolloutDetail />} />
        <Route path="enrollment" element={<Enrollment />} />
        <Route path="licenses" element={<Licenses />} />
        <Route path="*" element={<p className="gc-empty">{t('app.notFound')}</p>} />
      </Route>
    </Routes>
  )
}
