import { Navigate, Route, Routes } from 'react-router'
import { t } from '../i18n'
import { CentralShell } from './Shell'
import { DeviceDetail } from './pages/DeviceDetail'
import { Devices } from './pages/Devices'
import { Enrollment } from './pages/Enrollment'
import { Groups } from './pages/Groups'
import { CentralLogin } from './pages/Login'

/** Gencore Central routes (UI-08 slice 1). */
export function CentralApp() {
  return (
    <Routes>
      <Route path="login" element={<CentralLogin />} />
      <Route element={<CentralShell />}>
        <Route index element={<Navigate to="/devices" replace />} />
        <Route path="devices" element={<Devices />} />
        <Route path="devices/:id" element={<DeviceDetail />} />
        <Route path="groups" element={<Groups />} />
        <Route path="enrollment" element={<Enrollment />} />
        <Route path="*" element={<p className="gc-empty">{t('app.notFound')}</p>} />
      </Route>
    </Routes>
  )
}
