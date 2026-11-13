import { Navigate, Route, Routes } from 'react-router'
import { AppShell } from './layout/AppShell'
import { Dashboard } from './pages/Dashboard'
import { Placeholder } from './pages/Placeholder'
import { t } from './i18n'

/** Route table. Every primary navigation entry has a page; unbuilt areas render a Placeholder
 *  pointing at the task that delivers them (docs/plan/03-tasks.md). */
export default function App() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<Navigate to="/dashboard" replace />} />
        <Route path="dashboard" element={<Dashboard />} />
        <Route path="network" element={<Placeholder title={t('nav.network')} task="UI-03" />} />
        <Route path="policy" element={<Placeholder title={t('nav.policy')} task="UI-04" />} />
        <Route
          path="applications"
          element={<Placeholder title={t('nav.applications')} task="UI-07" />}
        />
        <Route path="threats" element={<Placeholder title={t('nav.threats')} task="UI-06" />} />
        <Route path="clients" element={<Placeholder title={t('nav.clients')} task="UI-06" />} />
        <Route
          path="forensics"
          element={<Placeholder title={t('nav.forensics')} task="CAP-04" />}
        />
        <Route path="system" element={<Placeholder title={t('nav.system')} task="UI-02" />} />
        <Route path="*" element={<Placeholder title={t('app.notFound')} />} />
      </Route>
    </Routes>
  )
}
