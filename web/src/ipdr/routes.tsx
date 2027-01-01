import { Route } from 'react-router'
import { Capacity } from './pages/Capacity'
import { CaseDetail } from './pages/CaseDetail'
import { Cases } from './pages/Cases'
import { Overview } from './pages/Overview'
import { Result } from './pages/Result'
import { Search } from './pages/Search'
import { Searches } from './pages/Searches'
import { Settings } from './pages/Settings'
import { Subscriber } from './pages/Subscriber'
import { Subscribers } from './pages/Subscribers'
import { Verify } from './pages/Verify'

/** The pages below /ipdr, the same on the appliance and in Central. */
export const ipdrRoutes = (
  <>
    <Route index element={<Overview />} />
    <Route path="search" element={<Search />} />
    <Route path="searches" element={<Searches />} />
    <Route path="searches/:id" element={<Result />} />
    <Route path="subscribers" element={<Subscribers />} />
    <Route path="subscriber" element={<Subscriber />} />
    <Route path="cases" element={<Cases />} />
    <Route path="cases/:id" element={<CaseDetail />} />
    <Route path="capacity" element={<Capacity />} />
    <Route path="verify" element={<Verify />} />
    <Route path="settings" element={<Settings />} />
  </>
)
