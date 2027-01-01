import { api, attachmentName, request, saveBlob } from '../api/client'
import { useAuth } from '../auth/AuthProvider'
import { AppShell } from '../layout/AppShell'
import { IPDRClientProvider } from './client'
import type { IPDRClient } from './client'
import { IPDRSection, PortalShell } from './Layout'

const BASE = '/api/v1/ipdr'

const client: IPDRClient = {
  portal: `${window.location.origin}/ipdr/login`,
  call: (path, opts) => api(BASE + path, opts),
  download: async (path) => {
    const res = await request(BASE + path)
    saveBlob(await res.blob(), attachmentName(res, 'ipdr'))
  },
}

/** The IPDR pages on the appliance: inside the console for administrators, alone for the rest. */
export function IPDRHost() {
  const { session, logout, can } = useAuth()
  return (
    <IPDRClientProvider client={client}>
      {can('system:read') ? (
        <AppShell>
          <IPDRSection />
        </AppShell>
      ) : (
        <PortalShell user={session?.user ?? ''} onLogout={() => void logout()} />
      )}
    </IPDRClientProvider>
  )
}
