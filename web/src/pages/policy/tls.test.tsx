import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import App from '../../App'
import { AuthProvider } from '../../auth/AuthProvider'
import { ThemeProvider } from '../../design/theme/ThemeProvider'
import { adminSession, json, mockApi, version2 } from '../../test/mockApi'

vi.mock('../../design/charts/EChart', () => ({
  EChart: ({ ariaLabel }: { ariaLabel: string }) => <div role="img" aria-label={ariaLabel} />,
}))

afterEach(() => {
  vi.unstubAllGlobals()
  sessionStorage.clear()
})

function renderAt(path: string) {
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  })
  return render(
    <QueryClientProvider client={qc}>
      <ThemeProvider>
        <AuthProvider>
          <MemoryRouter initialEntries={[path]}>
            <App />
          </MemoryRouter>
        </AuthProvider>
      </ThemeProvider>
    </QueryClientProvider>,
  )
}

const config = {
  schema_version: 1,
  system: { hostname: 'bo-fw-01' },
  network: { interfaces: [{ name: 'eth1', addresses: ['10.0.1.1/24'] }] },
  policy: { zones: [{ name: 'lan', interfaces: ['eth1'] }], rules: [] },
}

const ca = {
  pem: '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n',
  subject: 'CN=Gencore NGFW bo-fw-01 TLS inspection CA',
  sha256: 'abcd',
  expires: '2031-12-29T00:00:00Z',
}

function routes(cfg: object = config) {
  const patches: unknown[] = []
  const imports: unknown[] = []
  mockApi({
    'GET /api/v1/auth/setup': () => json({ required: false }),
    'GET /api/v1/auth/session': () => json(adminSession),
    'GET /api/v1/config/status': () =>
      json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
    'GET /api/v1/config/running': () => json({ version: version2, config: cfg }),
    'GET /api/v1/config/candidate': () => json({ config: cfg, problems: [], base: 2 }),
    'GET /api/v1/analytics/web/inspected': () =>
      json({
        window: '24h',
        sites: [],
        clients: [],
        actions: [{ key: 'decrypt', connections: 1, requests: 1 }],
        recent: [
          {
            ts: Date.now(),
            client: '10.0.1.20',
            server: '198.51.100.1',
            sni: 'test.example',
            action: 'decrypt',
            method: 'GET',
            url: 'https://test.example/inspected?q=1',
            status: 200,
          },
          {
            ts: Date.now() - 1000,
            client: '10.0.1.21',
            server: '198.51.100.2',
            sni: 'mybank.test',
            action: 'bypass',
            reason: 'bypass category',
            category: 'bank',
          },
        ],
      }),
    'GET /api/v1/security/tls-inspection/ca': () => json(ca),
    'PUT /api/v1/security/tls-inspection/ca': ({ body }) => {
      imports.push(typeof body === 'string' ? JSON.parse(body) : body)
      return json({ ...ca, sha256: 'ef01' })
    },
    'PATCH /api/v1/config/candidate': ({ body }) => {
      patches.push(typeof body === 'string' ? JSON.parse(body) : body)
      return json({ config, problems: [], base: 2 })
    },
  })
  return { patches, imports }
}

describe('TLS inspection', () => {
  it('needs the notice, then turns it on for the listed clients', async () => {
    const { patches } = routes()
    const user = userEvent.setup()
    renderAt('/policy/tls-inspection')
    expect(await screen.findByText(/Off\. HTTPS is classified/)).toBeInTheDocument()
    expect(await screen.findByText('ab:cd')).toBeInTheDocument()
    await user.click(screen.getByRole('button', { name: 'Set up' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Inspected clients'), '10.0.1.0/24')
    const save = within(dialog).getByRole('button', { name: 'Save to candidate' })
    expect(save).toBeDisabled()
    await user.click(
      within(dialog).getByLabelText('Users are informed that their HTTPS is decrypted'),
    )
    await user.click(save)
    await waitFor(() => expect(patches).toHaveLength(1))
    expect(patches[0]).toEqual([
      {
        op: 'add',
        path: '/security',
        value: {
          tls_inspection: { enabled: true, notice_accepted: true, sources: ['10.0.1.0/24'] },
        },
      },
    ])
  })

  it('imports an enterprise CA', async () => {
    const { imports } = routes()
    const user = userEvent.setup()
    renderAt('/policy/tls-inspection')
    await user.click(await screen.findByRole('button', { name: 'Import enterprise CA' }))
    const dialog = screen.getByRole('dialog')
    await user.type(within(dialog).getByLabelText('Certificate (PEM)'), 'CERT')
    await user.type(within(dialog).getByLabelText('Private key (PEM)'), 'KEY')
    await user.click(within(dialog).getByRole('button', { name: 'Import enterprise CA' }))
    await waitFor(() => expect(imports).toHaveLength(1))
    expect(imports[0]).toEqual({ cert_pem: 'CERT', key_pem: 'KEY' })
    expect(await screen.findByText('ef:01')).toBeInTheDocument()
  })

  it('shows the settings and the inspected requests when on', async () => {
    routes({
      ...config,
      security: {
        tls_inspection: { enabled: true, notice_accepted: true, sources: ['10.0.1.0/24'] },
      },
    })
    renderAt('/policy/tls-inspection')
    expect(await screen.findByText('GET https://test.example/inspected?q=1')).toBeInTheDocument()
    expect(screen.getByText('10.0.1.0/24')).toBeInTheDocument()
    expect(screen.getByText('bank, financial')).toBeInTheDocument()
    expect(screen.getByText('Passed through')).toBeInTheDocument()
  })
})
