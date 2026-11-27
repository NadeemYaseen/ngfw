import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen, waitFor } from '@testing-library/react'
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

const cfg = {
  schema_version: 1,
  system: { hostname: 'fw1' },
  network: {
    interfaces: [
      { name: 'lan', addresses: ['10.1.0.1/24'] },
      { name: 'wan', addresses: ['203.0.113.2/29'] },
    ],
  },
}

describe('Diagnostics', () => {
  it('pings from the data plane and downloads a capture', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/setup': () => json({ required: false }),
      'GET /api/v1/auth/session': () => json(adminSession),
      'GET /api/v1/config/status': () =>
        json({ running: version2, has_candidate: false, schema_version: 1, versions: 2 }),
      'GET /api/v1/config/running': () => json({ version: version2, config: cfg }),
      'POST /api/v1/diagnostics/ping': () =>
        json({ output: '3 packets transmitted, 3 received, 0% packet loss' }),
      'POST /api/v1/diagnostics/capture': () =>
        new Response(new Uint8Array([0xd4, 0xc3, 0xb2, 0xa1]), {
          headers: {
            'Content-Type': 'application/vnd.tcpdump.pcap',
            'Content-Disposition': 'attachment; filename="capture-wan.pcap"',
          },
        }),
    })
    URL.createObjectURL = vi.fn(() => 'blob:x')
    URL.revokeObjectURL = vi.fn()
    const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
    render(
      <QueryClientProvider client={qc}>
        <ThemeProvider>
          <AuthProvider>
            <MemoryRouter initialEntries={['/forensics']}>
              <App />
            </MemoryRouter>
          </AuthProvider>
        </ThemeProvider>
      </QueryClientProvider>,
    )
    const user = userEvent.setup()
    await user.type(await screen.findByLabelText('Host or address'), '1.1.1.1')
    await user.click(screen.getByRole('button', { name: 'Ping' }))
    expect(await screen.findByText(/0% packet loss/)).toBeInTheDocument()
    expect(calls.find((c) => c.path === '/api/v1/diagnostics/ping')?.body).toEqual({
      host: '1.1.1.1',
    })

    await user.selectOptions(screen.getByLabelText('Interface'), 'wan')
    await user.type(screen.getByLabelText('Only packets from or to (optional)'), '203.0.113.9')
    await user.click(screen.getByRole('button', { name: 'Capture and download' }))
    expect(await screen.findByText(/Capture downloaded/)).toBeInTheDocument()
    await waitFor(() =>
      expect(calls.find((c) => c.path === '/api/v1/diagnostics/capture')?.body).toEqual({
        interface: 'wan',
        host: '203.0.113.9',
        seconds: 10,
      }),
    )
  })
})
