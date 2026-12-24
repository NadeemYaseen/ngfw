import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { MemoryRouter } from 'react-router'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ThemeProvider } from '../design/theme/ThemeProvider'
import { json, mockApi } from '../test/mockApi'
import { CentralApp } from './App'
import { CentralAuthProvider } from './auth'
import type { Me } from './api'
import { emptyQuery, queryErrors, queryParams } from './queryrule'

afterEach(() => vi.unstubAllGlobals())

const op: Me = {
  kind: 'user',
  id: 'u1',
  name: 'ops',
  role: 'operator',
  bindings: [{ role: 'operator', group_id: null }],
  mfa_enabled: true,
  restricted: false,
}

describe('telemetry query rules (ADR-0117)', () => {
  it('converts the form to params', () => {
    expect(
      queryParams({ ...emptyQuery, threshold: '5', unit: 'GB', app: ' YouTube ', zone: 'guest' }),
    ).toEqual({
      query: {
        metric: 'bytes_down',
        op: 'above',
        threshold: 5 * 1024 ** 3,
        per: 'device',
        app: 'YouTube',
        zone: 'guest',
      },
      window_minutes: 60,
    })
    // IDS alerts carry no application, port or site; severity 4 (all) is the default.
    expect(
      queryParams({
        ...emptyQuery,
        metric: 'ids_alerts',
        threshold: '3',
        app: 'x',
        port: '443',
        severity: '2',
      }),
    ).toEqual({
      query: { metric: 'ids_alerts', op: 'above', threshold: 3, per: 'device', severity: 2 },
      window_minutes: 60,
    })
    expect(
      queryErrors({
        ...emptyQuery,
        threshold: '-1',
        window: '0',
        client: '10.0.0.0/x',
        site: 'a b',
        app: "a'b",
      }),
    ).toEqual({
      threshold: '0 or more',
      window: '1 to 1440',
      client: 'An address or network',
      site: 'A host or domain name',
      app: 'Letters, digits, spaces or . _ + -',
    })
    expect(queryErrors(emptyQuery)).toEqual({})
  })

  it('creates a per-client rule from the form', async () => {
    const { calls } = mockApi({
      'GET /api/v1/auth/me': () => json(op),
      'GET /api/v1/alerts': () => json([]),
      'GET /api/v1/alert-rules': () => json([]),
      'GET /api/v1/alert-channels': () => json([]),
      'GET /api/v1/alerts/events': () => json([]),
      'GET /api/v1/groups': () => json([]),
      'POST /api/v1/alert-rules': ({ body }) => json({ id: 'r1', ...(body as object) }, 201),
    })
    const user = userEvent.setup()
    render(
      <QueryClientProvider
        client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
      >
        <ThemeProvider>
          <CentralAuthProvider>
            <MemoryRouter initialEntries={['/alerts']}>
              <CentralApp />
            </MemoryRouter>
          </CentralAuthProvider>
        </ThemeProvider>
      </QueryClientProvider>,
    )
    await user.click(await screen.findByRole('tab', { name: 'Rules' }))
    await user.click(await screen.findByRole('button', { name: 'New rule' }))
    const dialog = await screen.findByRole('dialog')
    await user.type(within(dialog).getByLabelText('Name'), 'heavy-guests')
    await user.selectOptions(within(dialog).getByLabelText('Condition'), 'telemetry_query')
    expect(within(dialog).queryByLabelText('Parameters (JSON)')).toBeNull()
    // Below takes per-client away.
    await user.selectOptions(within(dialog).getByLabelText('Fire when it is'), 'below')
    expect(
      within(within(dialog).getByLabelText('For each')).queryByText(/Client of an appliance/),
    ).toBeNull()
    await user.selectOptions(within(dialog).getByLabelText('Fire when it is'), 'above')
    await user.selectOptions(within(dialog).getByLabelText('For each'), 'client')
    fireEvent.change(within(dialog).getByLabelText('Threshold'), { target: { value: '500' } })
    await user.selectOptions(within(dialog).getByLabelText('Unit'), 'MB')
    fireEvent.change(within(dialog).getByLabelText(/^Over the last/), { target: { value: '0' } })
    expect(within(dialog).getByRole('button', { name: 'Create rule' })).toBeDisabled()
    fireEvent.change(within(dialog).getByLabelText(/^Over the last/), { target: { value: '30' } })
    fireEvent.change(within(dialog).getByLabelText(/^Zone/), { target: { value: 'guest' } })
    await user.click(within(dialog).getByRole('button', { name: 'Create rule' }))
    await waitFor(() => expect(calls.some((c) => c.method === 'POST')).toBe(true))
    expect(calls.find((c) => c.method === 'POST')?.body).toMatchObject({
      name: 'heavy-guests',
      kind: 'telemetry_query',
      params: {
        query: {
          metric: 'bytes_down',
          op: 'above',
          threshold: 500 * 1024 ** 2,
          per: 'client',
          zone: 'guest',
        },
        window_minutes: 30,
      },
    })
  })
})
