/* eslint-disable react-refresh/only-export-components -- the context and its hooks */
import { useQuery } from '@tanstack/react-query'
import { createContext, useContext } from 'react'
import type { ReactNode } from 'react'
import { ApiError } from '../api/client'
import { t } from '../i18n'
import type { Me } from './types'

export interface CallOptions {
  method?: string
  body?: unknown
  raw?: { body: Blob; contentType: string }
  query?: Record<string, string | number | undefined>
}

/** How the pages reach the service: the appliance and Central differ in headers and session. */
export interface IPDRClient {
  call: <T>(path: string, opts?: CallOptions) => Promise<T>
  /** Downloads a file of the service. */
  download: (path: string) => Promise<void>
  /** The portal's own sign-in page, as its users open it. */
  portal: string
}

const Ctx = createContext<IPDRClient | null>(null)

export function IPDRClientProvider({
  client,
  children,
}: {
  client: IPDRClient
  children: ReactNode
}) {
  return <Ctx.Provider value={client}>{children}</Ctx.Provider>
}

export function useIPDR(): IPDRClient {
  const c = useContext(Ctx)
  if (!c) throw new Error('useIPDR must be used inside IPDRClientProvider')
  return c
}

export const keys = {
  me: ['ipdr', 'me'] as const,
  overview: ['ipdr', 'overview'] as const,
  cases: ['ipdr', 'cases'] as const,
  searches: ['ipdr', 'searches'] as const,
}

const MeCtx = createContext<Me | null>(null)
export const MeProvider = MeCtx.Provider

/** The caller and the portal's settings; only inside the portal's layout. */
export function useMe(): Me {
  const m = useContext(MeCtx)
  if (!m) throw new Error('useMe must be used inside the IPDR layout')
  return m
}

export function useMeQuery() {
  const api = useIPDR()
  return useQuery({
    queryKey: keys.me,
    queryFn: () => api.call<Me>('/me'),
    staleTime: 60_000,
    retry: false,
  })
}

export function errorText(e: unknown): string {
  if (e instanceof ApiError) return e.detail || e.message
  return e instanceof Error ? e.message : t('common.error')
}
