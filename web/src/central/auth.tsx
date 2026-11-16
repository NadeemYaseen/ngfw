import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { ApiError } from '../api/client'
import { api, UNAUTHORIZED_EVENT } from './api'
import type { Me } from './api'

type Status = 'loading' | 'anonymous' | 'authenticated'

export type LoginResult = 'ok' | 'mfa_required'

interface AuthState {
  status: Status
  me: Me | null
  login: (username: string, password: string, otp?: string) => Promise<LoginResult>
  logout: () => Promise<void>
  refresh: () => Promise<void>
}

const Ctx = createContext<AuthState | null>(null)

/** Session state for Central: probes /auth/me, signs in with password (+TOTP), signs out. */
export function CentralAuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient()
  const [status, setStatus] = useState<Status>('loading')
  const [me, setMe] = useState<Me | null>(null)

  const refresh = useCallback(async () => {
    try {
      const m = await api.me()
      setMe(m)
      setStatus('authenticated')
    } catch {
      setMe(null)
      setStatus('anonymous')
    }
  }, [])

  useEffect(() => {
    // Deferred so the initial probe is not a synchronous state update inside the effect.
    const id = setTimeout(() => void refresh(), 0)
    const onUnauthorized = () => {
      setMe(null)
      setStatus('anonymous')
      qc.clear()
    }
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
    return () => {
      clearTimeout(id)
      window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
    }
  }, [refresh, qc])

  const login = useCallback(
    async (username: string, password: string, otp?: string): Promise<LoginResult> => {
      try {
        await api.login(username, password, otp)
      } catch (e) {
        if (e instanceof ApiError && e.code === 'auth.mfa_required') return 'mfa_required'
        throw e
      }
      await refresh()
      return 'ok'
    },
    [refresh],
  )

  const logout = useCallback(async () => {
    try {
      await api.logout()
    } finally {
      setMe(null)
      setStatus('anonymous')
      qc.clear()
    }
  }, [qc])

  const value = useMemo(
    () => ({ status, me, login, logout, refresh }),
    [status, me, login, logout, refresh],
  )
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

// eslint-disable-next-line react-refresh/only-export-components
export function useCentralAuth(): AuthState {
  const v = useContext(Ctx)
  if (!v) throw new Error('useCentralAuth outside CentralAuthProvider')
  return v
}
