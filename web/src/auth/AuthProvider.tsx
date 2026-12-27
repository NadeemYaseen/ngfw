import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { ApiError, UNAUTHORIZED_EVENT, setCsrfToken } from '../api/client'
import { auth as authApi } from '../api/endpoints'
import type { SessionInfo } from '../api/types'

export type AuthStatus = 'loading' | 'setup' | 'anonymous' | 'authenticated'

export interface AuthContextValue {
  status: AuthStatus
  session: SessionInfo | null
  /** Admin users without a credential while first-boot setup is pending. */
  setupUsers: string[]
  login: (username: string, password: string, otp?: string) => Promise<void>
  logout: () => Promise<void>
  completeSetup: (username: string, password: string) => Promise<void>
  refresh: () => Promise<void>
  can: (permission: string) => boolean
}

const AuthContext = createContext<AuthContextValue | null>(null)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [status, setStatus] = useState<AuthStatus>('loading')
  const [session, setSession] = useState<SessionInfo | null>(null)
  const [setupUsers, setSetupUsers] = useState<string[]>([])
  const qc = useQueryClient()

  const refresh = useCallback(async () => {
    try {
      const setup = await authApi.setupStatus()
      if (setup.required) {
        setSetupUsers(setup.users ?? [])
        setSession(null)
        setStatus('setup')
        return
      }
    } catch {
      // The setup probe is public; a failure here means the agent is unreachable. Fall through to
      // the session probe so the login page can show the error.
    }
    try {
      const s = await authApi.session()
      if (s.csrf_token) setCsrfToken(s.csrf_token)
      setSession(s)
      setStatus('authenticated')
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setCsrfToken(null)
      }
      setSession(null)
      setStatus('anonymous')
    }
  }, [])

  useEffect(() => {
    // Deferred so the initial probe is not a synchronous state update inside the effect.
    const id = setTimeout(() => void refresh(), 0)
    return () => clearTimeout(id)
  }, [refresh])

  useEffect(() => {
    const onUnauthorized = () => {
      setCsrfToken(null)
      setSession(null)
      qc.clear()
      void refresh()
    }
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized)
  }, [qc, refresh])

  const login = useCallback(
    async (username: string, password: string, otp?: string) => {
      const res = await authApi.login(username, password, otp)
      setCsrfToken(res.csrf_token)
      setSession({
        user: res.user,
        role: res.role,
        method: 'session',
        csrf_token: res.csrf_token,
        expires_at: res.expires_at,
        permissions: res.permissions,
        mfa_enrollment_required: res.mfa_enrollment_required,
      })
      setStatus('authenticated')
      qc.clear()
    },
    [qc],
  )

  const logout = useCallback(async () => {
    try {
      await authApi.logout()
    } finally {
      setCsrfToken(null)
      setSession(null)
      setStatus('anonymous')
      qc.clear()
    }
  }, [qc])

  const completeSetup = useCallback(
    async (username: string, password: string) => {
      await authApi.setup(username, password)
      setStatus('anonymous')
      await login(username, password)
    },
    [login],
  )

  const value = useMemo<AuthContextValue>(
    () => ({
      status,
      session,
      setupUsers,
      login,
      logout,
      completeSetup,
      refresh,
      can: (p) => session?.permissions.includes(p) ?? false,
    }),
    [status, session, setupUsers, login, logout, completeSetup, refresh],
  )
  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>
}

/** The appliance session, or null outside the appliance UI (Gencore Central). */
// eslint-disable-next-line react-refresh/only-export-components
export function useOptionalAuth(): AuthContextValue | null {
  return useContext(AuthContext)
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext)
  if (!ctx) throw new Error('useAuth must be used inside AuthProvider')
  return ctx
}
