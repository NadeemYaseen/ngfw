import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { ApiError } from '../api/client'
import { api, currentTenant, selectTenant, UNAUTHORIZED_EVENT } from './api'
import type { Me } from './api'
import { getAssertion } from './webauthn'

type Status = 'loading' | 'anonymous' | 'authenticated'

/** mfa_required carries the second factors the account can use (totp, webauthn). */
export type LoginResult = { kind: 'ok' } | { kind: 'mfa_required'; methods: string[] }

interface AuthState {
  status: Status
  me: Me | null
  login: (username: string, password: string, otp?: string) => Promise<LoginResult>
  /** Password plus security key (ADR-0024). */
  loginWithKey: (username: string, password: string) => Promise<void>
  /** Passwordless sign-in with a passkey (ADR-0108). */
  loginWithPasskey: () => Promise<void>
  logout: () => Promise<void>
  refresh: () => Promise<void>
  /** Switches a provider principal to another tenant (null: the default tenant). */
  switchTenant: (id: string | null) => Promise<void>
}

const Ctx = createContext<AuthState | null>(null)

/** Session state for Central: probes /auth/me, signs in with password (+TOTP), signs out. */
export function CentralAuthProvider({ children }: { children: ReactNode }) {
  const qc = useQueryClient()
  const [status, setStatus] = useState<Status>('loading')
  const [me, setMe] = useState<Me | null>(null)

  const refresh = useCallback(async () => {
    try {
      let m: Me
      try {
        m = await api.me()
      } catch (e) {
        // A remembered tenant that is gone or not ours: fall back to the default tenant.
        if (!currentTenant() || !(e instanceof ApiError) || !e.code.startsWith('tenant.')) throw e
        selectTenant(null)
        m = await api.me()
      }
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
        if (e instanceof ApiError && e.code === 'auth.mfa_required') {
          const methods = (e.body as { mfa_methods?: string[] } | undefined)?.mfa_methods
          return { kind: 'mfa_required', methods: methods?.length ? methods : ['totp'] }
        }
        throw e
      }
      await refresh()
      return { kind: 'ok' }
    },
    [refresh],
  )

  const loginWithKey = useCallback(
    async (username: string, password: string) => {
      const begin = await api.webauthnLoginBegin(username, password)
      const credential = await getAssertion(begin.options)
      await api.webauthnLoginFinish(begin.challenge_id, credential)
      await refresh()
    },
    [refresh],
  )

  const loginWithPasskey = useCallback(async () => {
    const begin = await api.passkeyLoginBegin()
    const credential = await getAssertion(begin.options)
    await api.passkeyLoginFinish(begin.challenge_id, credential)
    await refresh()
  }, [refresh])

  const logout = useCallback(async () => {
    let next: string | undefined
    try {
      next = (await api.logout())?.redirect
    } finally {
      // A SAML session also ends at the identity provider, which returns to the login page.
      if (next && /^https:\/\//.test(next)) window.location.assign(next)
      selectTenant(null)
      setMe(null)
      setStatus('anonymous')
      qc.clear()
    }
  }, [qc])

  const switchTenant = useCallback(
    async (id: string | null) => {
      selectTenant(id)
      // Every cached answer belongs to the tenant it was fetched in.
      qc.clear()
      await refresh()
    },
    [qc, refresh],
  )

  const value = useMemo(
    () => ({ status, me, login, loginWithKey, loginWithPasskey, logout, refresh, switchTenant }),
    [status, me, login, loginWithKey, loginWithPasskey, logout, refresh, switchTenant],
  )
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

// eslint-disable-next-line react-refresh/only-export-components
export function useCentralAuth(): AuthState {
  const v = useContext(Ctx)
  if (!v) throw new Error('useCentralAuth outside CentralAuthProvider')
  return v
}
