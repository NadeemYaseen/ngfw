import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react'
import type { ReactNode } from 'react'

export type ThemePreference = 'light' | 'dark' | 'system'
export type ResolvedTheme = 'light' | 'dark'

interface ThemeContextValue {
  preference: ThemePreference
  resolved: ResolvedTheme
  setPreference: (p: ThemePreference) => void
  toggle: () => void
}

const STORAGE_KEY = 'gencore.theme'
const ThemeContext = createContext<ThemeContextValue | null>(null)

function readStored(): ThemePreference {
  try {
    const v = window.localStorage.getItem(STORAGE_KEY)
    if (v === 'light' || v === 'dark' || v === 'system') return v
  } catch {
    /* storage unavailable (private mode, blocked) */
  }
  return 'system'
}

function systemPrefersDark(): boolean {
  try {
    return window.matchMedia?.('(prefers-color-scheme: dark)').matches ?? false
  } catch {
    return false
  }
}

export function applyTheme(preference: ThemePreference, osDark: boolean) {
  const root = document.documentElement
  root.setAttribute('data-theme', preference)
  root.classList.toggle('theme-system-dark', preference === 'system' && osDark)
}

export function ThemeProvider({ children }: { children: ReactNode }) {
  const [preference, setPreferenceState] = useState<ThemePreference>(readStored)
  const [osDark, setOsDark] = useState<boolean>(systemPrefersDark)

  useEffect(() => {
    let mq: MediaQueryList | undefined
    try {
      mq = window.matchMedia?.('(prefers-color-scheme: dark)')
    } catch {
      mq = undefined
    }
    if (!mq) return
    const onChange = (e: MediaQueryListEvent) => setOsDark(e.matches)
    mq.addEventListener?.('change', onChange)
    return () => mq?.removeEventListener?.('change', onChange)
  }, [])

  useEffect(() => {
    applyTheme(preference, osDark)
  }, [preference, osDark])

  const setPreference = useCallback((p: ThemePreference) => {
    setPreferenceState(p)
    try {
      window.localStorage.setItem(STORAGE_KEY, p)
    } catch {
      /* ignore */
    }
  }, [])

  const resolved: ResolvedTheme = preference === 'system' ? (osDark ? 'dark' : 'light') : preference

  const toggle = useCallback(() => {
    setPreference(resolved === 'dark' ? 'light' : 'dark')
  }, [resolved, setPreference])

  const value = useMemo(
    () => ({ preference, resolved, setPreference, toggle }),
    [preference, resolved, setPreference, toggle],
  )

  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
}

// eslint-disable-next-line react-refresh/only-export-components
export function useTheme(): ThemeContextValue {
  const ctx = useContext(ThemeContext)
  if (!ctx) throw new Error('useTheme must be used within ThemeProvider')
  return ctx
}
