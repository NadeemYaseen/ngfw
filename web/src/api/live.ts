import { useEffect, useState } from 'react'
import { system } from './endpoints'
import type { LiveInterface } from './types'

export interface LiveState {
  /** Interfaces by name with up to `keepMs` of points, oldest first. */
  interfaces: LiveInterface[]
  /** The first answer arrived. */
  loaded: boolean
  /** The last request failed (data plane down, or no permission). */
  error: boolean
}

/**
 * Polls the live interface rates once a second (ADR-0064), asking only for points newer than
 * those already held, and keeps the last `keepMs`. Paused while the page is hidden.
 */
export function useLiveRates(enabled = true, intervalMs = 1000, keepMs = 300_000): LiveState {
  const [state, setState] = useState<LiveState>({ interfaces: [], loaded: false, error: false })
  useEffect(() => {
    if (!enabled) return
    let stopped = false
    let timer: ReturnType<typeof setTimeout> | undefined
    let after = 0
    let held = new Map<string, LiveInterface>()
    const tick = async () => {
      if (!document.hidden) {
        try {
          const r = await system.dataplaneRates(after)
          if (stopped) return
          const next = new Map<string, LiveInterface>()
          const cutoff = r.now - keepMs
          for (const i of r.interfaces) {
            const old = held.get(i.name)?.points ?? []
            const points = [...old, ...i.points].filter((p) => p[0] > cutoff)
            next.set(i.name, { ...i, points })
            for (const p of i.points) after = Math.max(after, p[0])
          }
          held = next
          setState({ interfaces: [...next.values()], loaded: true, error: false })
        } catch {
          if (stopped) return
          // Start over when the data plane is back: its series restart too.
          after = 0
          held = new Map()
          setState({ interfaces: [], loaded: true, error: true })
        }
      }
      if (!stopped) timer = setTimeout(tick, intervalMs)
    }
    void tick()
    return () => {
      stopped = true
      clearTimeout(timer)
    }
  }, [enabled, intervalMs, keepMs])
  return state
}
