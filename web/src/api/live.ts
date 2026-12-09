import { useEffect, useState } from 'react'
import { analytics, system } from './endpoints'
import type { LiveClient, LiveInterface } from './types'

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

/** A client now and its last points: [time ms, down bit/s, up bit/s]. */
export interface LiveClientSeries extends LiveClient {
  points: Array<[number, number, number]>
}

export interface LiveClientsState {
  /** Clients in the last answer, highest total rate first. */
  clients: LiveClientSeries[]
  loaded: boolean
  error: boolean
}

/**
 * Polls the clients' live rates once a second (ADR-0064 §2) and keeps each listed client's
 * last `keepMs` as a series, so a client can be followed in a chart. Paused while hidden.
 */
export function useLiveClients(
  enabled = true,
  limit = 100,
  intervalMs = 1000,
  keepMs = 120_000,
  ip?: string,
): LiveClientsState {
  const [state, setState] = useState<LiveClientsState>({
    clients: [],
    loaded: false,
    error: false,
  })
  useEffect(() => {
    if (!enabled) return
    let stopped = false
    let timer: ReturnType<typeof setTimeout> | undefined
    let held = new Map<string, Array<[number, number, number]>>()
    const tick = async () => {
      if (!document.hidden) {
        try {
          const r = await analytics.liveClients(limit, ip)
          if (stopped) return
          const now = Date.parse(r.at) || Date.now()
          const next = new Map<string, Array<[number, number, number]>>()
          const clients = r.clients
            .map((c) => {
              const points = [
                ...(held.get(c.ip) ?? []).filter((p) => p[0] > now - keepMs),
                [now, c.down_bps, c.up_bps] as [number, number, number],
              ]
              next.set(c.ip, points)
              return { ...c, points }
            })
            .sort((a, b) => b.down_bps + b.up_bps - (a.down_bps + a.up_bps))
          held = next
          setState({ clients, loaded: true, error: false })
        } catch {
          if (stopped) return
          held = new Map()
          setState({ clients: [], loaded: true, error: true })
        }
      }
      if (!stopped) timer = setTimeout(tick, intervalMs)
    }
    void tick()
    return () => {
      stopped = true
      clearTimeout(timer)
    }
  }, [enabled, limit, intervalMs, keepMs, ip])
  return state
}
