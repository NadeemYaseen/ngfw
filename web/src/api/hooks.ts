import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useEffect } from 'react'
import { analytics, audit, auth, config, firewall, system } from './endpoints'
import type { ApplianceConfig, PatchOp } from './appconfig'
import type { LiveEvent, Problem } from './types'

/** Query keys. Every config-related key starts with 'config' so live events can invalidate them. */
export const keys = {
  configStatus: ['config', 'status'] as const,
  configVersions: ['config', 'versions'] as const,
  candidate: ['config', 'candidate'] as const,
  working: ['config', 'working'] as const,
  snapshots: ['config', 'snapshots'] as const,
  diff: (from?: number, to?: number) => ['config', 'diff', from ?? 0, to ?? 0] as const,
  users: ['auth', 'users'] as const,
  sessions: ['auth', 'sessions'] as const,
  apiKeys: ['auth', 'api-keys'] as const,
  version: ['system', 'version'] as const,
  health: ['system', 'health'] as const,
  dataplane: ['system', 'dataplane'] as const,
  dashboard: (window: string) => ['analytics', 'dashboard', window] as const,
  audit: (before?: number) => ['audit', before ?? 0] as const,
  ruleHits: ['firewall', 'rule-hits'] as const,
  ruleHistory: ['analytics', 'rule-hits'] as const,
  connections: ['firewall', 'connections'] as const,
  inspection: ['firewall', 'inspection'] as const,
  denyLog: ['firewall', 'deny-log'] as const,
  gfwV2: ['firewall', 'v2'] as const,
  bandwidth: ['firewall', 'bandwidth'] as const,
  blocks: ['security', 'blocks'] as const,
  access: ['access'] as const,
  rulesets: ['security', 'rulesets'] as const,
  threatFeeds: ['security', 'threat-feeds'] as const,
  urlCategories: ['security', 'url-categories'] as const,
}

export const useConfigStatus = () =>
  useQuery({ queryKey: keys.configStatus, queryFn: config.status })
export const useVersions = () =>
  useQuery({ queryKey: keys.configVersions, queryFn: () => config.versions(200) })
export const useCandidate = (enabled: boolean) =>
  useQuery({ queryKey: keys.candidate, queryFn: config.candidate, enabled, retry: false })
export const useSnapshots = () => useQuery({ queryKey: keys.snapshots, queryFn: config.snapshots })
export const useDiff = (from?: number, to?: number, enabled = true) =>
  useQuery({
    queryKey: keys.diff(from, to),
    queryFn: () => config.diff(from, to),
    enabled,
    retry: false,
  })
export const useUsers = () => useQuery({ queryKey: keys.users, queryFn: auth.users })
export const useSessions = () => useQuery({ queryKey: keys.sessions, queryFn: auth.sessions })
export const useApiKeys = () => useQuery({ queryKey: keys.apiKeys, queryFn: auth.apiKeys })
export const useBuildInfo = () => useQuery({ queryKey: keys.version, queryFn: system.version })
export const useHealth = () =>
  useQuery({ queryKey: keys.health, queryFn: system.health, refetchInterval: 10_000 })
export const useDataplane = () =>
  useQuery({
    queryKey: keys.dataplane,
    queryFn: system.dataplane,
    refetchInterval: 5_000,
    retry: false,
  })
export const useAudit = (before?: number) =>
  useQuery({ queryKey: keys.audit(before), queryFn: () => audit.list(100, before) })

/**
 * Subscribes to the agent's WebSocket event stream (cookie-authenticated) and invalidates the
 * config queries on config.* events, so every open tab follows commits made elsewhere.
 */
export function useLiveInvalidation(enabled: boolean) {
  const qc = useQueryClient()
  useEffect(() => {
    if (!enabled || typeof WebSocket === 'undefined' || import.meta.env.MODE === 'test') return
    let ws: WebSocket | null = null
    let timer: ReturnType<typeof setTimeout> | undefined
    let delay = 1000
    let closed = false
    const connect = () => {
      const proto = location.protocol === 'https:' ? 'wss' : 'ws'
      ws = new WebSocket(`${proto}://${location.host}/api/v1/events`)
      ws.onopen = () => {
        delay = 1000
      }
      ws.onmessage = (m) => {
        try {
          const ev = JSON.parse(String(m.data)) as LiveEvent
          if (ev.type.startsWith('config.')) {
            void qc.invalidateQueries({ queryKey: ['config'] })
          }
          if (ev.type === 'config.reset') {
            window.dispatchEvent(new Event('gc:unauthorized'))
          }
        } catch {
          // ignore malformed frames
        }
      }
      ws.onclose = () => {
        if (closed) return
        timer = setTimeout(connect, delay)
        delay = Math.min(delay * 2, 30_000)
      }
      ws.onerror = () => ws?.close()
    }
    connect()
    return () => {
      closed = true
      if (timer) clearTimeout(timer)
      ws?.close()
    }
  }, [enabled, qc])
}

/** The document being edited: the candidate when one exists, otherwise the running config. */
export interface WorkingConfig {
  config: ApplianceConfig
  source: 'candidate' | 'running'
  problems: Problem[]
  base: number
}

export function useWorkingConfig(enabled = true) {
  return useQuery({
    queryKey: keys.working,
    enabled,
    queryFn: async (): Promise<WorkingConfig> => {
      const st = await config.status()
      if (st.has_candidate) {
        const c = await config.candidate()
        return {
          config: c.config as ApplianceConfig,
          source: 'candidate',
          problems: c.problems,
          base: c.base,
        }
      }
      const r = await config.running()
      return {
        config: r.config as ApplianceConfig,
        source: 'running',
        problems: [],
        base: r.version.n,
      }
    },
  })
}

/** Applies a JSON Patch to the candidate (creating it from running) and refreshes config queries. */
export function usePatchCandidate() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (ops: PatchOp[]) => config.patchCandidate(ops),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['config'] }),
  })
}

export const useDashboard = (window: string) =>
  useQuery({
    queryKey: keys.dashboard(window),
    queryFn: () => analytics.dashboard(window),
    refetchInterval: 30_000,
    retry: false,
  })

/** Per-rule hit counters; refreshed every 10 s. `enabled` is false without analytics:read. */
export const useRuleHits = (enabled: boolean) =>
  useQuery({
    queryKey: keys.ruleHits,
    queryFn: firewall.ruleHits,
    enabled,
    retry: false,
    refetchInterval: 10_000,
  })

/** Each rule's use in the last 30 days, from the analytics store (FW-05); refreshed every 5
 * minutes. Not retried: without the store the column is left out. */
export const useRuleHistory = (enabled: boolean) =>
  useQuery({
    queryKey: keys.ruleHistory,
    queryFn: () => analytics.ruleHits('30d'),
    enabled,
    retry: false,
    refetchInterval: 300_000,
  })

/** IDS/IPS inspection state in the data plane (gsteer, ADR-0035); refreshed every 10 s. */
export const useInspection = (enabled: boolean) =>
  useQuery({
    queryKey: keys.inspection,
    queryFn: firewall.inspection,
    enabled,
    retry: false,
    refetchInterval: 10_000,
  })

/** Denied-connection logging (gfw, ADR-0056); refreshed every 10 s. */
export const useDenyLog = (enabled: boolean) =>
  useQuery({
    queryKey: keys.denyLog,
    queryFn: firewall.denyLog,
    enabled,
    retry: false,
    refetchInterval: 10_000,
  })

/** The session firewall v2 (ADR-0130); refreshed every 10 s. */
export const useGfwV2 = (enabled: boolean) =>
  useQuery({
    queryKey: keys.gfwV2,
    queryFn: firewall.gfwV2,
    enabled,
    retry: false,
    refetchInterval: 10_000,
  })

/** Bandwidth limits in force with their counters (ADR-0057); refreshed every 10 s. */
export const useBandwidth = (enabled: boolean) =>
  useQuery({
    queryKey: keys.bandwidth,
    queryFn: firewall.bandwidth,
    enabled,
    retry: false,
    refetchInterval: 10_000,
  })

/** Addresses and flows IDS alerts blocked (ADR-0054); refreshed every 10 s. */
export const useBlocks = (enabled: boolean) =>
  useQuery({
    queryKey: keys.blocks,
    queryFn: firewall.blocks,
    enabled,
    retry: false,
    refetchInterval: 10_000,
  })

export function useUnblock() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: firewall.unblock,
    onSettled: () => qc.invalidateQueries({ queryKey: keys.blocks }),
  })
}

/** Blocks a client address or a user by hand (ADR-0067). */
export function useBlock() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: firewall.block,
    onSettled: () => qc.invalidateQueries({ queryKey: keys.blocks }),
  })
}

export function useUnblockUser() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: firewall.unblockUser,
    onSettled: () => qc.invalidateQueries({ queryKey: keys.blocks }),
  })
}

/** URL categories offered and in use (ADR-0089); refreshed every 30 s. */
export const useURLCategories = (enabled: boolean) =>
  useQuery({
    queryKey: keys.urlCategories,
    queryFn: firewall.urlCategories,
    enabled,
    retry: false,
    refetchInterval: 30_000,
  })

/** Threat-intelligence IP feeds and their state (ADR-0088); refreshed every 30 s. */
export const useThreatFeeds = (enabled: boolean) =>
  useQuery({
    queryKey: keys.threatFeeds,
    queryFn: firewall.threatFeeds,
    enabled,
    retry: false,
    refetchInterval: 30_000,
  })

export const useRulesets = (enabled: boolean) =>
  useQuery({
    queryKey: keys.rulesets,
    queryFn: firewall.rulesets,
    enabled,
    retry: false,
    refetchInterval: 15_000,
  })

/** Live NAT'd connections; refreshed every 5 s. */
export const useConnections = (enabled: boolean) =>
  useQuery({
    queryKey: keys.connections,
    queryFn: firewall.connections,
    enabled,
    retry: false,
    refetchInterval: 5_000,
  })

export function useCloseConnection() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: firewall.close,
    onSettled: () => qc.invalidateQueries({ queryKey: keys.connections }),
  })
}

/** Network access control: devices in the controlled zones and portal sessions (ADR-0112). */
export const useAccess = () =>
  useQuery({
    queryKey: keys.access,
    queryFn: firewall.access,
    retry: false,
    refetchInterval: 5_000,
  })

export function useApproveDevice() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: firewall.approveDevice,
    onSettled: () => qc.invalidateQueries({ queryKey: keys.access }),
  })
}

export function useRevokeDevice() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: firewall.revokeDevice,
    onSettled: () => qc.invalidateQueries({ queryKey: keys.access }),
  })
}

export function useEndPortalSession() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: firewall.endPortalSession,
    onSettled: () => qc.invalidateQueries({ queryKey: keys.access }),
  })
}
