import type { Me } from './api'

const LEVEL = { ipdr: 0, auditor: 1, operator: 2, admin: 3 } as const

/** Whether the caller holds at least role, globally or on the given group. */
export function can(
  me: Me | null,
  role: 'auditor' | 'operator' | 'admin',
  groupId?: string | null,
): boolean {
  if (!me) return false
  let level: number = me.role ? LEVEL[me.role] : 0
  for (const b of me.bindings) {
    if (b.group_id === null || (groupId && b.group_id === groupId))
      level = Math.max(level, LEVEL[b.role])
  }
  return level >= LEVEL[role]
}

/** Whether the caller may use the IPDR pages. */
export function canIPDR(me: Me): boolean {
  return me.role === 'ipdr' || me.role === 'admin'
}

/** Whether the caller has the IPDR pages and nothing else (ADR-0183 §2). */
export function ipdrOnly(me: Me): boolean {
  return me.role === 'ipdr' && me.bindings.every((b) => b.role === 'ipdr')
}
