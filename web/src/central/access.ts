import type { Me } from './api'

const LEVEL = { auditor: 1, operator: 2, admin: 3 } as const

/** Whether the caller holds at least role, globally or on the given group. */
export function can(me: Me | null, role: keyof typeof LEVEL, groupId?: string | null): boolean {
  if (!me) return false
  let level = me.role ? LEVEL[me.role] : 0
  for (const b of me.bindings) {
    if (b.group_id === null || (groupId && b.group_id === groupId))
      level = Math.max(level, LEVEL[b.role])
  }
  return level >= LEVEL[role]
}
