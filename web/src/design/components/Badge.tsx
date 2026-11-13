import type { ReactNode } from 'react'

export type BadgeTone = 'neutral' | 'success' | 'warning' | 'danger' | 'info'
export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info'

export function Badge({ tone = 'neutral', children }: { tone?: BadgeTone; children: ReactNode }) {
  return <span className={`gc-badge gc-badge--${tone}`}>{children}</span>
}

/** Maps Suricata numeric severity (1 = highest) to our scale. */
export function severityFromSuricata(n: number): Severity {
  if (n <= 1) return 'critical'
  if (n === 2) return 'high'
  if (n === 3) return 'medium'
  if (n === 4) return 'low'
  return 'info'
}

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`gc-badge gc-badge--sev-${severity}`} aria-label={`Severity ${severity}`}>
      {severity}
    </span>
  )
}
