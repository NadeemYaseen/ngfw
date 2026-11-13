import type { ReactNode } from 'react'

export interface StatTileProps {
  label: ReactNode
  value: ReactNode
  /** Percentage change versus the previous period; positive renders green, negative red. */
  delta?: number
  deltaInverted?: boolean
  meta?: ReactNode
  loading?: boolean
}

export function StatTile({ label, value, delta, deltaInverted, meta, loading }: StatTileProps) {
  let deltaNode: ReactNode = null
  if (typeof delta === 'number' && Number.isFinite(delta)) {
    const good = deltaInverted ? delta <= 0 : delta >= 0
    const sign = delta > 0 ? '+' : ''
    deltaNode = (
      <span
        className={good ? 'gc-stat__delta--up' : 'gc-stat__delta--down'}
        aria-label={`${sign}${delta.toFixed(1)} percent versus previous period`}
      >
        {sign}
        {delta.toFixed(1)}%
      </span>
    )
  }
  return (
    <div className="gc-stat" role="group" aria-busy={loading || undefined}>
      <div className="gc-stat__label">{label}</div>
      <div className="gc-stat__value">
        {loading ? (
          <span className="gc-skeleton" style={{ display: 'block', width: '60%' }} />
        ) : (
          value
        )}
      </div>
      {(deltaNode || meta) && (
        <div className="gc-stat__meta">
          {deltaNode}
          {meta}
        </div>
      )}
    </div>
  )
}
