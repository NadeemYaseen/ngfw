import type { ReactNode } from 'react'

export function PageHeader({
  title,
  subtitle,
  actions,
}: {
  title: ReactNode
  subtitle?: ReactNode
  actions?: ReactNode
}) {
  return (
    <div className="gc-page-header">
      <div>
        <h1>{title}</h1>
        {subtitle && <div className="gc-page-header__subtitle">{subtitle}</div>}
      </div>
      {actions && <div className="gc-page-header__actions">{actions}</div>}
    </div>
  )
}
