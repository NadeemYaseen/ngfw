import type { ReactNode } from 'react'
import type { BadgeTone } from './Badge'

export function Alert({
  tone = 'info',
  title,
  children,
  actions,
}: {
  tone?: BadgeTone
  title?: ReactNode
  children?: ReactNode
  actions?: ReactNode
}) {
  const role = tone === 'danger' || tone === 'warning' ? 'alert' : 'status'
  return (
    <div className={`gc-alert gc-alert--${tone}`} role={role}>
      <div className="gc-alert__body">
        {title && <div className="gc-alert__title">{title}</div>}
        {children && <div>{children}</div>}
      </div>
      {actions && <div className="gc-alert__actions">{actions}</div>}
    </div>
  )
}
