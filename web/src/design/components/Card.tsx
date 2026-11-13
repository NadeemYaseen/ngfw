import type { HTMLAttributes, ReactNode } from 'react'

export interface CardProps extends Omit<HTMLAttributes<HTMLElement>, 'title'> {
  title?: ReactNode
  subtitle?: ReactNode
  actions?: ReactNode
  flush?: boolean
}

export function Card({ title, subtitle, actions, flush, className, children, ...rest }: CardProps) {
  const cls = ['gc-card', flush && 'gc-card--flush', className].filter(Boolean).join(' ')
  return (
    <section className={cls} {...rest}>
      {(title || actions) && (
        <header className="gc-card__header">
          <div>
            {title && <h3 className="gc-card__title">{title}</h3>}
            {subtitle && <div className="gc-card__subtitle">{subtitle}</div>}
          </div>
          {actions}
        </header>
      )}
      <div className="gc-card__body">{children}</div>
    </section>
  )
}
