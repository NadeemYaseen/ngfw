import type { ButtonHTMLAttributes, ReactNode } from 'react'

export type ButtonVariant = 'primary' | 'secondary' | 'ghost' | 'danger'

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant
  size?: 'sm' | 'md'
  leading?: ReactNode
}

export function Button({
  variant = 'secondary',
  size = 'md',
  leading,
  className,
  children,
  type = 'button',
  ...rest
}: ButtonProps) {
  const cls = ['gc-btn', `gc-btn--${variant}`, size === 'sm' && 'gc-btn--sm', className]
    .filter(Boolean)
    .join(' ')
  return (
    <button type={type} className={cls} {...rest}>
      {leading}
      {children}
    </button>
  )
}
