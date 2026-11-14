import { useId } from 'react'
import type { InputHTMLAttributes, ReactNode } from 'react'

export interface CheckboxProps extends Omit<InputHTMLAttributes<HTMLInputElement>, 'id' | 'type'> {
  label: ReactNode
  hint?: ReactNode
}

export function Checkbox({ label, hint, className, ...rest }: CheckboxProps) {
  const id = useId()
  return (
    <div className={['gc-check', className].filter(Boolean).join(' ')}>
      <input id={id} type="checkbox" className="gc-check__input" {...rest} />
      <label htmlFor={id} className="gc-check__label">
        {label}
        {hint && <span className="gc-field__hint">{hint}</span>}
      </label>
    </div>
  )
}
