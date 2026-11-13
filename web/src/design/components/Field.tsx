import { useId } from 'react'
import type { InputHTMLAttributes, ReactNode, SelectHTMLAttributes } from 'react'

interface FieldBase {
  label: ReactNode
  hint?: ReactNode
  error?: ReactNode
}

export interface InputProps extends FieldBase, Omit<InputHTMLAttributes<HTMLInputElement>, 'id'> {}

export function Input({ label, hint, error, className, ...rest }: InputProps) {
  const id = useId()
  const describedBy = [hint && `${id}-hint`, error && `${id}-err`].filter(Boolean).join(' ')
  return (
    <div className={['gc-field', className].filter(Boolean).join(' ')}>
      <label className="gc-field__label" htmlFor={id}>
        {label}
      </label>
      <input
        id={id}
        className="gc-input"
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy || undefined}
        {...rest}
      />
      {hint && (
        <div id={`${id}-hint`} className="gc-field__hint">
          {hint}
        </div>
      )}
      {error && (
        <div id={`${id}-err`} className="gc-field__error" role="alert">
          {error}
        </div>
      )}
    </div>
  )
}

export interface SelectOption {
  value: string
  label: ReactNode
  disabled?: boolean
}

export interface SelectProps
  extends FieldBase, Omit<SelectHTMLAttributes<HTMLSelectElement>, 'id' | 'children'> {
  options: SelectOption[]
  placeholder?: string
}

export function Select({
  label,
  hint,
  error,
  options,
  placeholder,
  className,
  ...rest
}: SelectProps) {
  const id = useId()
  const describedBy = [hint && `${id}-hint`, error && `${id}-err`].filter(Boolean).join(' ')
  return (
    <div className={['gc-field', className].filter(Boolean).join(' ')}>
      <label className="gc-field__label" htmlFor={id}>
        {label}
      </label>
      <select
        id={id}
        className="gc-select"
        aria-invalid={error ? true : undefined}
        aria-describedby={describedBy || undefined}
        {...rest}
      >
        {placeholder && (
          <option value="" disabled>
            {placeholder}
          </option>
        )}
        {options.map((o) => (
          <option key={o.value} value={o.value} disabled={o.disabled}>
            {o.label}
          </option>
        ))}
      </select>
      {hint && (
        <div id={`${id}-hint`} className="gc-field__hint">
          {hint}
        </div>
      )}
      {error && (
        <div id={`${id}-err`} className="gc-field__error" role="alert">
          {error}
        </div>
      )}
    </div>
  )
}
