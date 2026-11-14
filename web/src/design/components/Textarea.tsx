import { useId } from 'react'
import type { ReactNode, TextareaHTMLAttributes } from 'react'

export interface TextareaProps extends Omit<TextareaHTMLAttributes<HTMLTextAreaElement>, 'id'> {
  label: ReactNode
  hint?: ReactNode
  error?: ReactNode
}

export function Textarea({ label, hint, error, className, ...rest }: TextareaProps) {
  const id = useId()
  const describedBy = [hint && `${id}-hint`, error && `${id}-err`].filter(Boolean).join(' ')
  return (
    <div className={['gc-field', className].filter(Boolean).join(' ')}>
      <label className="gc-field__label" htmlFor={id}>
        {label}
      </label>
      <textarea
        id={id}
        className="gc-input gc-textarea"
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
