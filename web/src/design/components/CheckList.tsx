import { useId } from 'react'
import type { ReactNode } from 'react'

export interface CheckListProps {
  label: ReactNode
  options: Array<{ value: string; label?: ReactNode }>
  value: string[]
  onChange: (next: string[]) => void
  hint?: ReactNode
  /** Shown when no option is selected (e.g. "any"). */
  emptyLabel?: ReactNode
  disabled?: boolean
}

/** Multi-select as a scrollable list of checkboxes (keyboard and screen-reader friendly). */
export function CheckList({
  label,
  options,
  value,
  onChange,
  hint,
  emptyLabel,
  disabled,
}: CheckListProps) {
  const id = useId()
  const toggle = (v: string, on: boolean) =>
    onChange(on ? [...value.filter((x) => x !== v), v] : value.filter((x) => x !== v))
  return (
    <fieldset
      className="gc-fieldset gc-checklist"
      aria-describedby={hint ? `${id}-hint` : undefined}
      disabled={disabled}
    >
      <legend className="gc-field__label">
        {label}
        {value.length === 0 && emptyLabel && (
          <span className="gc-checklist__empty"> — {emptyLabel}</span>
        )}
      </legend>
      <div className="gc-checklist__items">
        {options.map((o) => (
          <label key={o.value} className="gc-checklist__item">
            <input
              type="checkbox"
              checked={value.includes(o.value)}
              onChange={(e) => toggle(o.value, e.target.checked)}
            />
            <span>{o.label ?? o.value}</span>
          </label>
        ))}
        {options.length === 0 && <span className="gc-field__hint">—</span>}
      </div>
      {hint && (
        <div id={`${id}-hint`} className="gc-field__hint">
          {hint}
        </div>
      )}
    </fieldset>
  )
}
