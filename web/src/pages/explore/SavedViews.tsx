import { useState } from 'react'
import { Button, Input, Select } from '../../design/components'
import { t } from '../../i18n'

type Saved = { name: string; params: Record<string, string> }

const key = (view: string) => `gc.savedViews.${view}`

function load(view: string): Saved[] {
  try {
    const v = JSON.parse(localStorage.getItem(key(view)) ?? '[]')
    return Array.isArray(v) ? v.filter((x) => x && typeof x.name === 'string' && x.params) : []
  } catch {
    return []
  }
}

/** Named filter sets of an explorer view, kept in this browser (UI-06): save the current
 *  filters under a name, apply or delete one. */
export function SavedViews({
  view,
  current,
  apply,
}: {
  view: string
  /** The view's current filters (empty values left out). */
  current: Record<string, string>
  apply: (params: Record<string, string>) => void
}) {
  const [saved, setSaved] = useState(() => load(view))
  const [name, setName] = useState('')
  const [picked, setPicked] = useState('')
  const store = (next: Saved[]) => {
    setSaved(next)
    localStorage.setItem(key(view), JSON.stringify(next))
  }
  const save = () => {
    const n = name.trim()
    if (!n) return
    store([...saved.filter((s) => s.name !== n), { name: n, params: current }])
    setName('')
    setPicked(n)
  }
  return (
    <div className="gc-form__row" style={{ alignItems: 'end' }}>
      <Select
        label={t('views.saved')}
        value={picked}
        onChange={(e) => {
          setPicked(e.target.value)
          const s = saved.find((x) => x.name === e.target.value)
          if (s) apply(s.params)
        }}
        options={[
          { value: '', label: saved.length ? t('views.pick') : t('views.none') },
          ...saved.map((s) => ({ value: s.name, label: s.name })),
        ]}
      />
      {picked && (
        <Button
          size="sm"
          onClick={() => {
            store(saved.filter((s) => s.name !== picked))
            setPicked('')
          }}
        >
          {t('views.delete')}
        </Button>
      )}
      <Input
        label={t('views.name')}
        value={name}
        maxLength={60}
        onChange={(e) => setName(e.target.value)}
        onKeyDown={(e) => e.key === 'Enter' && save()}
      />
      <Button size="sm" onClick={save} disabled={!name.trim()}>
        {t('views.save')}
      </Button>
    </div>
  )
}
