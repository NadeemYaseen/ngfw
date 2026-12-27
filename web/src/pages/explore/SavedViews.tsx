import { useEffect, useRef, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { auth } from '../../api/endpoints'
import type { SavedView } from '../../api/types'
import { Alert, Button, Input, Select } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from '../system/util'

/** Where earlier releases kept the views, in this browser only. */
const legacyKey = (view: string) => `gc.savedViews.${view}`

function legacy(view: string): SavedView[] {
  try {
    const v = JSON.parse(localStorage.getItem(legacyKey(view)) ?? '[]')
    return Array.isArray(v)
      ? v.filter((x) => x && typeof x.name === 'string' && x.params && typeof x.params === 'object')
      : []
  } catch {
    return []
  }
}

/** Named filter sets of an explorer view (UI-06), kept on the appliance for the signed-in
 *  administrator, so they follow them to another browser (ADR-0155): save the current
 *  filters under a name, apply or delete one. Views an earlier release kept in this browser
 *  move to the appliance once. */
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
  const qc = useQueryClient()
  const key = ['auth', 'views', view]
  const q = useQuery({ queryKey: key, queryFn: () => auth.views(view), retry: false })
  const saved = q.data?.views ?? []
  const [name, setName] = useState('')
  const [picked, setPicked] = useState('')
  const store = useMutation({
    mutationFn: (next: SavedView[]) => auth.putViews(view, next),
    onSuccess: (d) => qc.setQueryData(key, d),
  })
  // Move views from this browser's storage to the appliance, once, if it has none yet.
  const moved = useRef(false)
  useEffect(() => {
    if (moved.current || !q.data) return
    moved.current = true
    const old = legacy(view)
    if (old.length === 0) return
    if (q.data.views.length > 0) {
      localStorage.removeItem(legacyKey(view))
      return
    }
    store.mutate(old.slice(0, 50), { onSuccess: () => localStorage.removeItem(legacyKey(view)) })
  }, [q.data, view, store])
  const save = () => {
    const n = name.trim()
    if (!n) return
    store.mutate([...saved.filter((s) => s.name !== n), { name: n, params: current }], {
      onSuccess: () => {
        setName('')
        setPicked(n)
      },
    })
  }
  return (
    <>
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
            disabled={store.isPending}
            onClick={() =>
              store.mutate(
                saved.filter((s) => s.name !== picked),
                { onSuccess: () => setPicked('') },
              )
            }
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
        <Button size="sm" onClick={save} disabled={!name.trim() || store.isPending || !q.data}>
          {t('views.save')}
        </Button>
      </div>
      {(q.error || store.error) && (
        <Alert tone="danger">{errorMessage(q.error ?? store.error)}</Alert>
      )}
    </>
  )
}
