/* eslint-disable react-refresh/only-export-components -- the context and its hook */
import { useQuery } from '@tanstack/react-query'
import { createContext, useContext, useMemo, useState } from 'react'
import type { ReactNode } from 'react'
import { Card, Input, Select } from '../design/components'
import { t } from '../i18n'
import { keys, useIPDR } from './client'
import type { Case } from './types'

/** Why the user looks things up: a case, or a written reason. The server asks for it with every
 *  search and every subscriber page, and records it. */
export interface Purpose {
  case_id?: string
  reason?: string
}

interface PurposeValue {
  purpose: Purpose
  set: (p: Purpose) => void
  /** Whether it is enough to search. */
  ok: boolean
}

const Ctx = createContext<PurposeValue | null>(null)
const KEY = 'gc.ipdr.purpose'

function load(): Purpose {
  try {
    return JSON.parse(sessionStorage.getItem(KEY) ?? '{}') as Purpose
  } catch {
    return {}
  }
}

export function PurposeProvider({ children }: { children: ReactNode }) {
  const [purpose, setPurpose] = useState<Purpose>(load)
  const value = useMemo<PurposeValue>(
    () => ({
      purpose,
      ok: !!purpose.case_id || (purpose.reason?.trim().length ?? 0) >= 3,
      set: (p) => {
        setPurpose(p)
        try {
          sessionStorage.setItem(KEY, JSON.stringify(p))
        } catch {
          // Storage unavailable: kept until the page reloads.
        }
      },
    }),
    [purpose],
  )
  return <Ctx.Provider value={value}>{children}</Ctx.Provider>
}

export function usePurpose(): PurposeValue {
  const v = useContext(Ctx)
  if (!v) throw new Error('usePurpose must be used inside PurposeProvider')
  return v
}

/** The bar above everything that reveals a subscriber. */
export function PurposeBar() {
  const api = useIPDR()
  const { purpose, set, ok } = usePurpose()
  const q = useQuery({
    queryKey: [...keys.cases, 'open'],
    queryFn: () => api.call<Case[] | null>('/cases', { query: { status: 'open' } }),
  })
  const cases = q.data ?? []
  // A case closed or reassigned meanwhile is not offered any more.
  const known = !purpose.case_id || !q.data || cases.some((c) => c.id === purpose.case_id)
  return (
    <Card className={ok && known ? 'ipdr-purpose' : 'ipdr-purpose ipdr-purpose--open'}>
      <div className="gc-form__row">
        <Select
          label={t('ipdr.purpose.case')}
          value={known ? (purpose.case_id ?? '') : ''}
          onChange={(e) =>
            set(e.target.value ? { case_id: e.target.value } : { reason: purpose.reason })
          }
          options={[
            { value: '', label: t('ipdr.purpose.noCase') },
            ...cases.map((c) => ({ value: c.id, label: `${c.number} · ${c.title}` })),
          ]}
        />
        {(!purpose.case_id || !known) && (
          <Input
            label={t('ipdr.purpose.reason')}
            value={purpose.reason ?? ''}
            maxLength={500}
            onChange={(e) => set({ reason: e.target.value })}
            hint={t('ipdr.purpose.hint')}
          />
        )}
      </div>
    </Card>
  )
}
