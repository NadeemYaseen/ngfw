/* eslint-disable react-refresh/only-export-components -- helpers shared by the system pages */
import { ApiError } from '../../api/client'
import type { ConfigVersion, Problem } from '../../api/types'
import { Badge } from '../../design/components'
import type { BadgeTone } from '../../design/components'
import { t } from '../../i18n'

export function errorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.detail || err.message
  if (err instanceof Error) return err.message
  return t('common.error')
}

export function formatDateTime(iso?: string): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'medium' }).format(d)
}

export function resultTone(v: ConfigVersion): BadgeTone {
  switch (v.result) {
    case 'applied':
    case 'seeded':
      return 'success'
    case 'reverted':
      return 'warning'
    case 'failed':
    case 'failed_rollback':
      return 'danger'
    default:
      return 'neutral'
  }
}

export function VersionBadge({ v }: { v: ConfigVersion }) {
  return <Badge tone={resultTone(v)}>{v.result}</Badge>
}

export function ProblemList({ problems }: { problems: Problem[] }) {
  if (problems.length === 0) return null
  return (
    <ul className="gc-problems">
      {problems.map((p, i) => (
        <li key={`${p.path}-${p.code}-${i}`}>
          <Badge tone={p.severity === 'error' ? 'danger' : 'warning'}>{p.severity}</Badge>{' '}
          <code>{p.path || '/'}</code> {p.message} <span className="mono">({p.code})</span>
        </li>
      ))}
    </ul>
  )
}

/** Renders a unified diff with coloured add/remove/hunk lines. */
export function UnifiedDiff({ text }: { text: string }) {
  if (!text.trim()) return <p className="gc-note">{t('config.noChanges')}</p>
  return (
    <pre className="gc-pre" aria-label={t('config.diff')}>
      {text.split('\n').map((line, i) => {
        let cls: string | undefined
        if (line.startsWith('+') && !line.startsWith('+++')) cls = 'add'
        else if (line.startsWith('-') && !line.startsWith('---')) cls = 'del'
        else if (line.startsWith('@@')) cls = 'hunk'
        return (
          <span key={i} className={cls}>
            {line}
            {'\n'}
          </span>
        )
      })}
    </pre>
  )
}
