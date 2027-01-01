import { useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ApiError } from '../../api/client'
import { firewall } from '../../api/endpoints'
import type { CGNATBlock } from '../../api/types'
import { useOptionalAuth } from '../../auth/AuthProvider'
import { Alert, Button, Card, Input } from '../../design/components'
import { t } from '../../i18n'
import { parseLookup } from './cgnat'

/** CGNAT lookup (FW-11, ADR-0140): public address:port → subscriber, or a subscriber's block.
 *  The mapping is deterministic (RFC 7422), so the answer holds for any time the mapping was
 *  the same; the audit log records every mapping change. */
export function CgnatLookup() {
  const status = useQuery({ queryKey: ['nat', 'cgnat'], queryFn: () => firewall.cgnat() })
  // Inside Central's policy pages there is no appliance session, and no lookup either.
  const allowed = useOptionalAuth()?.can('ipdr:use') ?? true
  const [query, setQuery] = useState('')
  const [bad, setBad] = useState(false)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<CGNATBlock | null>(null)
  const [error, setError] = useState<string | null>(null)

  const run = async () => {
    const q = parseLookup(query)
    setBad(!q)
    setResult(null)
    setError(null)
    if (!q) return
    setBusy(true)
    try {
      const st = await firewall.cgnat(q)
      setResult(st.lookup ?? null)
      if (!st.lookup) setError(t('nat.lookupNone'))
    } catch (e) {
      setError(e instanceof ApiError && e.status === 404 ? t('nat.lookupNone') : String(e))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card title={t('nat.lookupTitle')} subtitle={t('nat.lookupSubtitle')}>
      <div className="gc-stack">
        {status.data && !status.data.available && (
          <Alert tone="warning">{t('nat.lookupUnavailable')}</Alert>
        )}
        {status.data?.mappings.map((m) => (
          <p key={m.rule_id + m.subscribers} className="gc-note mono">
            {t('nat.mappings', {
              subscribers: m.subscribers,
              pool: m.pool,
              ratio: m.per_address,
              ports: m.ports_per_subscriber,
              sessions: m.sessions,
            })}
          </p>
        ))}
        {!allowed && <p className="gc-note">{t('clients.natNeedsIpdr')}</p>}
        <form
          hidden={!allowed}
          className="gc-form__row"
          onSubmit={(e) => {
            e.preventDefault()
            void run()
          }}
        >
          <Input
            label={t('nat.lookupQuery')}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="198.51.100.3:41000"
            error={bad ? t('nat.lookupBad') : undefined}
          />
          <Button type="submit" variant="primary" disabled={busy || query.trim() === ''}>
            {t('nat.lookupGo')}
          </Button>
        </form>
        {error && <Alert tone="info">{error}</Alert>}
        {result && (
          <div role="status">
            <p className="mono">
              {t('nat.lookupResult', {
                subscriber: result.subscriber,
                address: result.address,
                first: result.first_port,
                last: result.last_port,
                rule: result.rule,
              })}
            </p>
            {result.sessions && (
              <p className="gc-note">
                {t('nat.lookupSessions', { count: result.sessions.length })}
              </p>
            )}
          </div>
        )}
      </div>
    </Card>
  )
}
