import { useState } from 'react'
import { compact, splitList } from '../../api/appconfig'
import type { Resolver, RPZFeed } from '../../api/appconfig'
import { useWorkingConfig } from '../../api/hooks'
import type { Problem } from '../../api/types'
import { Alert, Button, Card, Checkbox, Input, Textarea } from '../../design/components'
import { t } from '../../i18n'
import { problemsUnder, useCanEdit, useSave } from './shared'
import { ProblemList } from '../system/util'
import { DNSBlocks } from '../explore/DNSBlocks'

/** RPZ feeds are edited as lines "name url [action] [zones=a,b]" (zones: ENG-04). */
function rpzToText(list?: RPZFeed[]): string {
  return (list ?? [])
    .map((r) =>
      [r.name, r.url, r.action, r.zones?.length ? `zones=${r.zones.join(',')}` : '']
        .filter(Boolean)
        .join(' '),
    )
    .join('\n')
}

function textToRpz(text: string): RPZFeed[] {
  return text
    .split('\n')
    .map((l) => l.trim().split(/\s+/))
    .filter((p) => p.length >= 2 && p[0] !== '')
    .map(([name, url, ...rest]) => {
      const z = rest.find((w) => w.startsWith('zones='))
      const action = rest.find((w) => !w.startsWith('zones='))
      const zones = z ? splitList(z.slice('zones='.length)) : undefined
      return compact({ name, url, action: action as RPZFeed['action'], zones })
    })
}

export function Dns() {
  const working = useWorkingConfig()
  const net = working.data?.config.network
  const resolver = net?.dns?.resolver
  const candidates = [
    ...(net?.interfaces ?? []),
    ...(net?.vlans ?? []),
    ...(net?.bonds ?? []),
    ...(net?.bridges ?? []),
  ]
    .filter((i) => (i.addresses ?? []).length > 0 && !i.management)
    .map((i) => i.name)
  // VPN tunnels have an address in the data-plane namespace too (DP-15): the resolver can
  // serve their clients.
  const vpn = working.data?.config.vpn
  for (const w of vpn?.wireguard ?? []) if ((w.addresses ?? []).length > 0) candidates.push(w.name)
  if (vpn?.ipsec_remote_access && !vpn.ipsec_remote_access.disabled)
    candidates.push(vpn.ipsec_remote_access.interface)
  // Remount the form whenever the stored resolver changes so its state starts from the document.
  return (
    <div className="gc-stack">
      <DnsForm
        key={JSON.stringify(resolver ?? null)}
        resolver={resolver}
        candidates={candidates}
        problems={problemsUnder(working.data?.problems ?? [], '/network/dns')}
      />
      {resolver && <DNSBlocks window="24h" />}
    </div>
  )
}

function DnsForm({
  resolver,
  candidates,
  problems,
}: {
  resolver?: Resolver
  candidates: string[]
  problems: Problem[]
}) {
  const canEdit = useCanEdit()
  const [enabled, setEnabled] = useState(!!resolver)
  const [listen, setListen] = useState<string[]>(resolver?.listen_interfaces ?? [])
  const [upstreams, setUpstreams] = useState((resolver?.upstreams ?? []).join('\n'))
  const [dot, setDot] = useState(!!resolver?.dot)
  const [dns64, setDns64] = useState(!!resolver?.dns64)
  const [ispDns, setIspDns] = useState(!!resolver?.isp_dns)
  const [cache, setCache] = useState(resolver?.cache_size_mb ? String(resolver.cache_size_mb) : '')
  const [rpz, setRpz] = useState(rpzToText(resolver?.rpz))
  const [saved, setSaved] = useState(false)
  const { save, busy, error } = useSave(() => setSaved(true))

  const cacheNum = cache === '' ? undefined : Number(cache)
  const cacheBad =
    cacheNum !== undefined && (!Number.isInteger(cacheNum) || cacheNum < 4 || cacheNum > 4096)

  const submit = () => {
    setSaved(false)
    if (!enabled) {
      if (resolver) save([{ op: 'remove', path: '/network/dns/resolver' }])
      return
    }
    const next: Resolver = compact({
      listen_interfaces: listen,
      upstreams: splitList(upstreams),
      dot: dot || undefined,
      cache_size_mb: cacheNum,
      dns64: dns64 || undefined,
      isp_dns: ispDns || undefined,
      rpz: textToRpz(rpz),
    })
    save([{ op: resolver ? 'replace' : 'add', path: '/network/dns/resolver', value: next }])
  }

  const toggle = (name: string, on: boolean) =>
    setListen((cur) => (on ? [...new Set([...cur, name])] : cur.filter((n) => n !== name)))

  return (
    <Card title={t('dns.title')} subtitle={t('dns.subtitle')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
        <ProblemList problems={problems} />
        <Checkbox
          label={t('dns.enable')}
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
          disabled={!canEdit}
        />
        {enabled && (
          <>
            <fieldset className="gc-fieldset">
              <legend className="gc-field__label">{t('dns.listen')}</legend>
              {candidates.map((name) => (
                <Checkbox
                  key={name}
                  label={name}
                  checked={listen.includes(name)}
                  onChange={(e) => toggle(name, e.target.checked)}
                  disabled={!canEdit}
                />
              ))}
              {candidates.length === 0 && <p className="gc-note">{t('dns.noInterfaces')}</p>}
            </fieldset>
            <Textarea
              label={t('dns.upstreams')}
              hint={t('dns.upstreamsHint')}
              value={upstreams}
              onChange={(e) => setUpstreams(e.target.value)}
              rows={3}
              disabled={!canEdit}
            />
            <Checkbox
              label={t('dns.dot')}
              checked={dot}
              onChange={(e) => setDot(e.target.checked)}
              disabled={!canEdit}
            />
            <Checkbox
              label={t('dns.ispDns')}
              hint={t('dns.ispDnsHint')}
              checked={ispDns}
              onChange={(e) => setIspDns(e.target.checked)}
              disabled={!canEdit || splitList(upstreams).length > 0}
            />
            <Checkbox
              label={t('dns.dns64')}
              hint={t('dns.dns64Hint')}
              checked={dns64}
              onChange={(e) => setDns64(e.target.checked)}
              disabled={!canEdit}
            />
            <Input
              label={t('dns.cache')}
              inputMode="numeric"
              value={cache}
              onChange={(e) => setCache(e.target.value)}
              placeholder="64"
              error={cacheBad ? t('dns.cacheRange') : undefined}
              disabled={!canEdit}
            />
            <Textarea
              label={t('dns.rpz')}
              hint={t('dns.rpzHint')}
              value={rpz}
              onChange={(e) => setRpz(e.target.value)}
              rows={3}
              disabled={!canEdit}
            />
          </>
        )}
        {canEdit && (
          <div className="gc-form__actions">
            <Button
              variant="primary"
              onClick={submit}
              disabled={busy || cacheBad || (enabled && listen.length === 0)}
            >
              {t('network.saveToCandidate')}
            </Button>
          </div>
        )}
      </div>
    </Card>
  )
}
