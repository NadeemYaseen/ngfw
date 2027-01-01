import { useMutation } from '@tanstack/react-query'
import { useState } from 'react'
import type { FormEvent } from 'react'
import { useLocation, useNavigate } from 'react-router'
import {
  Alert,
  Button,
  Card,
  Checkbox,
  Input,
  PageHeader,
  Select,
  Tabs,
  Textarea,
} from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { errorText, useIPDR, useMe } from '../client'
import { PurposeBar, usePurpose } from '../purpose'
import { fromInput, toInput, zoneName } from '../time'
import type { Kind, Parsed, ParsedItem, Request, SearchResult } from '../types'
import { questionText, useTime } from '../view'

const KINDS: Kind[] = ['public', 'private', 'user', 'mac', 'destination']
const MAX_BATCH = 200
const DAY = 86_400_000

/** Runs a search and opens its page. */
function useSearch() {
  const api = useIPDR()
  const { purpose } = usePurpose()
  const navigate = useNavigate()
  return useMutation({
    mutationFn: (requests: Request[]) =>
      api.call<SearchResult>('/searches', { method: 'POST', body: { ...purpose, requests } }),
    onSuccess: (r) => void navigate(`/ipdr/searches/${r.search.id}`),
  })
}

export function Search() {
  const state = useLocation().state as { text?: string } | null
  return (
    <>
      <PageHeader title={t('ipdr.nav.search')} subtitle={t('ipdr.search.subtitle')} />
      <PurposeBar />
      <Tabs
        defaultTab={state?.text ? 'paste' : 'one'}
        items={[
          { id: 'one', label: t('ipdr.search.one'), content: <One /> },
          { id: 'paste', label: t('ipdr.search.paste'), content: <Paste initial={state?.text} /> },
        ]}
      />
    </>
  )
}

function One() {
  const { time_zone: tz } = useMe()
  const { ok } = usePurpose()
  const search = useSearch()
  const [kind, setKind] = useState<Kind>('public')
  const [f, setF] = useState<Record<string, string>>({})
  // Fixed when the page opens, so the default period does not move while the form is filled in.
  const [now] = useState(() => Date.now())
  const get = (k: string) => f[k] ?? ''
  const field = (k: string, digits = false) => ({
    value: get(k),
    onChange: (e: { target: { value: string } }) =>
      setF({ ...f, [k]: digits ? e.target.value.replace(/\D/g, '') : e.target.value }),
  })
  const range = kind === 'destination' ? DAY : 30 * DAY
  const from = f.from ?? toInput(now - range, tz)
  const to = f.to ?? toInput(now, tz)
  const period = kind === 'user' || kind === 'mac' || kind === 'destination'

  const request = (): Request | null => {
    const r: Request = { kind }
    if (period) {
      r.from = fromInput(from, tz)
      r.to = fromInput(to, tz)
      if (!r.from || !r.to || r.from >= r.to) return null
    } else {
      r.at = fromInput(get('at'), tz)
      r.until = fromInput(get('until'), tz)
      if (!r.at || (r.until && r.until <= r.at)) return null
    }
    const what = get('what').trim()
    if (!what) return null
    if (kind === 'user') r.user = what
    else if (kind === 'mac') r.mac = what
    else r.address = what
    if (kind === 'public' || kind === 'destination') {
      if (get('port')) r.port = Number(get('port'))
      if (get('proto')) r.proto = get('proto')
    }
    if (kind === 'public') {
      if (get('dst').trim()) r.dst = get('dst').trim()
      if (get('dst_port')) r.dst_port = Number(get('dst_port'))
    }
    return r
  }
  const r = request()
  const onSubmit = (e: FormEvent) => {
    e.preventDefault()
    if (r && ok) search.mutate([r])
  }
  const zone = t('ipdr.search.zone', { tz, name: zoneName(tz) })
  const when = { type: 'datetime-local', step: 1 }
  return (
    <Card>
      <form className="gc-form" onSubmit={onSubmit} noValidate>
        <Select
          label={t('ipdr.search.kind')}
          value={kind}
          onChange={(e) => setKind(e.target.value as Kind)}
          options={KINDS.map((k) => ({ value: k, label: t(`ipdr.kind.${k}` as MessageKey) }))}
          hint={t(`ipdr.kindHelp.${kind}` as MessageKey)}
        />
        <div className="gc-form__row">
          <Input
            label={t(`ipdr.what.${kind}` as MessageKey)}
            placeholder={
              kind === 'mac' ? '02:00:5e:10:00:01' : kind === 'user' ? '' : '203.0.113.5'
            }
            {...field('what')}
            required
          />
          {(kind === 'public' || kind === 'destination') && (
            <>
              <Input
                label={t(kind === 'public' ? 'ipdr.search.port' : 'ipdr.search.dstPort')}
                inputMode="numeric"
                maxLength={5}
                {...field('port', true)}
              />
              <Select
                label={t('ipdr.search.proto')}
                {...field('proto')}
                options={[
                  { value: '', label: t('ipdr.search.anyProto') },
                  { value: 'tcp', label: 'TCP' },
                  { value: 'udp', label: 'UDP' },
                ]}
              />
            </>
          )}
        </div>
        <div className="gc-form__row">
          {period ? (
            <>
              <Input
                label={t('ipdr.from')}
                {...when}
                {...field('from')}
                value={from}
                hint={zone}
                required
              />
              <Input label={t('ipdr.to')} {...when} {...field('to')} value={to} required />
            </>
          ) : (
            <>
              <Input label={t('ipdr.search.at')} {...when} {...field('at')} hint={zone} required />
              <Input
                label={t('ipdr.search.until')}
                {...when}
                {...field('until')}
                hint={t('ipdr.search.untilHint')}
              />
            </>
          )}
        </div>
        {kind === 'public' && (
          <div className="gc-form__row">
            <Input label={t('ipdr.search.dst')} hint={t('ipdr.search.dstHint')} {...field('dst')} />
            <Input
              label={t('ipdr.search.dstPort')}
              inputMode="numeric"
              maxLength={5}
              {...field('dst_port', true)}
            />
          </div>
        )}
        {search.isError && <Alert tone="danger">{errorText(search.error)}</Alert>}
        <div className="gc-form__actions">
          {!ok && <span className="gc-note">{t('ipdr.purpose.needed')}</span>}
          <Button type="submit" variant="primary" disabled={!r || !ok || search.isPending}>
            {search.isPending ? t('ipdr.search.running') : t('ipdr.search.go')}
          </Button>
        </div>
      </form>
    </Card>
  )
}

/** A whole request, as it came by mail: read, checked by the user, then searched. */
function Paste({ initial = '' }: { initial?: string }) {
  const api = useIPDR()
  const me = useMe()
  const time = useTime()
  const navigate = useNavigate()
  const { ok } = usePurpose()
  const search = useSearch()
  const [text, setText] = useState(initial)
  const [zone, setZone] = useState(me.time_zone)
  const [off, setOff] = useState<Set<number>>(new Set())
  const parse = useMutation({
    mutationFn: () =>
      api.call<Parsed>('/parse', { method: 'POST', body: { text, time_zone: zone.trim() } }),
    onSuccess: () => setOff(new Set()),
  })
  const items = parse.data?.items ?? []
  const unread = parse.data?.unparsed ?? []
  const chosen = items.filter((_, i) => !off.has(i))
  const label = (i: ParsedItem) => [i.case, i.title].filter(Boolean).join(' · ')
  return (
    <div className="ipdr-stack">
      <Card>
        <div className="gc-form">
          <Textarea
            label={t('ipdr.paste.text')}
            hint={t('ipdr.paste.hint')}
            rows={10}
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
          <div className="gc-form__row">
            <Input
              label={t('ipdr.paste.zone')}
              hint={t('ipdr.paste.zoneHint')}
              value={zone}
              onChange={(e) => setZone(e.target.value)}
            />
          </div>
          {parse.isError && <Alert tone="danger">{errorText(parse.error)}</Alert>}
          <div className="gc-form__actions">
            <Button
              disabled={!text.trim()}
              onClick={() => void navigate('/ipdr/cases', { state: { request: text } })}
            >
              {t('ipdr.paste.openCase')}
            </Button>
            <Button
              variant="primary"
              disabled={!text.trim() || parse.isPending}
              onClick={() => parse.mutate()}
            >
              {t('ipdr.paste.read')}
            </Button>
          </div>
        </div>
      </Card>
      {parse.data && (
        <Card
          title={t('ipdr.paste.found', { n: items.length })}
          subtitle={t('ipdr.paste.check')}
          actions={
            <Button
              variant="primary"
              disabled={!ok || !chosen.length || chosen.length > MAX_BATCH || search.isPending}
              onClick={() =>
                search.mutate(
                  chosen.map((i) => ({
                    ...i.request,
                    ref: i.request.ref || label(i) || undefined,
                  })),
                )
              }
            >
              {search.isPending
                ? t('ipdr.search.running')
                : t('ipdr.paste.search', { n: chosen.length })}
            </Button>
          }
        >
          {!ok && <Alert tone="info">{t('ipdr.purpose.needed')}</Alert>}
          {chosen.length > MAX_BATCH && (
            <Alert tone="warning">{t('ipdr.paste.tooMany', { n: MAX_BATCH })}</Alert>
          )}
          {search.isError && <Alert tone="danger">{errorText(search.error)}</Alert>}
          {items.map((i, n) => (
            <Checkbox
              key={n}
              checked={!off.has(n)}
              onChange={() => {
                const next = new Set(off)
                if (!next.delete(n)) next.add(n)
                setOff(next)
              }}
              label={questionText(i.request, time)}
              hint={[label(i), ...(i.notes ?? [])].filter(Boolean).join(' · ')}
            />
          ))}
          {unread.length > 0 && (
            <Alert tone="warning" title={t('ipdr.paste.unread', { n: unread.length })}>
              <ul className="ipdr-notes">
                {unread.slice(0, 50).map((u, n) => (
                  <li key={n}>
                    <span className="mono">{u.raw}</span>: {u.error}
                  </li>
                ))}
              </ul>
            </Alert>
          )}
        </Card>
      )}
    </div>
  )
}
