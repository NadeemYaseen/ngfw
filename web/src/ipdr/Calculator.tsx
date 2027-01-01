import { useState } from 'react'
import { Card, Input, Select } from '../design/components'
import { formatNumber, t } from '../i18n'
import { RECORDS, storage } from './storage'
import type { Kind } from './storage'

function size(bytes: number): string {
  const gb = bytes / 1e9
  return gb >= 1000
    ? `${formatNumber(gb / 1000, { maximumFractionDigits: 1 })} TB`
    : `${formatNumber(gb, { maximumFractionDigits: gb < 10 ? 1 : 0 })} GB`
}

/** Estimates the disk for the NAT log before the routers are connected. */
export function Calculator() {
  const [v, setV] = useState({ subscribers: '2000', each: '5000', days: '365' })
  const [kind, setKind] = useState<Kind>('both')
  const field = (k: keyof typeof v) => ({
    value: v[k],
    inputMode: 'numeric' as const,
    onChange: (e: { target: { value: string } }) =>
      setV({ ...v, [k]: e.target.value.replace(/\D/g, '').slice(0, 9) }),
  })
  const r = storage(Number(v.subscribers), Number(v.each), Number(v.days), kind)
  return (
    <Card title={t('ipdr.calc.title')} subtitle={t('ipdr.calc.help')}>
      <div className="gc-form">
        <div className="gc-form__row">
          <Input label={t('ipdr.calc.subscribers')} {...field('subscribers')} />
          <Select
            label={t('ipdr.calc.kind')}
            value={kind}
            onChange={(e) => setKind(e.target.value as Kind)}
            options={(Object.keys(RECORDS) as Kind[]).map((k) => ({
              value: k,
              label: t(`ipdr.calc.kind.${k}`),
            }))}
          />
          <Input
            label={t('ipdr.calc.each')}
            hint={t('ipdr.calc.eachHint')}
            {...field('each')}
            disabled={kind === 'blocks'}
          />
          <Input label={t('ipdr.calc.days')} {...field('days')} />
        </div>
        <p aria-live="polite">
          <strong>{t('ipdr.calc.result', { size: size(r.bytes) })}</strong>{' '}
          {t('ipdr.calc.rate', {
            rate: formatNumber(r.perSecond, { maximumFractionDigits: r.perSecond < 10 ? 1 : 0 }),
          })}
        </p>
      </div>
    </Card>
  )
}
