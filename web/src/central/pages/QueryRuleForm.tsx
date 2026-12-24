import { Input, Select } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { PERIODS, QUERY_METRICS, UNITS, isBytes } from '../queryrule'
import type { QueryDraft } from '../queryrule'

/**
 * The condition of a telemetry_query alert rule (ADR-0117), or with anomaly the measure and
 * baseline of a telemetry_anomaly rule (ADR-0123).
 */
export function QueryRuleForm({
  draft,
  onChange,
  errors,
  anomaly = false,
}: {
  draft: QueryDraft
  onChange: (d: QueryDraft) => void
  errors: Partial<Record<keyof QueryDraft, string>>
  anomaly?: boolean
}) {
  const set = <K extends keyof QueryDraft>(k: K, v: QueryDraft[K]) => onChange({ ...draft, [k]: v })
  const ids = draft.metric === 'ids_alerts'
  const traffic = !ids && draft.metric !== 'clients'
  return (
    <fieldset className="gc-form">
      <legend>{t('central.query.condition')}</legend>
      <div className="gc-form__row">
        <Select
          label={t('central.query.metric')}
          value={draft.metric}
          onChange={(e) => {
            const m = e.target.value as QueryDraft['metric']
            onChange({
              ...draft,
              metric: m,
              per:
                draft.per === 'client' && (m === 'ids_alerts' || m === 'clients')
                  ? 'device'
                  : draft.per,
            })
          }}
          options={QUERY_METRICS.map((m) => ({
            value: m,
            label: t(`central.query.metricName.${m}` as MessageKey),
          }))}
        />
        <Select
          label={t('central.query.per')}
          value={draft.per}
          onChange={(e) => set('per', e.target.value as QueryDraft['per'])}
          options={[
            { value: 'device', label: t('central.query.perDevice') },
            ...(traffic && draft.op === 'above'
              ? [{ value: 'client', label: t('central.query.perClient') }]
              : []),
            { value: 'fleet', label: t('central.query.perFleet') },
          ]}
        />
      </div>
      <div className="gc-form__row">
        <Select
          label={t('central.query.op')}
          value={draft.op}
          onChange={(e) => {
            const op = e.target.value as QueryDraft['op']
            onChange({
              ...draft,
              op,
              per: op === 'below' && draft.per === 'client' ? 'device' : draft.per,
            })
          }}
          options={[
            { value: 'above', label: t(anomaly ? 'central.anomaly.above' : 'central.query.above') },
            { value: 'below', label: t(anomaly ? 'central.anomaly.below' : 'central.query.below') },
          ]}
        />
        <Input
          label={t(anomaly ? 'central.anomaly.floor' : 'central.query.threshold')}
          hint={anomaly ? t('central.anomaly.floorHint') : undefined}
          inputMode="decimal"
          value={draft.threshold}
          onChange={(e) => set('threshold', e.target.value.trim())}
          error={errors.threshold}
        />
        {isBytes(draft.metric) && (
          <Select
            label={t('central.query.unit')}
            value={draft.unit}
            onChange={(e) => set('unit', e.target.value as QueryDraft['unit'])}
            options={UNITS.map((u) => ({ value: u, label: u }))}
          />
        )}
        <Input
          label={t('central.query.window')}
          hint={t(anomaly ? 'central.anomaly.windowHint' : 'central.query.windowHint')}
          inputMode="numeric"
          value={draft.window}
          onChange={(e) => set('window', e.target.value.trim())}
          error={errors.window}
        />
      </div>
      {anomaly && (
        <div className="gc-form__row">
          <Select
            label={t('central.anomaly.season')}
            value={draft.season}
            onChange={(e) => {
              const season = e.target.value as QueryDraft['season']
              onChange({ ...draft, season, periods: season === 'daily' ? '7' : '4' })
            }}
            options={[
              { value: 'weekly', label: t('central.anomaly.weekly') },
              { value: 'daily', label: t('central.anomaly.daily') },
            ]}
          />
          <Input
            label={t('central.anomaly.periods')}
            hint={`${PERIODS[draft.season][0]} to ${PERIODS[draft.season][1]}.`}
            inputMode="numeric"
            value={draft.periods}
            onChange={(e) => set('periods', e.target.value.trim())}
            error={errors.periods}
          />
          <Input
            label={t('central.anomaly.sensitivity')}
            hint={t('central.anomaly.sensitivityHint')}
            inputMode="decimal"
            value={draft.sensitivity}
            onChange={(e) => set('sensitivity', e.target.value.trim())}
            error={errors.sensitivity}
          />
        </div>
      )}
      <p className="gc-note">{t('central.query.filters')}</p>
      <div className="gc-form__row">
        {!ids && (
          <Input
            label={t('central.query.app')}
            hint={t('central.query.appHint')}
            value={draft.app}
            onChange={(e) => set('app', e.target.value)}
            error={errors.app}
          />
        )}
        <Input
          label={t(ids ? 'central.query.idsCategory' : 'central.query.category')}
          value={draft.category}
          onChange={(e) => set('category', e.target.value)}
          error={errors.category}
        />
        <Input
          label={t('central.query.zone')}
          hint={t(ids ? 'central.query.idsZoneHint' : 'central.query.zoneHint')}
          value={draft.zone}
          onChange={(e) => set('zone', e.target.value)}
          error={errors.zone}
        />
      </div>
      <div className="gc-form__row">
        <Input
          label={t('central.query.client')}
          hint={t(ids ? 'central.query.idsClientHint' : 'central.query.clientHint')}
          value={draft.client}
          onChange={(e) => set('client', e.target.value.trim())}
          placeholder="10.0.0.0/24"
          error={errors.client}
        />
        {!ids && (
          <>
            <Input
              label={t('central.query.port')}
              inputMode="numeric"
              value={draft.port}
              onChange={(e) => set('port', e.target.value.trim())}
              error={errors.port}
            />
            <Input
              label={t('central.query.site')}
              hint={t('central.query.siteHint')}
              value={draft.site}
              onChange={(e) => set('site', e.target.value.trim())}
              error={errors.site}
            />
          </>
        )}
        {ids && (
          <Select
            label={t('central.query.severity')}
            value={draft.severity}
            onChange={(e) => set('severity', e.target.value)}
            options={['4', '3', '2', '1'].map((s) => ({
              value: s,
              label: t(`central.query.severityLevel.${s}` as MessageKey),
            }))}
          />
        )}
      </div>
    </fieldset>
  )
}
