import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Alert, Button, Card, Select, Textarea } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from '../../pages/system/util'
import { api, parseJSON } from '../api'
import type { Assignment } from '../api'

interface Props {
  scope: 'group' | 'device'
  id: string
  writable: boolean
}

const pretty = (v: unknown) => JSON.stringify(v ?? {}, null, 2)

/** Template, package, variables (and for devices the override patch) of a group or device. */
export function AssignmentCard({ scope, id, writable }: Props) {
  const key = ['central', `${scope}-config`, id]
  const current = useQuery({
    queryKey: key,
    queryFn: () => (scope === 'group' ? api.groupConfig(id) : api.deviceConfig(id)),
  })
  if (current.isLoading) return <Card title={t('central.assign.title')}>{t('common.loading')}</Card>
  if (!current.data) return <Alert tone="danger">{errorMessage(current.error)}</Alert>
  // Remount the form whenever the stored assignment changes so it starts from the saved values.
  return (
    <AssignmentForm
      key={JSON.stringify(current.data)}
      scope={scope}
      id={id}
      writable={writable}
      initial={current.data}
      queryKey={key}
    />
  )
}

function AssignmentForm({
  scope,
  id,
  writable,
  initial,
  queryKey,
}: Props & { initial: Assignment; queryKey: string[] }) {
  const qc = useQueryClient()
  const templates = useQuery({ queryKey: ['central', 'templates'], queryFn: api.templates })
  const packages = useQuery({ queryKey: ['central', 'packages'], queryFn: api.packages })
  const [template, setTemplate] = useState(initial.template_id ?? '')
  const [pkg, setPkg] = useState(initial.package_id ?? '')
  const [vars, setVars] = useState(pretty(initial.variables))
  const [overrides, setOverrides] = useState(pretty(initial.overrides))
  const [notice, setNotice] = useState<{ tone: 'success' | 'danger'; text: string } | null>(null)
  const varsParsed = parseJSON(vars)
  const ovParsed = parseJSON(overrides)
  const inherit = scope === 'device' ? t('central.assign.inherit') : t('central.assign.none')
  const save = useMutation({
    mutationFn: () => {
      const a: Assignment = {
        template_id: template || null,
        package_id: pkg || null,
        variables: (varsParsed.value ?? {}) as Record<string, unknown>,
      }
      if (scope === 'device') a.overrides = ovParsed.value ?? {}
      return scope === 'group' ? api.setGroupConfig(id, a) : api.setDeviceConfig(id, a)
    },
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey })
      setNotice({ tone: 'success', text: t('central.assign.saved') })
    },
    onError: (e) => setNotice({ tone: 'danger', text: errorMessage(e) }),
  })
  return (
    <Card
      title={t('central.assign.title')}
      subtitle={t(scope === 'group' ? 'central.assign.groupHint' : 'central.assign.deviceHint')}
    >
      {notice && <Alert tone={notice.tone}>{notice.text}</Alert>}
      <div className="gc-form">
        <Select
          label={t('central.assign.template')}
          value={template}
          onChange={(e) => setTemplate(e.target.value)}
          disabled={!writable}
          options={[
            { value: '', label: inherit },
            ...(templates.data ?? []).map((x) => ({ value: x.id, label: x.name })),
          ]}
        />
        <Select
          label={t('central.assign.package')}
          value={pkg}
          onChange={(e) => setPkg(e.target.value)}
          disabled={!writable}
          options={[
            { value: '', label: inherit },
            ...(packages.data ?? []).map((x) => ({ value: x.id, label: x.name })),
          ]}
        />
        <Textarea
          label={t('central.assign.variables')}
          hint={t('central.assign.variablesHint')}
          error={varsParsed.error}
          value={vars}
          onChange={(e) => setVars(e.target.value)}
          rows={4}
          className="mono"
          spellCheck={false}
          readOnly={!writable}
        />
        {scope === 'device' && (
          <Textarea
            label={t('central.assign.overrides')}
            hint={t('central.assign.overridesHint')}
            error={ovParsed.error}
            value={overrides}
            onChange={(e) => setOverrides(e.target.value)}
            rows={6}
            className="mono"
            spellCheck={false}
            readOnly={!writable}
          />
        )}
        {writable && (
          <div className="gc-form__actions">
            <Button
              variant="primary"
              onClick={() => save.mutate()}
              disabled={save.isPending || !!varsParsed.error || !!ovParsed.error}
            >
              {t('central.assign.save')}
            </Button>
          </div>
        )}
      </div>
    </Card>
  )
}
