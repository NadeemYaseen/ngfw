import { useState } from 'react'
import type { ApplianceConfig } from '../../api/appconfig'
import { useWorkingConfig } from '../../api/hooks'
import { Alert, Button, Card, Input, Select } from '../../design/components'
import { t } from '../../i18n'
import { CandidateBanner, useCanEdit, useSave } from '../network/shared'

/** system.api.host_services (ADR-0070). */
export interface HostService {
  name: string
  protocol: 'tcp' | 'udp'
  ports: number[]
  sources?: string[]
}

interface APISection {
  allowed_cidrs?: string[]
  host_services?: HostService[]
}

interface Row {
  name: string
  protocol: 'tcp' | 'udp'
  ports: string
  sources: string
}

const list = (s: string) =>
  s
    .split(/[\s,;]+/)
    .map((x) => x.trim())
    .filter(Boolean)

const CIDR = /^[0-9a-fA-F:.]+\/\d{1,3}$/
const NAME = /^[a-zA-Z0-9_-]{1,32}$/

function validPorts(s: string) {
  const p = list(s)
  return p.length > 0 && p.every((x) => /^\d+$/.test(x) && Number(x) > 0 && Number(x) < 65536)
}

/** System › Management access: who reaches the appliance itself, and what else it serves. */
export function ManagementAccess() {
  const working = useWorkingConfig()
  if (!working.data) return null
  const cfg = working.data.config as ApplianceConfig & { system: { api?: APISection } }
  const a = cfg.system.api ?? {}
  return (
    <div className="gc-stack">
      <CandidateBanner working={working.data} />
      <AccessForm key={JSON.stringify(a)} initial={a} />
    </div>
  )
}

function AccessForm({ initial }: { initial: APISection }) {
  const canEdit = useCanEdit()
  const [managers, setManagers] = useState((initial.allowed_cidrs ?? []).join(', '))
  const [rows, setRows] = useState<Row[]>(
    (initial.host_services ?? []).map((h) => ({
      name: h.name,
      protocol: h.protocol,
      ports: h.ports.join(', '),
      sources: (h.sources ?? []).join(', '),
    })),
  )
  const [saved, setSaved] = useState(false)
  const { save, busy, error } = useSave(() => setSaved(true))
  const managerList = list(managers)
  const valid =
    managerList.every((c) => CIDR.test(c)) &&
    rows.every(
      (r) => NAME.test(r.name) && validPorts(r.ports) && list(r.sources).every((c) => CIDR.test(c)),
    )
  const set = (i: number, patch: Partial<Row>) =>
    setRows(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)))

  const submit = () => {
    setSaved(false)
    save([
      { op: 'add', path: '/system/api/allowed_cidrs', value: managerList },
      {
        op: 'add',
        path: '/system/api/host_services',
        value: rows.map((r) => {
          const sources = list(r.sources)
          return {
            name: r.name,
            protocol: r.protocol,
            ports: list(r.ports).map(Number),
            ...(sources.length ? { sources } : {}),
          }
        }),
      },
    ])
  }

  return (
    <Card title={t('mgmt.title')} subtitle={t('mgmt.subtitle')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
        <Alert tone="warning">{t('mgmt.lockout')}</Alert>
        <Input
          label={t('mgmt.managers')}
          value={managers}
          onChange={(ev) => setManagers(ev.target.value)}
          placeholder="192.0.2.0/24, 2001:db8:1::/48"
          disabled={!canEdit}
        />
        <p className="gc-note">{t('mgmt.managersHelp')}</p>
        <fieldset className="gc-fieldset">
          <legend>{t('mgmt.hostServices')}</legend>
          <p className="gc-note">{t('mgmt.hostServicesHelp')}</p>
          {rows.map((r, i) => (
            <div className="gc-form__row" key={i}>
              <Input
                label={t('mgmt.name')}
                value={r.name}
                onChange={(ev) => set(i, { name: ev.target.value })}
                placeholder="node-exporter"
                disabled={!canEdit}
              />
              <Select
                label={t('mgmt.protocol')}
                value={r.protocol}
                onChange={(ev) => set(i, { protocol: ev.target.value as 'tcp' | 'udp' })}
                options={[
                  { value: 'tcp', label: 'TCP' },
                  { value: 'udp', label: 'UDP' },
                ]}
                disabled={!canEdit}
              />
              <Input
                label={t('mgmt.ports')}
                value={r.ports}
                onChange={(ev) => set(i, { ports: ev.target.value })}
                placeholder="9100"
                disabled={!canEdit}
              />
              <Input
                label={t('mgmt.sources')}
                value={r.sources}
                onChange={(ev) => set(i, { sources: ev.target.value })}
                placeholder={t('mgmt.sourcesDefault')}
                disabled={!canEdit}
              />
              {canEdit && (
                <Button onClick={() => setRows(rows.filter((_, j) => j !== i))}>
                  {t('mgmt.remove')}
                </Button>
              )}
            </div>
          ))}
          {canEdit && (
            <Button
              onClick={() =>
                setRows([...rows, { name: '', protocol: 'tcp', ports: '', sources: '' }])
              }
            >
              {t('mgmt.add')}
            </Button>
          )}
        </fieldset>
        {canEdit && (
          <div className="gc-form__actions">
            <Button variant="primary" onClick={submit} disabled={busy || !valid}>
              {t('network.saveToCandidate')}
            </Button>
          </div>
        )}
      </div>
    </Card>
  )
}
