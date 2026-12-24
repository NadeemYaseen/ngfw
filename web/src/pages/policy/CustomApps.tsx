import { useState } from 'react'
import { compact, ptr, splitList } from '../../api/appconfig'
import type { ApplianceConfig, CustomApp } from '../../api/appconfig'
import type { Policy } from '../../api/policy'
import { Alert, Button, Card, DataTable, Dialog, Input, Textarea } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { problemsUnder, RowProblems, useCanEdit, useSave } from '../network/shared'
import type { WorkingConfig } from '../../api/hooks'

/** pkg/appconfig: a letter, then letters, digits, _ or -, at most 48 (no '.': Master.App). */
const CUSTOM_APP_NAME_RE = /^[A-Za-z][A-Za-z0-9_-]{0,47}$/
const HOST_RE = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)*[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/
const PORT_RE = /^(tcp|udp):(\d{1,5})(-(\d{1,5}))?$/
const MAX_PORTS = 5

/** A port entry as the agent accepts it: tcp:443, udp:5000-5010 (1-65535, low <= high). */
function portOk(p: string): boolean {
  const m = PORT_RE.exec(p)
  if (!m) return false
  const lo = Number(m[2])
  const hi = m[4] ? Number(m[4]) : lo
  return lo >= 1 && hi <= 65535 && lo <= hi
}

/** An IPv4 or IPv6 network in CIDR form; the agent also checks that host bits are zero. */
function prefixOk(p: string): boolean {
  const [addr, bits, ...rest] = p.split('/')
  if (rest.length || bits === undefined || !/^\d{1,3}$/.test(bits)) return false
  const n = Number(bits)
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(addr))
    return n <= 32 && addr.split('.').every((o) => Number(o) <= 255)
  return addr.includes(':') && /^[0-9a-fA-F:.]+$/.test(addr) && n <= 128
}

/** App objects that name a custom application (as "Name" or "Master.Name"), without case. */
function usedBy(policy: Policy | undefined, name: string): string[] {
  const n = name.toLowerCase()
  return (policy?.app_objects ?? [])
    .filter((o) =>
      (o.apps ?? []).some((a) => a.toLowerCase() === n || a.toLowerCase().endsWith('.' + n)),
    )
    .map((o) => o.name)
}

interface Row {
  index: number
  app: CustomApp
}

/** Custom applications (DPI-06, ADR-0120): security.dpi.custom_apps, the operator's own
 *  application signatures, which app objects then name like nDPI's applications. */
export function CustomApps({
  config,
  policy,
  problems,
}: {
  config: ApplianceConfig
  policy?: Policy
  problems: WorkingConfig['problems']
}) {
  const canEdit = useCanEdit()
  const [editing, setEditing] = useState<Row | 'new' | null>(null)
  const del = useSave()
  const apps = config.security?.dpi?.custom_apps ?? []
  const rows: Row[] = apps.map((app, index) => ({ index, app }))
  const dpiOff = !!config.security?.dpi?.disabled
  const columns: Column<Row>[] = [
    {
      id: 'name',
      header: t('network.name'),
      accessor: (r) => r.app.name,
      cell: (r) => (
        <>
          <span className="mono">{r.app.name}</span>
          {r.app.description && <div className="gc-note">{r.app.description}</div>}
        </>
      ),
    },
    {
      id: 'match',
      header: t('policy.customApps.match'),
      accessor: (r) =>
        [...(r.app.hosts ?? []), ...(r.app.prefixes ?? []), ...(r.app.ports ?? [])].join(', '),
      cell: (r) => (
        <span className="mono" style={{ wordBreak: 'break-all' }}>
          {[...(r.app.hosts ?? []), ...(r.app.prefixes ?? []), ...(r.app.ports ?? [])].join(', ')}
        </span>
      ),
    },
    {
      id: 'used',
      header: t('policy.usedBy'),
      accessor: (r) => usedBy(policy, r.app.name).join(', '),
      cell: (r) => {
        const objs = usedBy(policy, r.app.name)
        return objs.length ? (
          <span className="mono">{objs.join(', ')}</span>
        ) : (
          <span className="gc-note">{t('policy.customApps.unused')}</span>
        )
      },
    },
    {
      id: 'problems',
      header: '',
      accessor: () => '',
      cell: (r) => (
        <RowProblems
          problems={problemsUnder(problems, ptr('security', 'dpi', 'custom_apps', r.index))}
        />
      ),
    },
    {
      id: 'ops',
      header: t('table.action'),
      accessor: () => '',
      cell: (r) =>
        canEdit && (
          <span style={{ display: 'flex', gap: 'var(--gc-space-2)' }}>
            <Button
              size="sm"
              aria-label={t('network.editNamed', { name: r.app.name })}
              onClick={() => setEditing(r)}
            >
              {t('common.edit')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              aria-label={t('network.deleteNamed', { name: r.app.name })}
              disabled={usedBy(policy, r.app.name).length > 0}
              title={
                usedBy(policy, r.app.name).length > 0 ? t('policy.customApps.inUse') : undefined
              }
              onClick={() =>
                del.save([
                  {
                    op: 'test',
                    path: ptr('security', 'dpi', 'custom_apps', r.index, 'name'),
                    value: r.app.name,
                  },
                  { op: 'remove', path: ptr('security', 'dpi', 'custom_apps', r.index) },
                ])
              }
            >
              {t('common.delete')}
            </Button>
          </span>
        ),
    },
  ]
  return (
    <>
      {del.error && <Alert tone="danger">{del.error}</Alert>}
      {dpiOff && apps.length > 0 && <Alert tone="warning">{t('policy.customApps.dpiOff')}</Alert>}
      <Card
        title={t('policy.customApps.title')}
        subtitle={t('policy.customApps.sub')}
        actions={
          canEdit && (
            <Button size="sm" variant="primary" onClick={() => setEditing('new')}>
              {t('policy.customApps.add')}
            </Button>
          )
        }
      >
        <DataTable
          columns={columns}
          rows={rows}
          rowKey={(r) => r.app.name}
          caption={t('policy.customApps.title')}
          emptyMessage={t('policy.customApps.none')}
        />
      </Card>
      {editing && (
        <CustomAppDialog
          config={config}
          current={editing === 'new' ? null : editing}
          names={apps.map((a) => a.name.toLowerCase())}
          onClose={() => setEditing(null)}
        />
      )}
    </>
  )
}

function CustomAppDialog({
  config,
  current,
  names,
  onClose,
}: {
  config: ApplianceConfig
  current: Row | null
  names: string[]
  onClose: () => void
}) {
  const a = current?.app
  const [name, setName] = useState(a?.name ?? '')
  const [description, setDescription] = useState(a?.description ?? '')
  const [hosts, setHosts] = useState((a?.hosts ?? []).join('\n'))
  const [prefixes, setPrefixes] = useState((a?.prefixes ?? []).join('\n'))
  const [ports, setPorts] = useState((a?.ports ?? []).join('\n'))
  const { save, busy, error } = useSave(onClose)

  const hostList = splitList(hosts)
  const prefixList = splitList(prefixes)
  const portList = splitList(ports)
  const dup = names.includes(name.toLowerCase()) && name.toLowerCase() !== a?.name.toLowerCase()
  const nameOk = CUSTOM_APP_NAME_RE.test(name) && !dup
  const badHost = hostList.find((h) => !HOST_RE.test(h) || h.length > 253)
  const badPrefix = prefixList.find((p) => !prefixOk(p))
  const badPort = portList.find((p) => !portOk(p))
  const tooManyPorts = (['tcp', 'udp'] as const).some(
    (proto) => portList.filter((p) => p.startsWith(proto + ':')).length > MAX_PORTS,
  )
  const empty = hostList.length + prefixList.length + portList.length === 0
  const ok =
    nameOk &&
    !badHost &&
    !badPrefix &&
    !badPort &&
    !tooManyPorts &&
    !empty &&
    description.length <= 200

  const submit = () => {
    const app: CustomApp = compact({
      name,
      description: description || undefined,
      hosts: hostList.length ? hostList : undefined,
      prefixes: prefixList.length ? prefixList : undefined,
      ports: portList.length ? portList : undefined,
    })
    if (current) {
      save([
        {
          op: 'test',
          path: ptr('security', 'dpi', 'custom_apps', current.index, 'name'),
          value: current.app.name,
        },
        { op: 'replace', path: ptr('security', 'dpi', 'custom_apps', current.index), value: app },
      ])
    } else if (config.security?.dpi?.custom_apps) {
      save([{ op: 'add', path: '/security/dpi/custom_apps/-', value: app }])
    } else if (config.security?.dpi) {
      save([{ op: 'add', path: '/security/dpi/custom_apps', value: [app] }])
    } else if (config.security) {
      save([{ op: 'add', path: '/security/dpi', value: { custom_apps: [app] } }])
    } else {
      save([{ op: 'add', path: '/security', value: { dpi: { custom_apps: [app] } } }])
    }
  }

  return (
    <Dialog
      open
      onClose={onClose}
      title={
        current ? t('network.editNamed', { name: current.app.name }) : t('policy.customApps.add')
      }
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || !ok}>
            {t('network.saveToCandidate')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        <Input
          label={t('network.name')}
          value={name}
          onChange={(e) => setName(e.target.value.trim())}
          hint={t('policy.customApps.nameHint')}
          error={name && !nameOk ? t('policy.customApps.nameBad') : undefined}
        />
        <Input
          label={t('policy.customApps.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          error={description.length > 200 ? t('policy.customApps.descriptionLong') : undefined}
        />
        <Textarea
          label={t('policy.customApps.hosts')}
          value={hosts}
          onChange={(e) => setHosts(e.target.value)}
          hint={t('policy.customApps.hostsHint')}
          error={badHost ? t('policy.customApps.hostBad', { value: badHost }) : undefined}
          rows={3}
        />
        <Textarea
          label={t('policy.customApps.prefixes')}
          value={prefixes}
          onChange={(e) => setPrefixes(e.target.value)}
          hint={t('policy.customApps.prefixesHint')}
          error={badPrefix ? t('policy.customApps.prefixBad', { value: badPrefix }) : undefined}
          rows={2}
        />
        <Textarea
          label={t('policy.customApps.ports')}
          value={ports}
          onChange={(e) => setPorts(e.target.value)}
          hint={t('policy.customApps.portsHint')}
          error={
            badPort
              ? t('policy.customApps.portBad', { value: badPort })
              : tooManyPorts
                ? t('policy.customApps.portsMany')
                : undefined
          }
          rows={2}
        />
        {empty && <p className="gc-note">{t('policy.customApps.empty')}</p>}
      </div>
    </Dialog>
  )
}
