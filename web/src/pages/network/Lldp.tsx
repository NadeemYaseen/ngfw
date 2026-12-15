import { useQuery } from '@tanstack/react-query'
import { useState } from 'react'
import { api } from '../../api/client'
import type { Network } from '../../api/appconfig'
import type { Problem } from '../../api/types'
import { Alert, Button, Card, Checkbox, DataTable, Dialog } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { problemsUnder, RowProblems, useSave } from './shared'

/** GET /api/v1/network/lldp (ADR-0076). */
interface LLDPStatus {
  neighbors: Array<{
    interface: string
    chassis: string
    port: string
    ttl_seconds: number
    age_seconds: number
  }>
}

type Neighbor = LLDPStatus['neighbors'][number]

/** LLDP ports and neighbours (ENG-06, ADR-0076). */
export function LldpCard({
  net,
  problems,
  canEdit,
}: {
  net: Network
  problems: Problem[]
  canEdit: boolean
}) {
  const [editing, setEditing] = useState(false)
  const ports = net.lldp?.interfaces ?? []
  const q = useQuery({
    queryKey: ['network', 'lldp'],
    queryFn: () => api<LLDPStatus>('/api/v1/network/lldp'),
    refetchInterval: 30_000,
    retry: false,
    enabled: ports.length > 0,
  })
  const columns: Column<Neighbor>[] = [
    {
      id: 'if',
      header: t('routes.interface'),
      accessor: (n) => n.interface,
      sortable: true,
      cell: (n) => <span className="mono">{n.interface}</span>,
    },
    {
      id: 'chassis',
      header: t('lldp.chassis'),
      accessor: (n) => n.chassis,
      cell: (n) => <span className="mono">{n.chassis}</span>,
    },
    { id: 'port', header: t('lldp.port'), accessor: (n) => n.port },
    {
      id: 'age',
      header: t('lldp.age'),
      accessor: (n) => n.age_seconds,
      numeric: true,
      cell: (n) => t('lldp.ageValue', { s: Math.round(n.age_seconds) }),
    },
  ]
  return (
    <Card
      title={t('lldp.title')}
      subtitle={t('lldp.subtitle')}
      actions={
        canEdit && (
          <Button size="sm" onClick={() => setEditing(true)}>
            {t('lldp.edit')}
          </Button>
        )
      }
    >
      <RowProblems problems={problemsUnder(problems, '/network/lldp')} />
      {ports.length === 0 ? (
        <p className="gc-note">{t('lldp.off')}</p>
      ) : (
        <>
          <p>
            {t('lldp.ports')}: <span className="mono">{ports.join(', ')}</span>
          </p>
          <DataTable
            columns={columns}
            rows={q.data?.neighbors ?? []}
            rowKey={(n) => `${n.interface}|${n.chassis}`}
            caption={t('lldp.neighbors')}
            loading={q.isLoading}
            emptyMessage={t('lldp.noNeighbors')}
          />
        </>
      )}
      {editing && <PortsDialog net={net} ports={ports} onClose={() => setEditing(false)} />}
    </Card>
  )
}

function PortsDialog({
  net,
  ports,
  onClose,
}: {
  net: Network
  ports: string[]
  onClose: () => void
}) {
  const nics = (net.interfaces ?? []).filter((i) => !i.management).map((i) => i.name)
  const [chosen, setChosen] = useState(new Set(ports))
  const { save, busy, error } = useSave(onClose)
  const submit = () => {
    const list = nics.filter((n) => chosen.has(n))
    if (list.length === 0) {
      if (net.lldp) save([{ op: 'remove', path: '/network/lldp' }])
      else onClose()
      return
    }
    save([{ op: net.lldp ? 'replace' : 'add', path: '/network/lldp', value: { interfaces: list } }])
  }
  return (
    <Dialog
      open
      onClose={onClose}
      title={t('lldp.title')}
      closeLabel={t('common.close')}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy}>
            {t('lldp.save')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {nics.map((n) => (
          <Checkbox
            key={n}
            label={n}
            checked={chosen.has(n)}
            onChange={(e) => {
              const next = new Set(chosen)
              if (e.target.checked) next.add(n)
              else next.delete(n)
              setChosen(next)
            }}
          />
        ))}
      </div>
    </Dialog>
  )
}
