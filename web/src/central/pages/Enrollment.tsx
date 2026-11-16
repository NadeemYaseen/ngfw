import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import {
  Alert,
  Badge,
  Button,
  Card,
  DataTable,
  Dialog,
  Input,
  PageHeader,
  Select,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { api } from '../api'
import type { CreatedEnrollToken, EnrollToken } from '../api'
import { can } from '../access'
import { useCentralAuth } from '../auth'

/** Enrolment tokens: create (secret and appliance command shown once), list, revoke. */
export function Enrollment() {
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const tokens = useQuery({ queryKey: ['central', 'enroll-tokens'], queryFn: api.enrollTokens })
  const groups = useQuery({ queryKey: ['central', 'groups'], queryFn: api.groups })
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [group, setGroup] = useState('')
  const [ttl, setTtl] = useState('24')
  const [uses, setUses] = useState('1')
  const [created, setCreated] = useState<CreatedEnrollToken | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const refresh = () => void qc.invalidateQueries({ queryKey: ['central', 'enroll-tokens'] })
  const create = useMutation({
    mutationFn: () =>
      api.createEnrollToken({
        name: name.trim(),
        group_id: group || null,
        ttl_hours: Number(ttl),
        max_uses: Number(uses),
      }),
    onSuccess: (tok) => {
      setCreated(tok)
      setOpen(false)
      setName('')
      refresh()
    },
    onError: (e) => setNotice(errorMessage(e)),
  })
  const revoke = useMutation({
    mutationFn: api.revokeEnrollToken,
    onSuccess: refresh,
    onError: (e) => setNotice(errorMessage(e)),
  })
  const groupName = new Map((groups.data ?? []).map((g) => [g.id, g.name]))
  const groupOptions = [
    ...(can(me, 'operator') ? [{ value: '', label: t('central.enroll.noGroup') }] : []),
    ...(groups.data ?? [])
      .filter((g) => can(me, 'operator', g.id))
      .map((g) => ({ value: g.id, label: g.name })),
  ]

  const columns: Column<EnrollToken>[] = [
    { id: 'name', header: t('central.enroll.name'), accessor: (k) => k.name, sortable: true },
    {
      id: 'group',
      header: t('central.devices.group'),
      accessor: (k) => (k.group_id ? (groupName.get(k.group_id) ?? '') : ''),
    },
    { id: 'uses', header: t('central.enroll.uses'), accessor: (k) => `${k.uses}/${k.max_uses}` },
    {
      id: 'expires',
      header: t('central.enroll.expires'),
      accessor: (k) => k.expires_at,
      cell: (k) => formatDateTime(k.expires_at),
    },
    {
      id: 'auto',
      header: '',
      accessor: (k) => (k.auto_approve ? 1 : 0),
      cell: (k) =>
        k.auto_approve ? <Badge tone="warning">{t('central.enroll.auto')}</Badge> : null,
    },
    {
      id: 'actions',
      header: '',
      accessor: (k) => k.id,
      cell: (k) => (
        <Button
          size="sm"
          variant="danger"
          onClick={() => revoke.mutate(k.id)}
          disabled={revoke.isPending}
        >
          {t('central.enroll.revoke')}
        </Button>
      ),
    },
  ]

  return (
    <>
      <PageHeader
        title={t('central.enroll.title')}
        subtitle={t('central.enroll.subtitle')}
        actions={
          groupOptions.length > 0 && (
            <Button
              variant="primary"
              onClick={() => {
                setGroup(groupOptions[0]?.value ?? '')
                setOpen(true)
              }}
            >
              {t('central.enroll.create')}
            </Button>
          )
        }
      />
      {notice && <Alert tone="danger">{notice}</Alert>}
      {created && (
        <Alert tone="success">
          <p>{t('central.enroll.createdOnce')}</p>
          <pre className="gc-pre" aria-label={t('central.enroll.command')}>
            {created.command}
          </pre>
        </Alert>
      )}
      <Card flush>
        <DataTable
          columns={columns}
          rows={tokens.data ?? []}
          rowKey={(k) => k.id}
          loading={tokens.isLoading}
          caption={t('central.enroll.title')}
          emptyMessage={t('central.enroll.empty')}
        />
      </Card>
      <Dialog
        open={open}
        title={t('central.enroll.create')}
        onClose={() => setOpen(false)}
        actions={
          <>
            <Button variant="ghost" onClick={() => setOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              variant="primary"
              onClick={() => create.mutate()}
              disabled={create.isPending || !name.trim()}
            >
              {t('central.enroll.createSubmit')}
            </Button>
          </>
        }
      >
        <Input
          label={t('central.enroll.name')}
          value={name}
          onChange={(e) => setName(e.target.value)}
          maxLength={64}
          required
        />
        <Select
          label={t('central.devices.group')}
          value={group}
          onChange={(e) => setGroup(e.target.value)}
          options={groupOptions}
        />
        <Input
          label={t('central.enroll.ttl')}
          type="number"
          min={1}
          max={720}
          value={ttl}
          onChange={(e) => setTtl(e.target.value)}
        />
        <Input
          label={t('central.enroll.maxUses')}
          type="number"
          min={1}
          max={10000}
          value={uses}
          onChange={(e) => setUses(e.target.value)}
        />
      </Dialog>
    </>
  )
}
