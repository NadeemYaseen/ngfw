import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link } from 'react-router'
import { Alert, Button, Card, DataTable, Dialog, Input, PageHeader } from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage } from '../../pages/system/util'
import { api } from '../api'
import type { Group } from '../api'
import { can } from '../access'
import { useCentralAuth } from '../auth'

export function Groups() {
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const groups = useQuery({ queryKey: ['central', 'groups'], queryFn: api.groups })
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [description, setDescription] = useState('')
  const [notice, setNotice] = useState<string | null>(null)
  const create = useMutation({
    mutationFn: () => api.createGroup(name.trim(), description.trim()),
    onSuccess: () => {
      setOpen(false)
      setName('')
      setDescription('')
      void qc.invalidateQueries({ queryKey: ['central', 'groups'] })
    },
    onError: (e) => setNotice(errorMessage(e)),
  })
  const columns: Column<Group>[] = [
    {
      id: 'name',
      header: t('central.groups.name'),
      accessor: (g) => g.name,
      sortable: true,
      cell: (g) => <Link to={`/groups/${g.id}`}>{g.name}</Link>,
    },
    { id: 'description', header: t('central.groups.description'), accessor: (g) => g.description },
    {
      id: 'devices',
      header: t('central.groups.devices'),
      accessor: (g) => g.devices,
      numeric: true,
      sortable: true,
    },
  ]
  return (
    <>
      <PageHeader
        title={t('central.groups.title')}
        actions={
          can(me, 'operator') && (
            <Button variant="primary" onClick={() => setOpen(true)}>
              {t('central.groups.create')}
            </Button>
          )
        }
      />
      {notice && <Alert tone="danger">{notice}</Alert>}
      <Card flush>
        <DataTable
          columns={columns}
          rows={groups.data ?? []}
          rowKey={(g) => g.id}
          loading={groups.isLoading}
          caption={t('central.groups.title')}
          emptyMessage={t('central.groups.empty')}
        />
      </Card>
      <Dialog
        open={open}
        title={t('central.groups.create')}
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
              {t('central.groups.createSubmit')}
            </Button>
          </>
        }
      >
        <Input
          label={t('central.groups.name')}
          value={name}
          onChange={(e) => setName(e.target.value)}
          maxLength={64}
          required
        />
        <Input
          label={t('central.groups.description')}
          value={description}
          onChange={(e) => setDescription(e.target.value)}
          maxLength={256}
        />
      </Dialog>
    </>
  )
}
