import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import type { FormEvent } from 'react'
import {
  Alert,
  Button,
  Card,
  DataTable,
  Input,
  PageHeader,
  Textarea,
} from '../../design/components'
import { t } from '../../i18n'
import { errorText, keys, useIPDR, useMe } from '../client'
import { contactsFromCSV } from '../csv'
import type { ArchiveResult, Contact, Settings as Data } from '../types'
import { DownloadButton } from '../view'

const MAX_LOGO = 290_000 // 400,000 characters of base64

function readBase64(f: File): Promise<string> {
  return new Promise((ok, fail) => {
    const r = new FileReader()
    r.onload = () => ok(String(r.result).replace(/^[^,]*,/, ''))
    r.onerror = () => fail(r.error ?? new Error('read'))
    r.readAsDataURL(f)
  })
}

export function Settings() {
  const api = useIPDR()
  const q = useQuery({ queryKey: ['ipdr', 'settings'], queryFn: () => api.call<Data>('/settings') })
  return (
    <div className="ipdr-stack">
      <PageHeader title={t('ipdr.nav.settings')} subtitle={t('ipdr.settings.subtitle')} />
      {q.isError && <Alert tone="danger">{errorText(q.error)}</Alert>}
      {q.data && <Portal initial={q.data} />}
      <Customers />
      <Archive />
    </div>
  )
}

function Portal({ initial }: { initial: Data }) {
  const api = useIPDR()
  const me = useMe()
  const qc = useQueryClient()
  const [f, setF] = useState(initial)
  const [fileError, setFileError] = useState('')
  const save = useMutation({
    mutationFn: () => api.call<Data>('/settings', { method: 'PUT', body: f }),
    onSuccess: (v) => {
      qc.setQueryData(['ipdr', 'settings'], v)
      void qc.invalidateQueries({ queryKey: keys.me })
    },
  })
  const text = (k: 'organisation' | 'contact' | 'address' | 'statement' | 'time_zone') => ({
    value: f[k] ?? '',
    onChange: (e: { target: { value: string } }) => setF({ ...f, [k]: e.target.value }),
  })
  const pickLogo = (file?: File) => {
    setFileError('')
    if (!file) return
    if (!['image/png', 'image/jpeg'].includes(file.type) || file.size > MAX_LOGO) {
      setFileError(t('ipdr.settings.logoBad'))
      return
    }
    readBase64(file)
      .then((logo) => setF((p) => ({ ...p, logo, logo_type: file.type })))
      .catch((e: unknown) => setFileError(errorText(e)))
  }
  return (
    <Card title={t('ipdr.settings.portal')} subtitle={t('ipdr.settings.portalHelp')}>
      <form
        className="gc-form"
        onSubmit={(e: FormEvent) => {
          e.preventDefault()
          save.mutate()
        }}
      >
        <p>
          {t('ipdr.settings.signIn')} <code className="mono">{api.portal}</code>
        </p>
        <div className="gc-form__row">
          <Input
            label={t('ipdr.settings.organisation')}
            maxLength={120}
            {...text('organisation')}
          />
          <Input label={t('ipdr.settings.contact')} maxLength={200} {...text('contact')} />
          <Input
            label={t('ipdr.settings.zone')}
            hint={t('ipdr.settings.zoneHint', { tz: me.time_zone })}
            placeholder="Asia/Karachi"
            {...text('time_zone')}
          />
          <Input
            label={t('ipdr.settings.remind')}
            inputMode="numeric"
            placeholder="24"
            value={f.remind_hours || ''}
            onChange={(e) =>
              setF({ ...f, remind_hours: Number(e.target.value.replace(/\D/g, '')) || 0 })
            }
          />
          <Input
            label={t('ipdr.settings.color')}
            type="color"
            value={f.color || '#0f5fd6'}
            onChange={(e) => setF({ ...f, color: e.target.value })}
          />
        </div>
        <Textarea
          label={t('ipdr.settings.address')}
          rows={2}
          maxLength={400}
          {...text('address')}
        />
        <Textarea
          label={t('ipdr.settings.statement')}
          hint={t('ipdr.settings.statementHint')}
          rows={3}
          maxLength={2000}
          {...text('statement')}
        />
        <div className="gc-form__row">
          <Input
            label={t('ipdr.settings.logo')}
            hint={t('ipdr.settings.logoHint')}
            error={fileError || undefined}
            type="file"
            accept="image/png,image/jpeg"
            onChange={(e) => pickLogo(e.target.files?.[0])}
          />
          {f.logo && (
            <div>
              <img
                className="ipdr-logo"
                src={`data:${f.logo_type};base64,${f.logo}`}
                alt={t('ipdr.settings.logo')}
              />{' '}
              <Button size="sm" onClick={() => setF({ ...f, logo: '', logo_type: '' })}>
                {t('ipdr.settings.logoRemove')}
              </Button>
            </div>
          )}
        </div>
        {save.isError && <Alert tone="danger">{errorText(save.error)}</Alert>}
        {save.isSuccess && <Alert tone="success">{t('ipdr.saved')}</Alert>}
        <div className="gc-form__actions">
          <Button type="submit" variant="primary" disabled={save.isPending}>
            {t('ipdr.save')}
          </Button>
        </div>
      </form>
    </Card>
  )
}

function Customers() {
  const api = useIPDR()
  const qc = useQueryClient()
  const key = ['ipdr', 'contacts']
  const [filter, setFilter] = useState('')
  const q = useQuery({
    queryKey: key,
    queryFn: () => api.call<Record<string, Contact>>('/contacts'),
  })
  const put = useMutation({
    mutationFn: (contacts: Record<string, Contact | null>) =>
      api.call('/contacts', { method: 'POST', body: { contacts } }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: key }),
  })
  const upload = useMutation({
    mutationFn: async (f: File) => {
      const c = contactsFromCSV(await f.text(), t('ipdr.customers.noUser'))
      await put.mutateAsync(c)
      return Object.keys(c).length
    },
  })
  const all = Object.entries(q.data ?? {})
  const want = filter.trim().toLowerCase()
  const rows = all
    .filter(([u, c]) => !want || `${u} ${Object.values(c).join(' ')}`.toLowerCase().includes(want))
    .slice(0, 200)
  const error = upload.error ?? put.error ?? q.error
  return (
    <Card
      title={t('ipdr.customers.title', { n: all.length })}
      subtitle={t('ipdr.customers.subtitle')}
    >
      <div className="gc-form">
        {error && <Alert tone="danger">{errorText(error)}</Alert>}
        {upload.isSuccess && (
          <Alert tone="success">{t('ipdr.customers.imported', { n: upload.data })}</Alert>
        )}
        <div className="gc-form__row">
          <Input
            label={t('ipdr.customers.file')}
            hint={t('ipdr.customers.hint')}
            type="file"
            accept=".csv,text/csv"
            onChange={(e) => {
              const f = e.target.files?.[0]
              if (f) upload.mutate(f)
              e.target.value = ''
            }}
          />
          <Input
            label={t('ipdr.customers.filter')}
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
          />
        </div>
        <DataTable
          caption={t('ipdr.customers.title', { n: all.length })}
          rows={rows}
          maxHeight={360}
          loading={q.isLoading}
          rowKey={([u]) => u}
          emptyMessage={t('ipdr.customers.none')}
          columns={[
            { id: 'user', header: t('ipdr.l.user'), accessor: ([u]) => u },
            { id: 'name', header: t('ipdr.customers.name'), accessor: ([, c]) => c.name },
            { id: 'phone', header: t('ipdr.customers.phone'), accessor: ([, c]) => c.phone },
            { id: 'address', header: t('ipdr.settings.address'), accessor: ([, c]) => c.address },
            {
              id: 'x',
              header: '',
              sortable: false,
              accessor: () => '',
              cell: ([u]) => (
                <Button
                  size="sm"
                  variant="ghost"
                  disabled={put.isPending}
                  aria-label={t('ipdr.customers.removeOne', { user: u })}
                  onClick={() => put.mutate({ [u]: null })}
                >
                  {t('ipdr.customers.remove')}
                </Button>
              ),
            },
          ]}
        />
      </div>
    </Card>
  )
}

function Archive() {
  const api = useIPDR()
  const qc = useQueryClient()
  const load = useMutation({
    mutationFn: (f: File) =>
      api.call<ArchiveResult>('/archive', {
        method: 'POST',
        raw: { body: f, contentType: 'application/zip' },
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['ipdr'] }),
  })
  const r = load.data
  return (
    <Card title={t('ipdr.archive.title')} subtitle={t('ipdr.archive.subtitle')}>
      <div className="gc-form">
        {load.isError && <Alert tone="danger">{errorText(load.error)}</Alert>}
        {r && (
          <Alert tone="success">
            {t('ipdr.archive.done', {
              cases: r.cases,
              searches: r.searches,
              contacts: r.contacts,
              skipped: r.skipped,
            })}
          </Alert>
        )}
        <div>
          <DownloadButton path="/archive">{t('ipdr.archive.download')}</DownloadButton>
        </div>
        <Input
          label={t('ipdr.archive.restore')}
          hint={t('ipdr.archive.restoreHint')}
          type="file"
          accept=".zip,application/zip"
          onChange={(e) => {
            const f = e.target.files?.[0]
            if (f) load.mutate(f)
            e.target.value = ''
          }}
        />
      </div>
    </Card>
  )
}
