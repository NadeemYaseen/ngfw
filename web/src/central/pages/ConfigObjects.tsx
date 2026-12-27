import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import { Link } from 'react-router'
import {
  Alert,
  Button,
  Card,
  Checkbox,
  DataTable,
  Dialog,
  Input,
  PageHeader,
  Tabs,
  Textarea,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import type { MessageKey } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { can } from '../access'
import { api, parseJSON } from '../api'
import type { CentralSecret, ObjectLibrary, PolicyPackage, Template } from '../api'
import { useCentralAuth } from '../auth'

type Kind = 'template' | 'package' | 'library'
type Item = Template | PolicyPackage | ObjectLibrary
type Editing = { kind: Kind; item: Item | null }

const titles: Record<
  Kind,
  { edit: MessageKey; create: MessageKey; doc: MessageKey; hint: MessageKey }
> = {
  template: {
    edit: 'central.config.editTemplate',
    create: 'central.config.newTemplate',
    doc: 'central.config.templateDocument',
    hint: 'central.config.templateHint',
  },
  package: {
    edit: 'central.config.editPackage',
    create: 'central.config.newPackage',
    doc: 'central.config.packageDocument',
    hint: 'central.config.packageHint',
  },
  library: {
    edit: 'central.config.editLibrary',
    create: 'central.config.newLibrary',
    doc: 'central.config.libraryDocument',
    hint: 'central.config.libraryHint',
  },
}

const pretty = (v: unknown) => JSON.stringify(v ?? {}, null, 2)

/** Editor for one template or package. Mounted fresh per item (keyed), so its state starts from props. */
function ObjectEditor({
  editing,
  onClose,
  onSaved,
}: {
  editing: Editing
  onClose: () => void
  onSaved: () => void
}) {
  const { kind, item } = editing
  const [name, setName] = useState(item?.name ?? '')
  const [description, setDescription] = useState(item?.description ?? '')
  const [doc, setDoc] = useState(item ? pretty(item.document) : '')
  const [defaults, setDefaults] = useState(
    kind === 'template' && item ? pretty((item as Template).defaults) : '{}',
  )
  const [libs, setLibs] = useState<string[]>(
    kind === 'package' && item ? (item as PolicyPackage).libraries : [],
  )
  const libraries = useQuery({
    queryKey: ['central', 'libraries'],
    queryFn: api.libraries,
    enabled: kind === 'package',
  })
  const [error, setError] = useState<string | null>(null)
  const docParsed = parseJSON(doc)
  const defParsed = parseJSON(defaults)
  const save = useMutation({
    mutationFn: (): Promise<Item> =>
      kind === 'template'
        ? api.saveTemplate(item?.id ?? null, {
            name: name.trim(),
            description,
            document: docParsed.value,
            defaults: (defParsed.value ?? {}) as Record<string, unknown>,
          })
        : kind === 'package'
          ? api.savePackage(item?.id ?? null, {
              name: name.trim(),
              description,
              document: docParsed.value,
              libraries: libs,
            })
          : api.saveLibrary(item?.id ?? null, {
              name: name.trim(),
              description,
              document: docParsed.value,
            }),
    onSuccess: onSaved,
    onError: (e) => setError(errorMessage(e)),
  })
  const title = item ? t(titles[kind].edit, { name: item.name }) : t(titles[kind].create)
  return (
    <Dialog
      open
      title={title}
      onClose={onClose}
      actions={
        <>
          <Button variant="ghost" onClick={onClose}>
            {t('common.cancel')}
          </Button>
          <Button
            variant="primary"
            onClick={() => save.mutate()}
            disabled={
              save.isPending ||
              !name.trim() ||
              !!docParsed.error ||
              !!defParsed.error ||
              !doc.trim()
            }
          >
            {t('central.config.save')}
          </Button>
        </>
      }
    >
      {error && <Alert tone="danger">{error}</Alert>}
      <Input
        label={t('central.config.name')}
        value={name}
        onChange={(e) => setName(e.target.value)}
        maxLength={64}
        required
      />
      <Input
        label={t('central.config.description')}
        value={description}
        onChange={(e) => setDescription(e.target.value)}
        maxLength={512}
      />
      <Textarea
        label={t(titles[kind].doc)}
        hint={t(titles[kind].hint)}
        error={doc.trim() ? docParsed.error : undefined}
        value={doc}
        onChange={(e) => setDoc(e.target.value)}
        rows={14}
        className="mono"
        spellCheck={false}
      />
      {kind === 'package' && (libraries.data ?? []).length > 0 && (
        <fieldset className="gc-fieldset">
          <legend className="gc-field__label">{t('central.config.packageLibraries')}</legend>
          <p className="gc-field__hint">{t('central.config.packageLibrariesHint')}</p>
          {(libraries.data ?? []).map((l) => (
            <Checkbox
              key={l.id}
              label={l.name}
              checked={libs.includes(l.id)}
              onChange={(e) =>
                setLibs(e.target.checked ? [...libs, l.id] : libs.filter((x) => x !== l.id))
              }
            />
          ))}
        </fieldset>
      )}
      {kind === 'template' && (
        <Textarea
          label={t('central.config.defaults')}
          hint={t('central.config.defaultsHint')}
          error={defParsed.error}
          value={defaults}
          onChange={(e) => setDefaults(e.target.value)}
          rows={4}
          className="mono"
          spellCheck={false}
        />
      )}
    </Dialog>
  )
}

/** Templates and policy packages: the fleet-wide building blocks of device configuration. */
export function ConfigObjects() {
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const writable = can(me, 'operator')
  const templates = useQuery({ queryKey: ['central', 'templates'], queryFn: api.templates })
  const packages = useQuery({ queryKey: ['central', 'packages'], queryFn: api.packages })
  const libraries = useQuery({ queryKey: ['central', 'libraries'], queryFn: api.libraries })
  const [editing, setEditing] = useState<Editing | null>(null)
  const [editorKey, setEditorKey] = useState(0)
  const [notice, setNotice] = useState<string | null>(null)
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['central', 'templates'] })
    void qc.invalidateQueries({ queryKey: ['central', 'packages'] })
    void qc.invalidateQueries({ queryKey: ['central', 'libraries'] })
  }
  const remove = useMutation({
    mutationFn: ({ kind, id }: { kind: Kind; id: string }) =>
      kind === 'template'
        ? api.deleteTemplate(id)
        : kind === 'package'
          ? api.deletePackage(id)
          : api.deleteLibrary(id),
    onSuccess: refresh,
    onError: (e) => setNotice(errorMessage(e)),
  })
  const open = (e: Editing) => {
    setEditorKey((k) => k + 1)
    setEditing(e)
  }

  function columns<T extends Item>(kind: Kind): Column<T>[] {
    return [
      { id: 'name', header: t('central.config.name'), accessor: (x) => x.name, sortable: true },
      {
        id: 'description',
        header: t('central.config.description'),
        accessor: (x) => x.description,
      },
      {
        id: 'rev',
        header: t('central.config.revision'),
        accessor: (x) => x.revision,
        numeric: true,
      },
      {
        id: 'updated',
        header: t('central.config.updated'),
        accessor: (x) => x.updated_at,
        cell: (x) => `${formatDateTime(x.updated_at)} · ${x.updated_by}`,
      },
      {
        id: 'actions',
        header: '',
        accessor: (x) => x.id,
        cell: (x) =>
          writable ? (
            <>
              {kind === 'package' && (
                <Link
                  className="gc-btn gc-btn--sm gc-btn--ghost"
                  to={`/config/packages/${x.id}/policy`}
                >
                  {t('central.config.editRules')}
                </Link>
              )}
              <Button size="sm" variant="ghost" onClick={() => open({ kind, item: x })}>
                {t('central.config.edit')}
              </Button>
              <Button
                size="sm"
                variant="danger"
                onClick={() => remove.mutate({ kind, id: x.id })}
                disabled={remove.isPending}
              >
                {t('central.config.delete')}
              </Button>
            </>
          ) : null,
      },
    ]
  }

  return (
    <>
      <PageHeader title={t('central.config.title')} subtitle={t('central.config.subtitle')} />
      {notice && <Alert tone="danger">{notice}</Alert>}
      <Tabs
        items={[
          {
            id: 'templates',
            label: t('central.config.templates'),
            content: (
              <Card
                flush
                actions={
                  writable && (
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => open({ kind: 'template', item: null })}
                    >
                      {t('central.config.newTemplate')}
                    </Button>
                  )
                }
              >
                <DataTable
                  columns={columns<Template>('template')}
                  rows={templates.data ?? []}
                  rowKey={(x) => x.id}
                  loading={templates.isLoading}
                  caption={t('central.config.templates')}
                  emptyMessage={t('central.config.noTemplates')}
                />
              </Card>
            ),
          },
          {
            id: 'secrets',
            label: t('central.secrets.tab'),
            content: <SecretsTab />,
          },
          {
            id: 'packages',
            label: t('central.config.packages'),
            content: (
              <Card
                flush
                actions={
                  writable && (
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => open({ kind: 'package', item: null })}
                    >
                      {t('central.config.newPackage')}
                    </Button>
                  )
                }
              >
                <DataTable
                  columns={columns<PolicyPackage>('package')}
                  rows={packages.data ?? []}
                  rowKey={(x) => x.id}
                  loading={packages.isLoading}
                  caption={t('central.config.packages')}
                  emptyMessage={t('central.config.noPackages')}
                />
              </Card>
            ),
          },
          {
            id: 'libraries',
            label: t('central.config.libraries'),
            content: (
              <Card
                flush
                subtitle={t('central.config.librariesHelp')}
                actions={
                  writable && (
                    <Button
                      variant="primary"
                      size="sm"
                      onClick={() => open({ kind: 'library', item: null })}
                    >
                      {t('central.config.newLibrary')}
                    </Button>
                  )
                }
              >
                <DataTable
                  columns={columns<ObjectLibrary>('library')}
                  rows={libraries.data ?? []}
                  rowKey={(x) => x.id}
                  loading={libraries.isLoading}
                  caption={t('central.config.libraries')}
                  emptyMessage={t('central.config.noLibraries')}
                />
              </Card>
            ),
          },
        ]}
      />
      {editing && (
        <ObjectEditor
          key={editorKey}
          editing={editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null)
            refresh()
          }}
        />
      )}
    </>
  )
}

const SECRET_NAME_RE = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/

/** Secrets Central distributes to the devices whose configuration references them (ADR-0106). */
function SecretsTab() {
  const qc = useQueryClient()
  const { me } = useCentralAuth()
  const admin = can(me, 'admin')
  const list = useQuery({ queryKey: ['central', 'secrets'], queryFn: api.secrets })
  const [editing, setEditing] = useState<CentralSecret | 'new' | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const remove = useMutation({
    mutationFn: (name: string) => api.deleteSecret(name),
    onSuccess: () => void qc.invalidateQueries({ queryKey: ['central', 'secrets'] }),
    onError: (e) => setNotice(errorMessage(e)),
  })
  const columns: Column<CentralSecret>[] = [
    {
      id: 'name',
      header: t('central.config.name'),
      accessor: (x) => x.name,
      sortable: true,
      cell: (x) => <span className="mono">secret://{x.name}</span>,
    },
    { id: 'description', header: t('central.config.description'), accessor: (x) => x.description },
    {
      id: 'devices',
      header: t('central.secrets.devices'),
      accessor: (x) => x.devices,
      numeric: true,
    },
    {
      id: 'updated',
      header: t('central.config.updated'),
      accessor: (x) => x.updated_at,
      cell: (x) =>
        t('central.secrets.updatedCell', {
          when: formatDateTime(x.updated_at),
          by: x.updated_by,
          version: String(x.version),
        }),
    },
    {
      id: 'actions',
      header: '',
      accessor: (x) => x.name,
      cell: (x) =>
        admin ? (
          <>
            <Button size="sm" variant="ghost" onClick={() => setEditing(x)}>
              {t('central.secrets.replace')}
            </Button>
            <Button
              size="sm"
              variant="danger"
              onClick={() => remove.mutate(x.name)}
              disabled={remove.isPending || x.devices > 0}
              aria-label={t('central.secrets.deleteFor', { name: x.name })}
            >
              {t('central.config.delete')}
            </Button>
          </>
        ) : null,
    },
  ]
  return (
    <Card
      flush
      subtitle={t('central.secrets.hint')}
      actions={
        admin && (
          <Button variant="primary" size="sm" onClick={() => setEditing('new')}>
            {t('central.secrets.new')}
          </Button>
        )
      }
    >
      {notice && <Alert tone="danger">{notice}</Alert>}
      <DataTable
        columns={columns}
        rows={list.data ?? []}
        rowKey={(x) => x.name}
        loading={list.isLoading}
        caption={t('central.secrets.tab')}
        emptyMessage={t('central.secrets.none')}
      />
      {editing && (
        <SecretDialog
          secret={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null)
            void qc.invalidateQueries({ queryKey: ['central', 'secrets'] })
          }}
        />
      )}
    </Card>
  )
}

function SecretDialog({
  secret,
  onClose,
  onSaved,
}: {
  secret: CentralSecret | null
  onClose: () => void
  onSaved: () => void
}) {
  const [name, setName] = useState(secret?.name ?? '')
  const [value, setValue] = useState('')
  const [description, setDescription] = useState(secret?.description ?? '')
  const save = useMutation({
    mutationFn: () => api.putSecret(name, { value, description }),
    onSuccess: onSaved,
  })
  const nameOk = SECRET_NAME_RE.test(name)
  return (
    <Dialog
      open
      onClose={onClose}
      title={
        secret ? t('central.secrets.replaceTitle', { name: secret.name }) : t('central.secrets.new')
      }
      closeLabel={t('common.close')}
      actions={
        <>
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button
            variant="primary"
            onClick={() => save.mutate()}
            disabled={save.isPending || !nameOk || !value}
          >
            {t('central.config.save')}
          </Button>
        </>
      }
    >
      <div className="gc-form">
        {save.error && <Alert tone="danger">{errorMessage(save.error)}</Alert>}
        {!secret && (
          <Input
            label={t('central.config.name')}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="vpn-hq-psk"
            error={name && !nameOk ? t('central.secrets.nameBad') : undefined}
          />
        )}
        <Input
          label={t('central.secrets.value')}
          type="password"
          autoComplete="new-password"
          value={value}
          maxLength={8192}
          onChange={(e) => setValue(e.target.value)}
        />
        <Input
          label={t('central.config.description')}
          value={description}
          maxLength={200}
          onChange={(e) => setDescription(e.target.value)}
        />
        <p className="gc-note">
          {secret && secret.devices > 0
            ? t('central.secrets.rotateNote', { n: String(secret.devices) })
            : t('central.secrets.useNote', { name: name || 'name' })}
        </p>
      </div>
    </Dialog>
  )
}
