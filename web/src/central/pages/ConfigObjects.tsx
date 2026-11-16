import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useState } from 'react'
import {
  Alert,
  Button,
  Card,
  DataTable,
  Dialog,
  Input,
  PageHeader,
  Tabs,
  Textarea,
} from '../../design/components'
import type { Column } from '../../design/components'
import { t } from '../../i18n'
import { errorMessage, formatDateTime } from '../../pages/system/util'
import { can } from '../access'
import { api, parseJSON } from '../api'
import type { PolicyPackage, Template } from '../api'
import { useCentralAuth } from '../auth'

type Kind = 'template' | 'package'
type Editing = { kind: Kind; item: Template | PolicyPackage | null }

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
  const [error, setError] = useState<string | null>(null)
  const docParsed = parseJSON(doc)
  const defParsed = parseJSON(defaults)
  const save = useMutation({
    mutationFn: () =>
      kind === 'template'
        ? api.saveTemplate(item?.id ?? null, {
            name: name.trim(),
            description,
            document: docParsed.value,
            defaults: (defParsed.value ?? {}) as Record<string, unknown>,
          })
        : api.savePackage(item?.id ?? null, {
            name: name.trim(),
            description,
            document: docParsed.value,
          }),
    onSuccess: onSaved,
    onError: (e) => setError(errorMessage(e)),
  })
  const title = item
    ? t(kind === 'template' ? 'central.config.editTemplate' : 'central.config.editPackage', {
        name: item.name,
      })
    : t(kind === 'template' ? 'central.config.newTemplate' : 'central.config.newPackage')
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
        label={t(
          kind === 'template'
            ? 'central.config.templateDocument'
            : 'central.config.packageDocument',
        )}
        hint={t(kind === 'template' ? 'central.config.templateHint' : 'central.config.packageHint')}
        error={doc.trim() ? docParsed.error : undefined}
        value={doc}
        onChange={(e) => setDoc(e.target.value)}
        rows={14}
        className="mono"
        spellCheck={false}
      />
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
  const [editing, setEditing] = useState<Editing | null>(null)
  const [editorKey, setEditorKey] = useState(0)
  const [notice, setNotice] = useState<string | null>(null)
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['central', 'templates'] })
    void qc.invalidateQueries({ queryKey: ['central', 'packages'] })
  }
  const remove = useMutation({
    mutationFn: ({ kind, id }: { kind: Kind; id: string }) =>
      kind === 'template' ? api.deleteTemplate(id) : api.deletePackage(id),
    onSuccess: refresh,
    onError: (e) => setNotice(errorMessage(e)),
  })
  const open = (e: Editing) => {
    setEditorKey((k) => k + 1)
    setEditing(e)
  }

  function columns<T extends Template | PolicyPackage>(kind: Kind): Column<T>[] {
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
