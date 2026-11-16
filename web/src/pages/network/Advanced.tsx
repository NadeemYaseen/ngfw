import { useState } from 'react'
import { useWorkingConfig } from '../../api/hooks'
import { Alert, Button, Card, Select, Textarea } from '../../design/components'
import { t } from '../../i18n'
import { ProblemList } from '../system/util'
import { problemsUnder, useCanEdit, useSave } from './shared'

/** Sections without a dedicated form yet, editable as JSON (validated by the agent on save). */
const SECTIONS = [
  { path: '/network/routing', label: 'network.routing (BGP, OSPF)' },
  { path: '/network/vrfs', label: 'network.vrfs' },
  { path: '/network/bonds', label: 'network.bonds' },
  { path: '/network/bridges', label: 'network.bridges' },
  { path: '/network/dhcp/relay', label: 'network.dhcp.relay' },
  { path: '/vpn', label: 'vpn (IPsec, WireGuard)' },
  { path: '/system/logging', label: 'system.logging (remote syslog / SIEM)' },
] as const

function lookup(doc: unknown, path: string): unknown {
  let cur: unknown = doc
  for (const seg of path.split('/').slice(1)) {
    if (cur === null || typeof cur !== 'object') return undefined
    cur = (cur as Record<string, unknown>)[seg]
  }
  return cur
}

export function Advanced() {
  const working = useWorkingConfig()
  const [path, setPath] = useState<string>(SECTIONS[0].path)
  const current = lookup(working.data?.config, path)
  const currentText = current === undefined ? '' : JSON.stringify(current, null, 2)
  return (
    <Card title={t('network.advanced')} subtitle={t('advanced.subtitle')}>
      <div className="gc-form">
        <Select
          label={t('advanced.section')}
          value={path}
          onChange={(e) => setPath(e.target.value)}
          options={SECTIONS.map((s) => ({ value: s.path, label: s.label }))}
        />
        <ProblemList problems={problemsUnder(working.data?.problems ?? [], path)} />
        {/* Remount when the section or its stored value changes, so the editor starts from it. */}
        <SectionEditor
          key={path + '\u0000' + currentText}
          path={path}
          exists={current !== undefined}
          initial={currentText}
        />
      </div>
    </Card>
  )
}

function SectionEditor({
  path,
  exists,
  initial,
}: {
  path: string
  exists: boolean
  initial: string
}) {
  const canEdit = useCanEdit()
  const [text, setText] = useState(initial)
  const [parseError, setParseError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  const { save, busy, error } = useSave(() => setSaved(true))

  const submit = () => {
    setSaved(false)
    if (text.trim() === '') {
      if (exists) save([{ op: 'remove', path }])
      return
    }
    let value: unknown
    try {
      value = JSON.parse(text)
    } catch (e) {
      setParseError(e instanceof Error ? e.message : String(e))
      return
    }
    setParseError(null)
    save([{ op: exists ? 'replace' : 'add', path, value }])
  }

  return (
    <>
      {error && <Alert tone="danger">{error}</Alert>}
      {parseError && <Alert tone="danger">{t('advanced.parseError', { err: parseError })}</Alert>}
      {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
      <Textarea
        label={t('advanced.json')}
        hint={t('advanced.hint')}
        value={text}
        onChange={(e) => setText(e.target.value)}
        rows={16}
        spellCheck={false}
        disabled={!canEdit}
      />
      {canEdit && (
        <div className="gc-form__actions">
          <Button variant="primary" onClick={submit} disabled={busy || text === initial}>
            {t('network.saveToCandidate')}
          </Button>
        </div>
      )}
    </>
  )
}
