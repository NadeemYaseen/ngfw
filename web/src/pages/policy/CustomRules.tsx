import { useRef, useState } from 'react'
import type { ApplianceConfig } from '../../api/appconfig'
import type { CustomRulesStatus } from '../../api/types'
import type { WorkingConfig } from '../../api/hooks'
import { Alert, Button, Card, Textarea } from '../../design/components'
import { formatNumber, t } from '../../i18n'
import { ProblemList } from '../system/util'
import { problemsUnder, useCanEdit, useSave } from '../network/shared'

const PATH = '/security/custom_rules'

/** The largest custom rules text the agent accepts (appconfig.MaxCustomRulesBytes). */
export const MAX_CUSTOM_RULES_BYTES = 512 << 10

/** The operator's own Suricata rules (security.custom_rules, IDS-06): installed as written with
 *  the managed rulesets. Remounted when the stored text changes, so the editor starts from it. */
export function CustomRules({
  config,
  problems,
  status,
}: {
  config: ApplianceConfig
  problems: WorkingConfig['problems']
  status?: CustomRulesStatus
}) {
  const stored = config.security?.custom_rules ?? ''
  return (
    <Card title={t('policy.customRules')} subtitle={t('policy.customRulesSub')}>
      <div className="gc-form">
        <ProblemList problems={problemsUnder(problems, PATH)} />
        {status && (status.rules > 0 || status.skipped > 0) && (
          <p className="gc-note">
            {t('policy.customRulesInstalled', { n: formatNumber(status.rules) })}
            {status.skipped > 0 &&
              ` ${t('policy.feedSkipped', { n: formatNumber(status.skipped) })}`}
          </p>
        )}
        <Editor key={stored} config={config} stored={stored} />
      </div>
    </Card>
  )
}

function Editor({ config, stored }: { config: ApplianceConfig; stored: string }) {
  const canEdit = useCanEdit()
  const [text, setText] = useState(stored)
  const [fileError, setFileError] = useState<string | null>(null)
  const [saved, setSaved] = useState(false)
  const file = useRef<HTMLInputElement>(null)
  const { save, busy, error } = useSave(() => setSaved(true))
  const size = new TextEncoder().encode(text).length
  const tooBig = size > MAX_CUSTOM_RULES_BYTES

  const load = async (f: File | undefined) => {
    setFileError(null)
    if (!f) return
    if (f.size > MAX_CUSTOM_RULES_BYTES) {
      setFileError(t('policy.customRulesTooBig', { max: MAX_CUSTOM_RULES_BYTES >> 10 }))
      return
    }
    const body = await f.text()
    if (body.includes('\u0000')) {
      setFileError(t('policy.customRulesNotText'))
      return
    }
    // Appended: a file adds to the rules already written.
    setText((cur) => (cur.trim() === '' ? body : cur.replace(/\n*$/, '\n') + body))
  }

  const submit = () => {
    setSaved(false)
    const value = text.trim() === '' ? '' : text.replace(/\s*$/, '\n')
    if (value === '') {
      if (stored !== '') save([{ op: 'remove', path: PATH }])
      return
    }
    if (!config.security) save([{ op: 'add', path: '/security', value: { custom_rules: value } }])
    else save([{ op: stored === '' ? 'add' : 'replace', path: PATH, value }])
  }

  return (
    <>
      {error && <Alert tone="danger">{error}</Alert>}
      {fileError && <Alert tone="danger">{fileError}</Alert>}
      {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
      <Textarea
        label={t('policy.customRulesText')}
        hint={t('policy.customRulesHint')}
        value={text}
        onChange={(e) => setText(e.target.value)}
        rows={10}
        spellCheck={false}
        className="mono"
        disabled={!canEdit}
        error={
          tooBig ? t('policy.customRulesTooBig', { max: MAX_CUSTOM_RULES_BYTES >> 10 }) : undefined
        }
        placeholder={
          'alert tcp $HOME_NET any -> any 4444 (msg:"LOCAL outbound to 4444"; sid:1000001; rev:1;)'
        }
      />
      {canEdit && (
        <div className="gc-form__actions">
          <input
            ref={file}
            type="file"
            accept=".rules,.txt,text/plain"
            hidden
            aria-label={t('policy.customRulesUpload')}
            onChange={(e) => {
              void load(e.target.files?.[0])
              e.target.value = ''
            }}
          />
          <Button variant="ghost" onClick={() => file.current?.click()}>
            {t('policy.customRulesUpload')}
          </Button>
          <Button variant="primary" onClick={submit} disabled={busy || tooBig || text === stored}>
            {t('network.saveToCandidate')}
          </Button>
        </div>
      )}
    </>
  )
}
