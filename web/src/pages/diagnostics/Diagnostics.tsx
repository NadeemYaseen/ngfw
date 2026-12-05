import { useState } from 'react'
import { api, ApiError, attachmentName, request, saveBlob } from '../../api/client'
import { useWorkingConfig } from '../../api/hooks'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Button, Card, Input, PageHeader, Select } from '../../design/components'
import { t } from '../../i18n'
import { dataInterfaces } from '../policy/common'
import { errorMessage } from '../system/util'
import { CapturedSessions } from './Captures'

/** Forensics: captured sessions (ADR-0060); diagnostics (DIAG-01, ADR-0045): ping and traceroute
 * from the data plane, packet capture. */
export function Diagnostics() {
  return (
    <>
      <PageHeader title={t('nav.forensics')} subtitle={t('diag.subtitle')} />
      <div className="gc-stack">
        <CapturedSessions />
        <Tools />
        <Capture />
      </div>
    </>
  )
}

function Tools() {
  const [host, setHost] = useState('')
  const [busy, setBusy] = useState<string | null>(null)
  const [output, setOutput] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const run = async (tool: 'ping' | 'traceroute') => {
    setBusy(tool)
    setErr(null)
    setOutput('')
    try {
      const r = await api<{ output: string }>(`/api/v1/diagnostics/${tool}`, {
        method: 'POST',
        body: { host: host.trim() },
      })
      setOutput(r.output)
    } catch (e) {
      setErr(errorMessage(e))
    }
    setBusy(null)
  }
  return (
    <Card title={t('diag.tools')} subtitle={t('diag.toolsSub')}>
      <div className="gc-form">
        {err && <Alert tone="danger">{err}</Alert>}
        <div className="gc-form__row">
          <Input
            label={t('diag.host')}
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder="1.1.1.1"
          />
        </div>
        <div className="gc-form__actions" style={{ justifyContent: 'flex-start' }}>
          <Button onClick={() => run('ping')} disabled={!host.trim() || !!busy}>
            {busy === 'ping' ? t('diag.running') : t('diag.ping')}
          </Button>
          <Button onClick={() => run('traceroute')} disabled={!host.trim() || !!busy}>
            {busy === 'traceroute' ? t('diag.running') : t('diag.traceroute')}
          </Button>
        </div>
        {output && (
          <pre
            className="mono"
            style={{ whiteSpace: 'pre-wrap', margin: 0 }}
            aria-label={t('diag.output')}
          >
            {output}
          </pre>
        )}
      </div>
    </Card>
  )
}

function Capture() {
  const working = useWorkingConfig()
  const canCapture = useAuth().can('config:write')
  const ifaces = working.data ? dataInterfaces(working.data.config) : []
  const [iface, setIface] = useState('')
  const [host, setHost] = useState('')
  const [seconds, setSeconds] = useState('10')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const chosen = iface || ifaces[0] || ''
  const secs = Number(seconds)
  const valid = chosen !== '' && Number.isInteger(secs) && secs >= 1 && secs <= 60

  const capture = async () => {
    setBusy(true)
    setMsg(null)
    try {
      const res = await request('/api/v1/diagnostics/capture', {
        method: 'POST',
        body: { interface: chosen, host: host.trim() || undefined, seconds: secs },
      })
      const blob = await res.blob()
      saveBlob(blob, attachmentName(res, `capture-${chosen}.pcap`))
      setMsg({
        ok: true,
        text: t('diag.captured', { kb: Math.max(1, Math.round(blob.size / 1024)) }),
      })
    } catch (e) {
      setMsg({
        ok: false,
        text:
          e instanceof ApiError && e.code === 'diagnostics.busy' ? t('diag.busy') : errorMessage(e),
      })
    }
    setBusy(false)
  }

  return (
    <Card title={t('diag.capture')} subtitle={t('diag.captureSub')}>
      <div className="gc-form">
        {msg && <Alert tone={msg.ok ? 'success' : 'danger'}>{msg.text}</Alert>}
        {!canCapture && <Alert tone="info">{t('diag.captureRole')}</Alert>}
        <div className="gc-form__row">
          <Select
            label={t('routes.interface')}
            value={chosen}
            onChange={(e) => setIface(e.target.value)}
            options={ifaces.map((i) => ({ value: i, label: i }))}
            disabled={!canCapture}
          />
          <Input
            label={t('diag.captureHost')}
            value={host}
            onChange={(e) => setHost(e.target.value)}
            placeholder="10.1.0.25"
            disabled={!canCapture}
          />
          <Input
            label={t('diag.seconds')}
            inputMode="numeric"
            value={seconds}
            onChange={(e) => setSeconds(e.target.value.replace(/\D/g, ''))}
            disabled={!canCapture}
          />
        </div>
        <div className="gc-form__actions" style={{ justifyContent: 'flex-start' }}>
          <Button variant="primary" onClick={capture} disabled={!canCapture || busy || !valid}>
            {busy ? t('diag.capturing', { s: secs }) : t('diag.startCapture')}
          </Button>
        </div>
        <p className="gc-note">{t('diag.captureNote')}</p>
      </div>
    </Card>
  )
}
