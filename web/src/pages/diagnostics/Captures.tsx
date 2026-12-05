import { useState } from 'react'
import { downloadCapture, useCaptures, useCaptureStatus } from '../../api/captures'
import type { CapturedSession, CaptureStatus } from '../../api/captures'
import { useAuth } from '../../auth/AuthProvider'
import { Alert, Badge, Button, Card, DataTable, Input } from '../../design/components'
import type { Column } from '../../design/components'
import { formatBytes, formatNumber, t } from '../../i18n'
import { formatDateTimeMs } from '../explore/common'
import { errorMessage } from '../system/util'

const PROTO: Record<number, string> = { 1: 'ICMP', 6: 'TCP', 17: 'UDP' }

/** Forensics › Captured sessions: what rules' capture profiles and IDS alerts captured (ADR-0060). */
export function CapturedSessions() {
  const can = useAuth().can('capture:read')
  const [addr, setAddr] = useState('')
  const addrOk = addr === '' || /^[0-9a-fA-F.:]+$/.test(addr)
  const list = useCaptures({ addr: addrOk ? addr : undefined, limit: 200 }, can)
  const status = useCaptureStatus(can)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  if (!can) {
    return (
      <Card title={t('capture.sessions')} subtitle={t('capture.sessionsSub')}>
        <Alert tone="info">{t('capture.role')}</Alert>
      </Card>
    )
  }
  const download = async (s: CapturedSession) => {
    setBusy(s.session_id)
    setMsg(null)
    try {
      const n = await downloadCapture(s.session_id)
      setMsg({ ok: true, text: t('diag.captured', { kb: Math.max(1, Math.round(n / 1024)) }) })
    } catch (e) {
      setMsg({ ok: false, text: errorMessage(e) })
    }
    setBusy(null)
  }
  const columns: Column<CapturedSession>[] = [
    {
      id: 'first',
      header: t('capture.started'),
      accessor: (s) => s.first,
      cell: (s) => <span className="mono">{formatDateTimeMs(Date.parse(s.first))}</span>,
      width: 170,
    },
    {
      id: 'flow',
      header: t('threats.flow'),
      accessor: (s) => `${s.src} ${s.dst}`,
      cell: (s) => (
        <span className="mono">
          {PROTO[s.proto] ?? s.proto} {s.src} → {s.dst}
        </span>
      ),
    },
    { id: 'packets', header: t('capture.packets'), accessor: (s) => s.packets, numeric: true },
    {
      id: 'bytes',
      header: t('capture.bytes'),
      accessor: (s) => s.bytes,
      cell: (s) => formatBytes(s.bytes),
      numeric: true,
    },
    {
      id: 'trigger',
      header: t('capture.trigger'),
      accessor: (s) => s.trigger,
      cell: (s) =>
        s.trigger === 'alert' ? (
          <Badge tone="danger">{t('capture.byAlert')}</Badge>
        ) : (
          <Badge tone="info">{t('capture.byRule')}</Badge>
        ),
    },
    { id: 'profile', header: t('capture.profile'), accessor: (s) => s.profile || '—' },
    {
      id: 'dl',
      header: t('table.action'),
      accessor: () => '',
      cell: (s) => (
        <Button
          size="sm"
          onClick={() => download(s)}
          disabled={busy !== null}
          aria-label={t('capture.downloadNamed', { id: s.session_id })}
        >
          {busy === s.session_id ? t('capture.downloading') : t('capture.download')}
        </Button>
      ),
    },
  ]
  return (
    <Card title={t('capture.sessions')} subtitle={t('capture.sessionsSub')}>
      <div className="gc-form">
        {status.data && <StatusLine st={status.data} />}
        {msg && <Alert tone={msg.ok ? 'success' : 'danger'}>{msg.text}</Alert>}
        {list.isError && <Alert tone="danger">{errorMessage(list.error)}</Alert>}
        <div className="gc-form__row">
          <Input
            label={t('threats.ip')}
            value={addr}
            onChange={(e) => setAddr(e.target.value.trim())}
            placeholder="10.20.10.5"
            error={addrOk ? undefined : t('capture.addrBad')}
          />
        </div>
      </div>
      <DataTable
        columns={columns}
        rows={list.data?.sessions ?? []}
        rowKey={(s) => s.session_id}
        caption={t('capture.sessions')}
        loading={list.isLoading}
        emptyMessage={t('capture.none')}
      />
      <p className="gc-note">{t('capture.sessionsNote')}</p>
    </Card>
  )
}

function StatusLine({ st }: { st: CaptureStatus }) {
  const w = st.writer
  if (!st.dataplane?.enabled) return <Alert tone="info">{t('capture.off')}</Alert>
  if (!w || st.writer_stale || !w.attached)
    return <Alert tone="warning">{t('capture.writerDown')}</Alert>
  const lost = (st.dataplane?.dropped ?? 0) + w.over_budget
  return (
    <>
      <p className="gc-note" style={{ margin: 0 }}>
        {t('capture.statusLine', {
          used: formatBytes(w.disk_bytes),
          limit: formatBytes(w.disk_limit),
          segments: formatNumber(w.segments),
          alerts: formatNumber(st.dataplane?.alerts ?? 0),
        })}
      </p>
      {lost > 0 && <Alert tone="warning">{t('capture.lost', { n: formatNumber(lost) })}</Alert>}
      {w.error && <Alert tone="warning">{w.error}</Alert>}
    </>
  )
}
