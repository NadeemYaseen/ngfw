import { useState } from 'react'
import { splitList } from '../../api/appconfig'
import type { DHCPRelay, Network } from '../../api/appconfig'
import type { Problem } from '../../api/types'
import { Alert, Button, Card, Checkbox, Textarea } from '../../design/components'
import { t } from '../../i18n'
import { ProblemList } from '../system/util'
import { problemsUnder, useCanEdit, useSave } from './shared'
import { v6 } from './vpnutil'

const IPV4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/

/** DHCP relay (UI-03): forwards client requests on the chosen interfaces to central servers. */
export function DhcpRelayCard({ net, problems }: { net: Network; problems: Problem[] }) {
  const relay = net.dhcp?.relay
  // Interfaces with an IPv4 or a global IPv6 address, outside management: the relay answers
  // from that address (DHCPv6: the global one, ADR-0133 addendum 2026-12-26).
  const candidates = [
    ...(net.interfaces ?? []),
    ...(net.vlans ?? []),
    ...(net.bonds ?? []),
    ...(net.bridges ?? []),
  ]
    .filter(
      (i) =>
        !i.management &&
        (i.addresses ?? []).some((a) => a.includes('.') || !a.toLowerCase().startsWith('fe80')),
    )
    .map((i) => i.name)
  // Remount whenever the stored relay changes so the form starts from the document.
  return (
    <RelayForm
      key={JSON.stringify(relay ?? null)}
      relay={relay}
      candidates={candidates}
      served={[...(net.dhcp?.server?.subnets ?? []), ...(net.dhcp?.server6?.subnets ?? [])].map(
        (s) => s.interface,
      )}
      served4={(net.dhcp?.server?.subnets ?? []).map((s) => s.interface)}
      served6={(net.dhcp?.server6?.subnets ?? []).map((s) => s.interface)}
      problems={problemsUnder(problems, '/network/dhcp/relay')}
    />
  )
}

function RelayForm({
  relay,
  candidates,
  served,
  served4,
  served6,
  problems,
}: {
  relay?: DHCPRelay
  candidates: string[]
  served: string[]
  served4: string[]
  served6: string[]
  problems: Problem[]
}) {
  const canEdit = useCanEdit()
  const [enabled, setEnabled] = useState(!!relay)
  const [ifaces, setIfaces] = useState<string[]>(relay?.interfaces ?? [])
  const [servers, setServers] = useState((relay?.servers ?? []).join('\n'))
  const [saved, setSaved] = useState(false)
  const { save, busy, error } = useSave(() => setSaved(true))
  const serverList = splitList(servers)
  const badServer = serverList.find((s) => !IPV4.test(s) && v6(s) === null)
  const has4 = serverList.some((s) => IPV4.test(s))
  const has6 = serverList.some((s) => v6(s) !== null)
  const both = ifaces.filter((i) => served.includes(i))

  const submit = () => {
    setSaved(false)
    if (!enabled) {
      if (relay) save([{ op: 'remove', path: '/network/dhcp/relay' }])
      return
    }
    const next: DHCPRelay = { interfaces: ifaces, servers: serverList }
    save([{ op: relay ? 'replace' : 'add', path: '/network/dhcp/relay', value: next }])
  }
  const toggle = (name: string, on: boolean) =>
    setIfaces((cur) => (on ? [...new Set([...cur, name])] : cur.filter((n) => n !== name)))
  const incomplete = enabled && (ifaces.length === 0 || serverList.length === 0)

  return (
    <Card title={t('dhcp.relay')} subtitle={t('dhcp.relaySubtitle')}>
      <div className="gc-form">
        {error && <Alert tone="danger">{error}</Alert>}
        {saved && !error && <Alert tone="success">{t('network.savedToCandidate')}</Alert>}
        <ProblemList problems={problems} />
        <Checkbox
          label={t('dhcp.relayEnable')}
          checked={enabled}
          onChange={(e) => setEnabled(e.target.checked)}
          disabled={!canEdit}
        />
        {enabled && (
          <>
            <fieldset className="gc-fieldset">
              <legend className="gc-field__label">{t('dhcp.relayInterfaces')}</legend>
              {candidates.map((name) => (
                <Checkbox
                  key={name}
                  label={name}
                  checked={ifaces.includes(name)}
                  onChange={(e) => toggle(name, e.target.checked)}
                  disabled={!canEdit}
                />
              ))}
              {candidates.length === 0 && <p className="gc-note">{t('dns.noInterfaces')}</p>}
            </fieldset>
            {both.length > 0 && (
              <Alert tone="warning">{t('dhcp.relayServed', { ifaces: both.join(', ') })}</Alert>
            )}
            {served4.length > 0 && has4 && (
              <Alert tone="warning">
                {t('dhcp.relayWithServer', { ifaces: [...new Set(served4)].join(', ') })}
              </Alert>
            )}
            {served6.length > 0 && has6 && (
              <Alert tone="warning">
                {t('dhcp.relayWithServer6', { ifaces: [...new Set(served6)].join(', ') })}
              </Alert>
            )}
            <Textarea
              label={t('dhcp.relayServers')}
              hint={t('dhcp.relayServersHint')}
              value={servers}
              onChange={(e) => setServers(e.target.value)}
              rows={2}
              disabled={!canEdit}
              error={badServer ? t('dhcp.relayBadServer', { value: badServer }) : undefined}
            />
            <p className="gc-note">{t('dhcp.relayNote')}</p>
            {has6 && <p className="gc-note">{t('dhcp.relayNote6')}</p>}
          </>
        )}
        {canEdit && (
          <div>
            <Button
              variant="primary"
              onClick={submit}
              disabled={busy || !!badServer || incomplete || (!enabled && !relay)}
            >
              {t('network.saveToCandidate')}
            </Button>
          </div>
        )}
      </div>
    </Card>
  )
}
