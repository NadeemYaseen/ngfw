import { useQuery } from '@tanstack/react-query'
import { Link, useParams, useSearchParams } from 'react-router'
import { analytics } from '../../api/endpoints'
import type { AnalyticsClientDetail } from '../../api/types'
import { TimeSeriesChart } from '../../design/charts'
import {
  Alert,
  Badge,
  Card,
  DataTable,
  PageHeader,
  SeverityBadge,
  StatTile,
  severityFromSuricata,
} from '../../design/components'
import type { Column } from '../../design/components'
import { formatBytes, formatNumber, t } from '../../i18n'
import { errorMessage } from '../system/util'
import {
  ClientBlock,
  ClientConnections,
  ClientLive,
  ClientMonthly,
  ClientSessions,
  ClientWindowSelect,
} from './ClientSections'
import { formatDateTimeMs } from './common'
import { ClientEmail } from './ClientEmail'
import { ClientFiles } from './ClientFiles'
import { DNSBlocks } from './DNSBlocks'
import { ClientWeb } from './ClientWeb'

type Dest = AnalyticsClientDetail['destinations'][number]
type App = AnalyticsClientDetail['apps'][number]
type Risk = AnalyticsClientDetail['risks'][number]
type AlertRow = AnalyticsClientDetail['alerts'][number]

/** One client address (TEL-07): identity, traffic over time, applications, destinations, risks, alerts. */
export function ClientDetail() {
  const { ip = '' } = useParams()
  const [params, setParams] = useSearchParams()
  const window = params.get('window') || '24h'
  const q = useQuery({
    queryKey: ['analytics', 'client', ip, window],
    queryFn: () => analytics.client(ip, window),
    retry: false,
  })
  const d = q.data
  const apps: Column<App>[] = [
    { id: 'app', header: t('table.app'), accessor: (a) => a.app },
    {
      id: 'bytes',
      header: t('table.bytes'),
      accessor: (a) => a.bytes,
      numeric: true,
      sortable: true,
      cell: (a) => formatBytes(a.bytes),
    },
    {
      id: 'flows',
      header: t('clientDetail.flows'),
      accessor: (a) => a.flows,
      numeric: true,
      cell: (a) => formatNumber(a.flows),
    },
  ]
  const dests: Column<Dest>[] = [
    {
      id: 'addr',
      header: t('table.destination'),
      accessor: (x) => x.addr,
      cell: (x) => <span className="mono">{x.addr}</span>,
    },
    { id: 'sni', header: 'SNI', accessor: (x) => x.sni },
    {
      id: 'country',
      header: t('clientDetail.country'),
      accessor: (x) => x.country,
      cell: (x) => (x.country ? <Badge>{x.country}</Badge> : null),
    },
    {
      id: 'asn',
      header: 'ASN',
      accessor: (x) => x.asn,
      cell: (x) => (x.asn ? <span className="mono">AS{x.asn}</span> : null),
    },
    {
      id: 'bytes',
      header: t('table.bytes'),
      accessor: (x) => x.bytes,
      numeric: true,
      sortable: true,
      cell: (x) => formatBytes(x.bytes),
    },
  ]
  const risks: Column<Risk>[] = [
    {
      id: 'risk',
      header: t('clientDetail.risks'),
      accessor: (r) => r.risk,
      cell: (r) => <Badge tone="warning">{r.risk}</Badge>,
    },
    { id: 'flows', header: t('clientDetail.flows'), accessor: (r) => r.flows, numeric: true },
  ]
  const alerts: Column<AlertRow>[] = [
    {
      id: 'ts',
      header: t('table.time'),
      accessor: (a) => a.ts,
      cell: (a) => formatDateTimeMs(a.ts),
    },
    {
      id: 'sev',
      header: t('table.severity'),
      accessor: (a) => a.severity,
      cell: (a) => <SeverityBadge severity={severityFromSuricata(a.severity)} />,
    },
    { id: 'sig', header: t('table.signature'), accessor: (a) => a.signature },
    {
      id: 'dst',
      header: t('table.destination'),
      accessor: (a) => a.dst,
      cell: (a) => <span className="mono">{`${a.dst}:${a.dst_port}`}</span>,
    },
  ]
  return (
    <>
      <PageHeader
        title={
          <span>
            {d?.identity?.hostname ? `${d.identity.hostname} ` : ''}
            <span className="mono">{ip}</span>
          </span>
        }
        subtitle={<Link to="/clients">{t('clientDetail.back')}</Link>}
        actions={
          <div className="gc-form__row" style={{ alignItems: 'end' }}>
            <ClientBlock ip={ip} />
            <ClientWindowSelect
              value={window}
              onChange={(v) => setParams({ window: v }, { replace: true })}
            />
          </div>
        }
      />
      {q.error && <Alert tone="danger">{errorMessage(q.error)}</Alert>}
      <div className="gc-grid gc-grid--2">
        <ClientLive ip={ip} />
        <ClientConnections ip={ip} />
      </div>
      <div className="gc-grid gc-grid--stats">
        <StatTile
          label={t('clientDetail.up')}
          value={d ? formatBytes(d.bytes_up) : '–'}
          loading={q.isLoading}
        />
        <StatTile
          label={t('clientDetail.down')}
          value={d ? formatBytes(d.bytes_down) : '–'}
          loading={q.isLoading}
        />
        <StatTile
          label={t('clientDetail.total')}
          value={d ? formatBytes(d.bytes_up + d.bytes_down) : '–'}
          meta={t(`dashboard.window.${window}` as 'dashboard.window.1h')}
          loading={q.isLoading}
        />
        <StatTile
          label={t('clientDetail.flows')}
          value={d ? formatNumber(d.flows) : '–'}
          loading={q.isLoading}
        />
      </div>
      <div className="gc-grid gc-grid--2">
        <Card title={t('clientDetail.traffic')}>
          <TimeSeriesChart
            ariaLabel={t('clientDetail.traffic')}
            loading={q.isLoading}
            valueFormatter={formatBytes}
            series={[
              {
                name: t('clientDetail.up'),
                points: (d?.timeline ?? []).map((p) => [p.ts, p.up]),
                area: true,
              },
              {
                name: t('clientDetail.down'),
                points: (d?.timeline ?? []).map((p) => [p.ts, p.down]),
                area: true,
              },
            ]}
          />
        </Card>
        <Card title={t('clientDetail.identity')}>
          {d?.device && <DeviceKind device={d.device} />}
          {d && !d.identity && !d.dhcp && (
            <p className="gc-empty">{t('clientDetail.noIdentity')}</p>
          )}
          {d?.identity && (
            <dl className="gc-kv">
              <dt>{t('clients.host')}</dt>
              <dd>{d.identity.hostname || '–'}</dd>
              <dt>MAC</dt>
              <dd className="mono">{d.identity.mac || '–'}</dd>
              <dt>{t('clientDetail.user')}</dt>
              <dd>{d.identity.user || '–'}</dd>
              <dt>{t('clientDetail.source')}</dt>
              <dd>{d.identity.user_source || '–'}</dd>
              <dt>{t('clientDetail.zone')}</dt>
              <dd>{d.identity.zone || '–'}</dd>
            </dl>
          )}
          {d?.dhcp && <DHCPIdentity dhcp={d.dhcp} showMAC={!d.identity?.mac} />}
          {d &&
            (d.ja4.length > 0 ||
              d.user_agents.length > 0 ||
              (d.identity?.dhcp_fingerprint && !d.dhcp)) && (
              <>
                <h3>{t('clientDetail.fingerprints')}</h3>
                <dl className="gc-kv">
                  {d.identity?.dhcp_fingerprint && !d.dhcp && (
                    <>
                      <dt>DHCP</dt>
                      <dd className="mono">{d.identity.dhcp_fingerprint}</dd>
                    </>
                  )}
                  {d.ja4.length > 0 && (
                    <>
                      <dt>JA4</dt>
                      <dd className="mono">{d.ja4.join(', ')}</dd>
                    </>
                  )}
                  {d.user_agents.length > 0 && (
                    <>
                      <dt>User-Agent</dt>
                      <dd>{d.user_agents.join(' · ')}</dd>
                    </>
                  )}
                </dl>
              </>
            )}
        </Card>
      </div>
      <div className="gc-grid gc-grid--2">
        <ClientSessions ip={ip} window={window} />
        <ClientMonthly months={d?.monthly ?? []} />
      </div>
      <ClientWeb ip={ip} window={window} />
      <ClientEmail ip={ip} window={window} />
      <ClientFiles ip={ip} window={window} />
      <DNSBlocks ip={ip} window={window} />
      {d?.detail_window && (
        <p className="gc-note">
          {t('clientDetail.detailWindow', {
            window: t(`dashboard.window.${d.detail_window}` as 'dashboard.window.1h'),
          })}
        </p>
      )}
      <div className="gc-grid gc-grid--2">
        <Card title={t('clientDetail.apps')} flush>
          <DataTable
            columns={apps}
            rows={d?.apps ?? []}
            rowKey={(a) => a.app}
            loading={q.isLoading}
            caption={t('clientDetail.apps')}
          />
        </Card>
        <Card title={t('clientDetail.destinations')} flush>
          <DataTable
            columns={dests}
            rows={d?.destinations ?? []}
            rowKey={(x) => x.addr}
            loading={q.isLoading}
            caption={t('clientDetail.destinations')}
          />
        </Card>
      </div>
      <div className="gc-grid gc-grid--2">
        <Card title={t('clientDetail.risks')} flush>
          <DataTable
            columns={risks}
            rows={d?.risks ?? []}
            rowKey={(r) => r.risk}
            loading={q.isLoading}
            caption={t('clientDetail.risks')}
            emptyMessage={t('clientDetail.noRisks')}
          />
        </Card>
        <Card title={t('clientDetail.alerts')} flush>
          <DataTable
            columns={alerts}
            rows={d?.alerts ?? []}
            rowKey={(a) => `${a.ts}-${a.sid}-${a.src_port}`}
            loading={q.isLoading}
            caption={t('clientDetail.alerts')}
            emptyMessage={t('clientDetail.noAlerts')}
          />
        </Card>
      </div>
      <p className="gc-note">{t('overview.attribution')}</p>
    </>
  )
}

type DHCP = NonNullable<AnalyticsClientDetail['dhcp']>

/** What the client's DHCP request said (ADR-0129). */
function DHCPIdentity({ dhcp: v, showMAC }: { dhcp: DHCP; showMAC: boolean }) {
  return (
    <>
      <h3>{t('clientDetail.dhcp')}</h3>
      <dl className="gc-kv">
        {showMAC && (
          <>
            <dt>MAC</dt>
            <dd className="mono">{v.mac}</dd>
          </>
        )}
        <dt>{t('clientDetail.dhcpHost')}</dt>
        <dd>{v.hostname || '–'}</dd>
        <dt>{t('clientDetail.dhcpVendor')}</dt>
        <dd className="mono">{v.vendor_class || '–'}</dd>
        <dt>{t('clientDetail.dhcpFingerprint')}</dt>
        <dd className="mono">{v.fingerprint || '–'}</dd>
        {v.addr && (
          <>
            <dt>{t('clientDetail.dhcpAddr')}</dt>
            <dd className="mono">{v.addr}</dd>
          </>
        )}
        <dt>{t('clientDetail.dhcpSeen')}</dt>
        <dd>
          {formatDateTimeMs(v.first_seen)} – {formatDateTimeMs(v.last_seen)}
        </dd>
      </dl>
    </>
  )
}

type Device = NonNullable<AnalyticsClientDetail['device']>

/** What the device is, as far as the evidence tells (ADR-0100). */
function DeviceKind({ device: v }: { device: Device }) {
  const kind = v.type ? t(`device.type.${v.type}` as 'device.type.phone') : ''
  const what = [kind, v.os, v.vendor].filter(Boolean).join(' · ')
  return (
    <dl className="gc-kv">
      <dt>{t('clientDetail.deviceType')}</dt>
      <dd title={v.evidence.join('\n')}>
        {what || t('device.unknown')}{' '}
        {v.confidence && (
          <Badge tone={v.confidence === 'high' ? 'success' : 'neutral'}>
            {t(`device.confidence.${v.confidence}` as 'device.confidence.high')}
          </Badge>
        )}{' '}
        {v.random_mac && <Badge>{t('device.randomMac')}</Badge>}
      </dd>
      {v.mac_vendor && (
        <>
          <dt>{t('device.macVendor')}</dt>
          <dd title={t('device.macVendorNote')}>{v.mac_vendor}</dd>
        </>
      )}
    </dl>
  )
}
