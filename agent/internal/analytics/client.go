package analytics

import (
	"context"
	"fmt"
	"strconv"

	"github.com/gencore/ngfw/agent/internal/devclass"
)

// ClientIdentity is the latest identity record of an address.
type ClientIdentity struct {
	MAC             string `json:"mac"`
	Hostname        string `json:"hostname"`
	User            string `json:"user"`
	UserSource      string `json:"user_source"`
	VLAN            uint16 `json:"vlan"`
	Zone            string `json:"zone"`
	DHCPFingerprint string `json:"dhcp_fingerprint"`
	DeviceType      string `json:"device_type"`
	Vendor          string `json:"vendor"`
	UpdatedAt       int64  `json:"updated_at"` // unix ms
}

// ClientPoint is one timeline bucket.
type ClientPoint struct {
	TS   int64   `json:"ts"` // unix ms, bucket start
	Up   float64 `json:"up"` // bytes from the client
	Down float64 `json:"down"`
}

// ClientApp is traffic per application.
type ClientApp struct {
	App   string  `json:"app"`
	Bytes float64 `json:"bytes"`
	Flows float64 `json:"flows"`
}

// ClientDestination is traffic per remote end.
type ClientDestination struct {
	Addr    string  `json:"addr"`
	SNI     string  `json:"sni"`
	Country string  `json:"country"`
	ASN     uint32  `json:"asn"`
	Bytes   float64 `json:"bytes"`
	Flows   float64 `json:"flows"`
}

// ClientRisk counts flows per DPI risk.
type ClientRisk struct {
	Risk  string  `json:"risk"`
	Flows float64 `json:"flows"`
}

// ClientDetail is everything known about one client address (TEL-07).
type ClientDetail struct {
	IP           string              `json:"ip"`
	Window       string              `json:"window"`
	Identity     *ClientIdentity     `json:"identity"`
	BytesUp      float64             `json:"bytes_up"`
	BytesDown    float64             `json:"bytes_down"`
	Flows        float64             `json:"flows"`
	Timeline     []ClientPoint       `json:"timeline"`
	Apps         []ClientApp         `json:"apps"`
	Destinations []ClientDestination `json:"destinations"`
	Risks        []ClientRisk        `json:"risks"`
	JA4          []string            `json:"ja4" jsonschema:"description=TLS client fingerprints seen from this address"`
	UserAgents   []string            `json:"user_agents"`
	Alerts       []AlertDetail       `json:"alerts"`
	// Monthly is the client's upload and download per calendar month (UTC), last 24 months.
	Monthly []ClientPoint `json:"monthly"`
	// Device is the device type, operating system and maker inferred from the host name, MAC,
	// user agents and applications (ADR-0100); classified on each request, so better rules
	// apply to past data.
	Device devclass.Result `json:"device"`
	// DHCP is the client's DHCP identity (ADR-0129): by its MAC, else by the address DHCP last
	// gave; null when gdpi saw no DHCP message of it.
	DHCP *DHCPDevice `json:"dhcp"`
	// DetailWindow is the period destinations, risks and fingerprints cover when shorter than
	// Window (flows are kept 30 days); empty when they cover Window.
	DetailWindow string `json:"detail_window,omitempty"`
}

// The client is the source of its forward flows and the destination of reverse flows
// (the same attribution as client_stats_1m, migration 003).
const clientFlowWhere = `device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
  AND ((direction = 'fwd' AND src_addr = toIPv6({ip:String})) OR (direction = 'rev' AND dst_addr = toIPv6({ip:String})))`

const qClientIdentity = `SELECT mac, hostname, user, user_source, vlan, zone, dhcp_fingerprint, device_type, vendor,
  toUnixTimestamp64Milli(updated_at) AS updated_at
FROM client_identity FINAL WHERE device_id = {device:String} AND ip = toIPv6({ip:String}) LIMIT 1`

const qClientTotals = `SELECT toFloat64(sumIf(bytes, direction = 'fwd')) AS up, toFloat64(sumIf(bytes, direction = 'rev')) AS down,
  toFloat64(count()) AS flows FROM flows WHERE ` + clientFlowWhere

const qClientTimeline = `SELECT toUnixTimestamp(toStartOfInterval(ts, toIntervalSecond({bucket:UInt32}))) * 1000 AS ts,
  toFloat64(sumIf(bytes, direction = 'fwd')) AS up, toFloat64(sumIf(bytes, direction = 'rev')) AS down
FROM flows WHERE ` + clientFlowWhere + ` GROUP BY ts ORDER BY ts`

const qClientApps = `SELECT app, toFloat64(sum(bytes)) AS bytes, toFloat64(count()) AS flows
FROM flows WHERE ` + clientFlowWhere + ` AND app != '' GROUP BY app ORDER BY bytes DESC LIMIT 10`

const qClientDestinations = `SELECT IPv6NumToString(if(direction = 'fwd', dst_addr, src_addr)) AS addr, anyIf(sni, sni != '') AS sni,
  replaceAll(toString(any(if(direction = 'fwd', dst_country, src_country))), '\0', '') AS country, any(if(direction = 'fwd', dst_asn, src_asn)) AS asn,
  toFloat64(sum(bytes)) AS bytes, toFloat64(count()) AS flows
FROM flows WHERE ` + clientFlowWhere + ` GROUP BY addr ORDER BY bytes DESC LIMIT 10`

const qClientRisks = `SELECT risk, toFloat64(count()) AS flows
FROM flows ARRAY JOIN dpi_risks AS risk WHERE ` + clientFlowWhere + ` AND risk NOT IN ('', 'NONE')
GROUP BY risk ORDER BY flows DESC LIMIT 20`

const qClientJA4 = `SELECT groupUniqArray(10)(ja4) AS v FROM flows WHERE ` + clientFlowWhere + ` AND ja4 != ''`

const qClientUA = `SELECT groupUniqArray(10)(user_agent) AS v FROM http_events
WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32}) AND src_addr = toIPv6({ip:String}) AND user_agent != ''`

// The long-period queries read client_traffic_1h (migration 006).
const clientHourWhere = `device_id = {device:String} AND client_addr = toIPv6({ip:String})
  AND client_traffic_1h.ts >= now() - toIntervalMinute({minutes:UInt32})`

const qClientTotalsLong = `SELECT toFloat64(sum(bytes_up)) AS up, toFloat64(sum(bytes_down)) AS down,
  toFloat64(sum(flows)) AS flows FROM client_traffic_1h WHERE ` + clientHourWhere

const qClientTimelineLong = `SELECT toUnixTimestamp(toStartOfDay(client_traffic_1h.ts)) * 1000 AS ts,
  toFloat64(sum(bytes_up)) AS up, toFloat64(sum(bytes_down)) AS down
FROM client_traffic_1h WHERE ` + clientHourWhere + ` GROUP BY ts ORDER BY ts`

const qClientAppsLong = `SELECT app, toFloat64(sum(bytes_up) + sum(bytes_down)) AS bytes, toFloat64(sum(flows)) AS flows
FROM client_traffic_1h WHERE ` + clientHourWhere + ` AND app != '' GROUP BY app ORDER BY bytes DESC LIMIT 10`

const qClientMonthly = `SELECT toUnixTimestamp(toDateTime(toStartOfMonth(client_traffic_1h.ts))) * 1000 AS ts,
  toFloat64(sum(bytes_up)) AS up, toFloat64(sum(bytes_down)) AS down
FROM client_traffic_1h WHERE device_id = {device:String} AND client_addr = toIPv6({ip:String})
  AND client_traffic_1h.ts >= toStartOfMonth(now()) - INTERVAL 23 MONTH GROUP BY ts ORDER BY ts`

// ClientDetail gathers identity, traffic, applications, destinations, risks, fingerprints and
// recent alerts for one client address.
func (c *Client) ClientDetail(ctx context.Context, ip, window string) (*ClientDetail, error) {
	if ip == "" {
		return nil, fmt.Errorf("%w: ip is required", ErrBadFilter)
	}
	f := Filter{IP: ip, Window: window, Limit: 20, Long: true}
	p, err := f.params()
	if err != nil {
		return nil, err
	}
	minutes, _ := strconv.Atoi(p["minutes"])
	p["bucket"] = strconv.Itoa(max(60, minutes*60/60)) // about 60 points per window
	_, long := LongWindows[window]
	d := &ClientDetail{IP: unmap(p["ip"]), Window: window, Timeline: []ClientPoint{}, Apps: []ClientApp{}, Destinations: []ClientDestination{}, Risks: []ClientRisk{}, JA4: []string{}, UserAgents: []string{}, Monthly: []ClientPoint{}}
	// Flow-based details over a long period: what the flows still hold.
	fp := p
	if long {
		fp = make(map[string]string, len(p))
		for k, v := range p {
			fp[k] = v
		}
		fp["minutes"] = strconv.Itoa(min(minutes, flowDays*1440))
		if minutes > flowDays*1440 {
			d.DetailWindow = "30d"
		}
	}
	totalsQ, timelineQ, appsQ := qClientTotals, qClientTimeline, qClientApps
	if long {
		totalsQ, timelineQ, appsQ = qClientTotalsLong, qClientTimelineLong, qClientAppsLong
	}
	if d.Window == "" {
		d.Window = "24h"
	}
	var ids []ClientIdentity
	if err := c.query(ctx, qClientIdentity, p, &ids); err != nil {
		return nil, err
	}
	if len(ids) > 0 {
		d.Identity = &ids[0]
	}
	var totals []struct{ Up, Down, Flows float64 }
	if err := c.query(ctx, totalsQ, p, &totals); err != nil {
		return nil, err
	}
	if len(totals) > 0 {
		d.BytesUp, d.BytesDown, d.Flows = totals[0].Up, totals[0].Down, totals[0].Flows
	}
	for _, q := range []struct {
		sql string
		dst any
		p   map[string]string
	}{{timelineQ, &d.Timeline, p}, {appsQ, &d.Apps, p}, {qClientDestinations, &d.Destinations, fp}, {qClientRisks, &d.Risks, fp}, {qClientMonthly, &d.Monthly, p}} {
		if err := c.query(ctx, q.sql, q.p, q.dst); err != nil {
			return nil, err
		}
	}
	for i := range d.Destinations {
		d.Destinations[i].Addr = unmap(d.Destinations[i].Addr)
	}
	var arr []struct{ V []string }
	if err := c.query(ctx, qClientJA4, fp, &arr); err != nil {
		return nil, err
	}
	if len(arr) > 0 && arr[0].V != nil {
		d.JA4 = arr[0].V
	}
	arr = nil
	if err := c.query(ctx, qClientUA, fp, &arr); err != nil {
		return nil, err
	}
	if len(arr) > 0 && arr[0].V != nil {
		d.UserAgents = arr[0].V
	}
	if d.Alerts, err = c.Alerts(ctx, f); err != nil {
		return nil, err
	}
	dp := map[string]string{"ip": p["ip"], "mac": ""}
	if d.Identity != nil {
		dp["mac"] = d.Identity.MAC
	}
	var dhcp []DHCPDevice
	if err := c.query(ctx, qClientDHCP, dp, &dhcp); err != nil {
		return nil, err
	}
	ev := devclass.Evidence{UserAgents: d.UserAgents}
	if len(dhcp) > 0 {
		dhcp[0].finish()
		d.DHCP = &dhcp[0]
		ev.Hostname, ev.MAC, ev.DHCPVendor, ev.DHCPParams = d.DHCP.Hostname, d.DHCP.MAC, d.DHCP.VendorClass, d.DHCP.Fingerprint
		if d.Identity != nil && d.Identity.DHCPFingerprint == "" {
			d.Identity.DHCPFingerprint = d.DHCP.Fingerprint
		}
	}
	if d.Identity != nil {
		if d.Identity.Hostname != "" {
			ev.Hostname = d.Identity.Hostname
		}
		if d.Identity.MAC != "" {
			ev.MAC = d.Identity.MAC
		}
	}
	for _, a := range d.Apps {
		ev.Apps = append(ev.Apps, a.App)
	}
	d.Device = devclass.Classify(ev)
	return d, nil
}
