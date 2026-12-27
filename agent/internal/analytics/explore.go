package analytics

import (
	"context"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/gencore/ngfw/agent/internal/devclass"
)

// Filter narrows explorer queries. Every field is validated here and sent as a bound parameter;
// empty fields match everything.
type Filter struct {
	Window   string // one of Windows (default 24h)
	IP       string // matches source or destination (or the client for client queries)
	Port     uint16 // matches source or destination port
	App      string // exact application name
	Zone     string // in or out zone
	Verdict  string // allow | deny | reject | bypass
	Severity uint8  // alerts at least this severe (Suricata scale: 1 most severe)
	Text     string // substring of signature / SNI / host name (case-insensitive)
	User     string // exact user name stamped on the traffic (ADR-0055)
	Limit    int    // default 100, max 1000
	Before   int64  // unix ms cursor: rows strictly older than this
	Long     bool   // also accept LongWindows: one client's history (sessions, alerts, detail)
}

var (
	reFilterName = regexp.MustCompile(`^[A-Za-z0-9 ._:/()+-]{0,128}$`)
	verdicts     = map[string]bool{"": true, "allow": true, "deny": true, "reject": true, "bypass": true}
)

// params validates f and returns the bound parameters common to explorer queries.
func (f Filter) params() (map[string]string, error) {
	window := f.Window
	if window == "" {
		window = "24h"
	}
	minutes, ok := Windows[window]
	if !ok && f.Long {
		minutes, ok = LongWindows[window]
	}
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrBadWindow, window)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	ip := "::"
	hasIP := "0"
	if f.IP != "" {
		a, err := netip.ParseAddr(strings.TrimSpace(f.IP))
		if err != nil {
			return nil, fmt.Errorf("%w: ip %q", ErrBadFilter, f.IP)
		}
		ip = netip.AddrFrom16(a.As16()).String()
		hasIP = "1"
	}
	if !reFilterName.MatchString(f.App) || !reFilterName.MatchString(f.Zone) {
		return nil, fmt.Errorf("%w: app/zone contain unsupported characters", ErrBadFilter)
	}
	if !verdicts[f.Verdict] {
		return nil, fmt.Errorf("%w: verdict %q", ErrBadFilter, f.Verdict)
	}
	if f.Severity > 4 {
		return nil, fmt.Errorf("%w: severity must be 1-4", ErrBadFilter)
	}
	if len(f.Text) > 128 {
		return nil, fmt.Errorf("%w: text is too long", ErrBadFilter)
	}
	if len(f.User) > 128 || strings.ContainsFunc(f.User, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return nil, fmt.Errorf("%w: user is too long or has control characters", ErrBadFilter)
	}
	before := f.Before
	if before <= 0 {
		before = 1 << 62
	}
	sev := f.Severity
	if sev == 0 {
		sev = 255
	}
	return map[string]string{
		"minutes": strconv.Itoa(minutes), "limit": strconv.Itoa(limit), "ip": ip, "has_ip": hasIP,
		"port": strconv.Itoa(int(f.Port)), "app": f.App, "zone": f.Zone, "verdict": f.Verdict,
		"severity": strconv.Itoa(int(sev)), "text": strings.ToLower(f.Text), "before": strconv.FormatInt(before, 10),
		"user": f.User,
	}, nil
}

// ErrBadFilter is returned for invalid explorer filters.
var ErrBadFilter = fmt.Errorf("analytics: invalid filter")

// Session is one correlated session (TEL-06).
type Session struct {
	SessionID uint64 `json:"session_id,string"`
	Start     int64  `json:"start"` // unix ms
	End       int64  `json:"end"`
	Closed    uint8  `json:"closed"`
	// CloseReason says how a closed session ended: fin, rst, policy (application control) or
	// idle, as the data plane reported it (ADR-0101), or timeout when no end was reported.
	CloseReason string   `json:"close_reason"`
	InZone      string   `json:"in_zone"`
	OutZone     string   `json:"out_zone"`
	Proto       uint8    `json:"proto"`
	Src         string   `json:"src"`
	SrcPort     uint16   `json:"src_port"`
	Dst         string   `json:"dst"`
	DstPort     uint16   `json:"dst_port"`
	NATSrc      string   `json:"nat_src"`
	RuleName    string   `json:"rule_name"`
	Verdict     string   `json:"verdict"`
	App         string   `json:"app"`
	SNI         string   `json:"sni"`
	Risks       []string `json:"dpi_risks"`
	ClientHost  string   `json:"client_host"`
	ClientMAC   string   `json:"client_mac"`
	ClientUser  string   `json:"client_user"`
	BytesFwd    uint64   `json:"bytes_fwd"`
	BytesRev    uint64   `json:"bytes_rev"`
	AlertCount  uint32   `json:"ids_alert_count"`
	MaxSeverity uint8    `json:"ids_max_severity"`
	IPSAction   string   `json:"ips_action"`
	// CaptureRef is the first pcapng segment holding the session's packets (CAP-03); empty when
	// none was captured.
	CaptureRef string `json:"capture_ref"`
}

// AlertDetail is one IDS alert for the explorer.
type AlertDetail struct {
	Alert
	FlowID   uint64 `json:"flow_id,string"`
	SrcPort  uint16 `json:"src_port"`
	Proto    string `json:"proto"`
	AppProto string `json:"app_proto"`
	Ruleset  string `json:"ruleset"`
	Payload  string `json:"payload_printable"`
}

// ClientStat is one client address with traffic and identity.
type ClientStat struct {
	IP       string  `json:"ip"`
	Bytes    float64 `json:"bytes"`
	Flows    float64 `json:"flows"`
	Apps     uint32  `json:"apps"`
	TopApp   string  `json:"top_app"`
	LastSeen int64   `json:"last_seen"` // unix ms
	MAC      string  `json:"mac"`
	Hostname string  `json:"hostname"`
	User     string  `json:"user"`
	Zone     string  `json:"zone"`
	// DHCPHostname is the host name the client's DHCP request gave (ADR-0129), by its MAC or
	// address; it may differ from Hostname (the lease's or the neighbor table's).
	DHCPHostname string `json:"dhcp_hostname"`
	// DeviceType and OS are the device classification (ADR-0100, ADR-0129) from the host name,
	// MAC and DHCP fingerprint; the client page adds user agents and applications.
	DeviceType      string `json:"device_type"`
	OS              string `json:"os"`
	Vendor          string `json:"vendor" jsonschema:"description=The device's maker, where known (also from the MAC address block, ADR-0154)"`
	DHCPVendor      string `json:"dhcp_vendor"`
	DHCPFingerprint string `json:"dhcp_fingerprint"`
}

const qSessions = `SELECT toString(session_id) AS session_id, toUnixTimestamp64Milli(start_ts) AS start, toUnixTimestamp64Milli(end_ts) AS end, closed,
  close_reason, in_zone, out_zone, proto, IPv6NumToString(src_addr) AS src, src_port, IPv6NumToString(dst_addr) AS dst, dst_port,
  IPv6NumToString(nat_src_addr) AS nat_src, rule_name, toString(verdict) AS verdict, app, sni, dpi_risks,
  client_host, client_mac, client_user, bytes_fwd, bytes_rev, ids_alert_count, ids_max_severity, ips_action, capture_ref
FROM sessions FINAL
WHERE device_id = {device:String}
  AND start_ts >= now() - toIntervalMinute({minutes:UInt32})
  AND toUnixTimestamp64Milli(start_ts) < {before:Int64}
  AND ({has_ip:UInt8} = 0 OR src_addr = toIPv6({ip:String}) OR dst_addr = toIPv6({ip:String}))
  AND ({port:UInt16} = 0 OR src_port = {port:UInt16} OR dst_port = {port:UInt16})
  AND ({app:String} = '' OR app = {app:String})
  AND ({zone:String} = '' OR in_zone = {zone:String} OR out_zone = {zone:String})
  AND ({verdict:String} = '' OR toString(verdict) = {verdict:String})
  AND ({user:String} = '' OR client_user = {user:String})
  AND ({text:String} = '' OR positionCaseInsensitive(sni, {text:String}) > 0 OR positionCaseInsensitive(client_host, {text:String}) > 0
       OR positionCaseInsensitive(client_user, {text:String}) > 0)
ORDER BY start_ts DESC
LIMIT {limit:UInt16}`

const qAlertExplorer = `SELECT toUnixTimestamp64Milli(ts) AS ts, severity, signature, category,
  IPv6NumToString(src_addr) AS src, src_port, IPv6NumToString(dst_addr) AS dst, dst_port, toString(action) AS action, sid,
  toString(flow_id) AS flow_id, proto, app_proto, ruleset, payload_printable
FROM ids_alerts
WHERE device_id = {device:String}
  AND ids_alerts.ts >= now() - toIntervalMinute({minutes:UInt32})
  AND toUnixTimestamp64Milli(ids_alerts.ts) < {before:Int64}
  AND severity <= {severity:UInt8}
  AND ({has_ip:UInt8} = 0 OR src_addr = toIPv6({ip:String}) OR dst_addr = toIPv6({ip:String}))
  AND ({port:UInt16} = 0 OR src_port = {port:UInt16} OR dst_port = {port:UInt16})
  AND ({text:String} = '' OR positionCaseInsensitive(signature, {text:String}) > 0 OR positionCaseInsensitive(category, {text:String}) > 0)
ORDER BY ids_alerts.ts DESC
LIMIT {limit:UInt16}`

const qClients = `SELECT IPv6NumToString(c.src_addr) AS ip, toFloat64(c.total_bytes) AS bytes, toFloat64(c.total_flows) AS flows, c.apps, c.top_app,
  toUnixTimestamp(c.last_ts) * 1000 AS last_seen, if(i.mac != '', i.mac, da.mac) AS mac, i.hostname, if(u.usr != '', u.usr, i.usr) AS user, i.zone,
  if(dm.mac != '', dm.h, da.h) AS dhcp_hostname, if(dm.mac != '', dm.v, da.v) AS dhcp_vendor, if(dm.mac != '', dm.fp, da.fp) AS dhcp_fingerprint
FROM (
  SELECT src_addr, sum(bytes) AS total_bytes, sum(flows) AS total_flows, toUInt32(uniqExactIf(app, app != '')) AS apps,
         argMaxIf(app, bytes, app != '') AS top_app, max(ts) AS last_ts
  FROM client_stats_1m
  WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
    AND ({has_ip:UInt8} = 0 OR src_addr = toIPv6({ip:String}))
  GROUP BY src_addr
) AS c
LEFT JOIN (
  SELECT ip, argMax(mac, updated_at) AS mac, argMax(hostname, updated_at) AS hostname,
         argMax(user, updated_at) AS usr, argMax(zone, updated_at) AS zone
  FROM client_identity WHERE device_id = {device:String} GROUP BY ip
) AS i ON i.ip = c.src_addr
LEFT JOIN (
  -- The user stamped on the window's traffic (ADR-0055) wins over the identity table's.
  SELECT client_addr, argMax(user, ts) AS usr
  FROM user_stats_1m
  WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
  GROUP BY client_addr
) AS u ON u.client_addr = c.src_addr
LEFT JOIN (
  -- The DHCP identity (ADR-0129): by the identity's MAC, else by the address DHCP last gave.
  SELECT mac, argMaxMerge(hostname) AS h, argMaxMerge(vendor_class) AS v, argMaxMerge(fingerprint) AS fp
  FROM dhcp_devices WHERE device_id = {device:String} GROUP BY mac
) AS dm ON dm.mac = i.mac
LEFT JOIN (
  -- A MAC per address: the one seen last.
  SELECT a, argMax(mac, l) AS mac, argMax(h, l) AS h, argMax(v, l) AS v, argMax(fp, l) AS fp
  FROM (SELECT mac, max(last_seen) AS l, argMaxMerge(addr) AS a, argMaxMerge(hostname) AS h, argMaxMerge(vendor_class) AS v,
               argMaxMerge(fingerprint) AS fp
        FROM dhcp_devices WHERE device_id = {device:String} GROUP BY mac)
  WHERE a != toIPv6('::')
  GROUP BY a
) AS da ON da.a = c.src_addr
WHERE ({text:String} = '' OR positionCaseInsensitive(i.hostname, {text:String}) > 0 OR positionCaseInsensitive(mac, {text:String}) > 0
       OR positionCaseInsensitive(user, {text:String}) > 0 OR positionCaseInsensitive(dhcp_hostname, {text:String}) > 0)
  AND ({user:String} = '' OR user = {user:String})
ORDER BY c.total_bytes DESC
LIMIT {limit:UInt16}`

// UserStat is one user's traffic in a window (ADR-0055).
type UserStat struct {
	User      string   `json:"user"`
	Bytes     float64  `json:"bytes"`
	Flows     float64  `json:"flows"`
	Addresses []string `json:"addresses" jsonschema:"description=Client addresses the user's traffic came from (at most 10)"`
	TopApp    string   `json:"top_app"`
	LastSeen  int64    `json:"last_seen"` // unix ms
}

const qUsers = `SELECT user, toFloat64(sum(b)) AS bytes, toFloat64(sum(f)) AS flows,
  arraySlice(arraySort(groupUniqArrayArray(addrs)), 1, 10) AS addresses,
  argMaxIf(app, b, app != '') AS top_app, toUnixTimestamp(max(last)) * 1000 AS last_seen
FROM (
  SELECT user, app, sum(bytes) AS b, sum(flows) AS f, max(ts) AS last,
         groupUniqArray(16)(IPv6NumToString(client_addr)) AS addrs
  FROM user_stats_1m
  WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
    AND ({user:String} = '' OR user = {user:String})
    AND ({text:String} = '' OR positionCaseInsensitive(user, {text:String}) > 0)
  GROUP BY user, app
)
GROUP BY user
ORDER BY bytes DESC
LIMIT {limit:UInt16}`

// Users lists the users seen in the window's traffic by volume.
func (c *Client) Users(ctx context.Context, f Filter) ([]UserStat, error) {
	p, err := f.params()
	if err != nil {
		return nil, err
	}
	out := []UserStat{}
	if err := c.query(ctx, qUsers, p, &out); err != nil {
		return nil, err
	}
	for i := range out {
		for k, a := range out[i].Addresses {
			out[i].Addresses[k] = unmap(a)
		}
		if out[i].Addresses == nil {
			out[i].Addresses = []string{}
		}
	}
	return out, nil
}

// Sessions lists correlated sessions, newest first.
func (c *Client) Sessions(ctx context.Context, f Filter) ([]Session, error) {
	p, err := f.params()
	if err != nil {
		return nil, err
	}
	out := []Session{}
	if err := c.query(ctx, qSessions, p, &out); err != nil {
		return nil, err
	}
	for i := range out {
		s := &out[i]
		s.Src, s.Dst, s.NATSrc = unmap(s.Src), unmap(s.Dst), unmapOrEmpty(s.NATSrc)
		if s.Risks == nil {
			s.Risks = []string{}
		}
	}
	return out, nil
}

// Alerts lists IDS alerts, newest first.
func (c *Client) Alerts(ctx context.Context, f Filter) ([]AlertDetail, error) {
	p, err := f.params()
	if err != nil {
		return nil, err
	}
	out := []AlertDetail{}
	if err := c.query(ctx, qAlertExplorer, p, &out); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].Src, out[i].Dst = unmap(out[i].Src), unmap(out[i].Dst)
	}
	return out, nil
}

// Clients lists client addresses by traffic with their latest identity.
func (c *Client) Clients(ctx context.Context, f Filter) ([]ClientStat, error) {
	p, err := f.params()
	if err != nil {
		return nil, err
	}
	out := []ClientStat{}
	if err := c.query(ctx, qClients, p, &out); err != nil {
		return nil, err
	}
	for i := range out {
		s := &out[i]
		s.IP = unmap(s.IP)
		host := s.Hostname
		if host == "" {
			host = s.DHCPHostname
		}
		r := devclass.Classify(devclass.Evidence{Hostname: host, MAC: s.MAC, DHCPVendor: s.DHCPVendor, DHCPParams: s.DHCPFingerprint})
		s.DeviceType, s.OS, s.Vendor = r.Type, r.OS, r.Vendor
	}
	return out, nil
}

func unmapOrEmpty(s string) string {
	if s == "::" {
		return ""
	}
	return unmap(s)
}
