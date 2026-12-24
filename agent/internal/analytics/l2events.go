package analytics

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
)

// L2Event is one L2 guard alert (FW-14, ADR-0103): ARP/ND spoofing, an address conflict or a
// loop.
type L2Event struct {
	TS        int64  `json:"ts"` // unix ms
	Kind      string `json:"kind" jsonschema:"enum=mac_changed,enum=flip_flop,enum=gateway_changed,enum=lease_conflict,enum=own_address,enum=broadcast_storm,enum=mac_flapping"`
	Severity  string `json:"severity" jsonschema:"enum=critical,enum=warning"`
	Interface string `json:"interface"`
	Addr      string `json:"addr"`
	MAC       string `json:"mac"`
	PrevMAC   string `json:"prev_mac" jsonschema:"description=The address's previous MAC; for lease_conflict the MAC the lease names"`
	Rate      uint64 `json:"rate" jsonschema:"description=Packets (broadcast_storm) or MAC moves (mac_flapping) per second; for own_address the ARP packets seen"`
	Text      string `json:"text"`
}

// qL2Events lists the window's L2 alerts, newest first, optionally of one address or severity.
const qL2Events = `SELECT toUnixTimestamp64Milli(l2_events.ts) AS ts, toString(kind) AS kind, toString(severity) AS severity,
  toString(interface) AS interface, addr, mac, prev_mac, rate, text
FROM l2_events
WHERE device_id = {device:String}
  AND l2_events.ts >= now() - toIntervalMinute({minutes:UInt32})
  AND toUnixTimestamp64Milli(l2_events.ts) < {before:Int64}
  AND ({addr:String} = '' OR addr = {addr:String})
  AND ({l2sev:String} = '' OR severity = {l2sev:String})
  AND ({text:String} = '' OR positionCaseInsensitive(mac, {text:String}) > 0 OR positionCaseInsensitive(prev_mac, {text:String}) > 0
       OR positionCaseInsensitive(text, {text:String}) > 0)
ORDER BY l2_events.ts DESC
LIMIT {limit:UInt16}`

// L2Events returns the L2 guard's alerts of the window: f.IP is the address, f.Text a MAC or
// text substring, severity critical, warning or "" (both).
func (c *Client) L2Events(ctx context.Context, f Filter, severity string) ([]L2Event, error) {
	if severity != "" && severity != "critical" && severity != "warning" {
		return nil, fmt.Errorf("%w: severity %q", ErrBadFilter, severity)
	}
	p, err := f.params()
	if err != nil {
		return nil, err
	}
	p["addr"], p["l2sev"] = "", severity
	if f.IP != "" {
		p["addr"] = netip.MustParseAddr(strings.TrimSpace(f.IP)).Unmap().String() // params validated it; as the guard writes it
	}
	out := []L2Event{}
	if err := c.query(ctx, qL2Events, p, &out); err != nil {
		return nil, err
	}
	return out, nil
}
