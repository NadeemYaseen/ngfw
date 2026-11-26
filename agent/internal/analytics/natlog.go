package analytics

import (
	"context"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// NATFilter selects NAT translations that were active at some point in [From, To] (ADR-0039).
// The typical request is "public address X, port Y at time T": From = T - a few minutes,
// To = T + a few minutes, Public = X, PublicPort = Y.
type NATFilter struct {
	From, To   int64  // unix ms; default the last 24 hours
	Public     string // translated (public) address
	PublicPort uint16
	Inside     string // inside (client) address
	Port       uint16 // inside (client) port
	Limit      int    // default 100, max 1000
}

// NATTranslation is one NAT session: the inside endpoint, the public endpoint it was translated
// to, when the translation was created and removed, and what the session did.
type NATTranslation struct {
	Start      int64  `json:"start"` // unix ms (NAT session create)
	End        int64  `json:"end"`   // unix ms (NAT session delete); 0 while still open or not yet logged
	Proto      uint8  `json:"proto"`
	Inside     string `json:"inside"`
	InsidePort uint16 `json:"inside_port"`
	Public     string `json:"public"`
	PublicPort uint16 `json:"public_port"`
	Dst        string `json:"dst"` // from the matching session; empty when it is not known
	DstPort    uint16 `json:"dst_port"`
	// LastPacket is the last packet of the matching session (unix ms; 0 when unknown). VPP
	// removes a closed translation lazily, so End can be much later than the connection's end.
	LastPacket int64  `json:"last_packet"`
	SNI        string `json:"sni"`
	App        string `json:"app"`
	ClientHost string `json:"client_host"`
	ClientMAC  string `json:"client_mac"`
	ClientUser string `json:"client_user"`
}

// maxNATRange caps one search; translations older than the lookback before From are not found
// (no NAT session lives that long: the nat44-ed TCP established timeout is 2 h 4 min).
const (
	maxNATRange    = 31 * 24 * time.Hour
	natLookbackMin = 24 * 60
)

func (f NATFilter) params(now time.Time) (map[string]string, error) {
	to, from := f.To, f.From
	if to <= 0 {
		to = now.UnixMilli()
	}
	if from <= 0 {
		from = to - (24 * time.Hour).Milliseconds()
	}
	if from > to {
		return nil, fmt.Errorf("%w: from is after to", ErrBadFilter)
	}
	if time.Duration(to-from)*time.Millisecond > maxNATRange {
		return nil, fmt.Errorf("%w: the time range is longer than 31 days", ErrBadFilter)
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 100
	}
	limit = min(limit, 1000)
	p := map[string]string{
		"from_ms": strconv.FormatInt(from, 10), "to_ms": strconv.FormatInt(to, 10), "lookback": strconv.Itoa(natLookbackMin),
		"limit": strconv.Itoa(limit), "pub_port": strconv.Itoa(int(f.PublicPort)), "in_port": strconv.Itoa(int(f.Port)),
	}
	for _, a := range []struct{ val, key string }{{f.Public, "pub"}, {f.Inside, "in"}} {
		p[a.key], p["has_"+a.key] = "::", "0"
		if v := strings.TrimSpace(a.val); v != "" {
			addr, err := netip.ParseAddr(v)
			if err != nil {
				return nil, fmt.Errorf("%w: address %q", ErrBadFilter, a.val)
			}
			p[a.key], p["has_"+a.key] = netip.AddrFrom16(addr.As16()).String(), "1"
		}
	}
	return p, nil
}

// qNATLog pairs each create event with the next delete of the same translation (ASOF join),
// keeps those active in the range, and adds the destination and identity from the session that
// the same inside endpoint started at that moment.
const qNATLog = `
WITH
  fromUnixTimestamp64Milli({from_ms:Int64}) AS t_from,
  fromUnixTimestamp64Milli({to_ms:Int64}) AS t_to
SELECT
  toUnixTimestamp64Milli(c.ts) AS start,
  if(d.ts = toDateTime64(0, 3, 'UTC'), 0, toUnixTimestamp64Milli(d.ts)) AS end,
  c.proto AS proto, IPv6NumToString(c.src_addr) AS inside, c.src_port AS inside_port,
  IPv6NumToString(c.nat_src_addr) AS public, c.nat_src_port AS public_port,
  if(s.s_dst = toIPv6('::'), '', IPv6NumToString(s.s_dst)) AS dst, s.s_dport AS dst_port,
  if(s.s_end = toDateTime64(0, 3, 'UTC'), 0, toUnixTimestamp64Milli(s.s_end)) AS last_packet,
  s.s_sni AS sni, s.s_app AS app, s.s_host AS client_host, s.s_mac AS client_mac, s.s_user AS client_user
FROM
(
  SELECT ts, proto, src_addr, src_port, nat_src_addr, nat_src_port, ts - toIntervalSecond(2) AS ts_lo
  FROM nat_events
  WHERE device_id = {device:String} AND event = 'create'
    AND ts >= t_from - toIntervalMinute({lookback:UInt32}) AND ts <= t_to
    AND ({has_pub:UInt8} = 0 OR nat_src_addr = toIPv6({pub:String}))
    AND ({pub_port:UInt16} = 0 OR nat_src_port = {pub_port:UInt16})
    AND ({has_in:UInt8} = 0 OR src_addr = toIPv6({in:String}))
    AND ({in_port:UInt16} = 0 OR src_port = {in_port:UInt16})
) AS c
ASOF LEFT JOIN
(
  SELECT ts, proto, src_addr, src_port, nat_src_addr, nat_src_port
  FROM nat_events
  WHERE device_id = {device:String} AND event = 'delete'
    AND ts >= t_from - toIntervalMinute({lookback:UInt32})
    AND ({has_pub:UInt8} = 0 OR nat_src_addr = toIPv6({pub:String}))
    AND ({has_in:UInt8} = 0 OR src_addr = toIPv6({in:String}))
) AS d
ON c.proto = d.proto AND c.src_addr = d.src_addr AND c.src_port = d.src_port
  AND c.nat_src_addr = d.nat_src_addr AND c.nat_src_port = d.nat_src_port AND d.ts >= c.ts
ASOF LEFT JOIN
(
  SELECT start_ts, end_ts AS s_end, proto, src_addr, src_port, dst_addr AS s_dst, dst_port AS s_dport, sni AS s_sni, app AS s_app,
         client_host AS s_host, client_mac AS s_mac, client_user AS s_user
  FROM sessions FINAL
  WHERE device_id = {device:String}
    AND start_ts >= t_from - toIntervalMinute({lookback:UInt32}) AND start_ts <= t_to + toIntervalMinute(1)
    AND ({has_in:UInt8} = 0 OR src_addr = toIPv6({in:String}))
) AS s
ON c.proto = s.proto AND c.src_addr = s.src_addr AND c.src_port = s.src_port AND s.start_ts >= c.ts_lo
WHERE d.ts = toDateTime64(0, 3, 'UTC') OR d.ts >= t_from
ORDER BY start DESC
LIMIT {limit:UInt16}
SETTINGS join_use_nulls = 0`

// NATLog lists the NAT translations active in the filter's range, newest first.
func (c *Client) NATLog(ctx context.Context, f NATFilter) ([]NATTranslation, error) {
	p, err := f.params(time.Now())
	if err != nil {
		return nil, err
	}
	out := []NATTranslation{}
	if err := c.query(ctx, qNATLog, p, &out); err != nil {
		return nil, err
	}
	for i := range out {
		t := &out[i]
		t.Inside, t.Public, t.Dst = unmap(t.Inside), unmap(t.Public), unmapOrEmpty(t.Dst)
	}
	return out, nil
}
