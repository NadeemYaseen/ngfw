package analytics

import (
	"context"
	"strconv"
)

// FlowRecord is one flow record as the collector stored it (UI-06): one direction of a
// connection over one export interval, the raw material sessions are built from.
type FlowRecord struct {
	TS          int64    `json:"ts"` // unix ms, export time
	FlowStart   int64    `json:"flow_start"`
	FlowEnd     int64    `json:"flow_end"`
	SessionID   uint64   `json:"session_id,string"`
	Direction   string   `json:"direction" jsonschema:"enum=fwd,enum=rev"`
	InIf        string   `json:"in_if"`
	OutIf       string   `json:"out_if"`
	InZone      string   `json:"in_zone"`
	OutZone     string   `json:"out_zone"`
	Proto       uint8    `json:"proto"`
	Src         string   `json:"src"`
	SrcPort     uint16   `json:"src_port"`
	Dst         string   `json:"dst"`
	DstPort     uint16   `json:"dst_port"`
	NATSrc      string   `json:"nat_src"`
	NATSrcPort  uint16   `json:"nat_src_port"`
	TCPFlags    uint8    `json:"tcp_flags"`
	Packets     uint64   `json:"packets"`
	Bytes       uint64   `json:"bytes"`
	RuleID      string   `json:"rule_id"`
	RuleName    string   `json:"rule_name" jsonschema:"description=Name of the rule in the running policy; empty when it no longer exists"`
	Verdict     string   `json:"verdict"`
	App         string   `json:"app"`
	AppCategory string   `json:"app_category"`
	SNI         string   `json:"sni"`
	JA4         string   `json:"ja4"`
	Risks       []string `json:"dpi_risks"`
	SrcCountry  string   `json:"src_country"`
	DstCountry  string   `json:"dst_country"`
	ClientUser  string   `json:"client_user"`
	Exporter    string   `json:"exporter"`
}

const qFlowExplorer = `SELECT toUnixTimestamp64Milli(ts) AS ts, toUnixTimestamp64Milli(flow_start) AS flow_start,
  toUnixTimestamp64Milli(flow_end) AS flow_end, toString(session_id) AS session_id, toString(direction) AS direction,
  in_if, out_if, in_zone, out_zone, proto, IPv6NumToString(src_addr) AS src, src_port, IPv6NumToString(dst_addr) AS dst, dst_port,
  IPv6NumToString(nat_src_addr) AS nat_src, nat_src_port, tcp_flags, packets, bytes, rule_id, toString(verdict) AS verdict,
  app, app_category, sni, ja4, dpi_risks, replaceAll(toString(src_country), '\0', '') AS src_country,
  replaceAll(toString(dst_country), '\0', '') AS dst_country, client_user, exporter
FROM flows
WHERE device_id = {device:String}
  AND flows.ts >= now() - toIntervalMinute({minutes:UInt32})
  AND toUnixTimestamp64Milli(flows.ts) < {before:Int64}
  AND ({session:UInt64} = 0 OR session_id = {session:UInt64})
  AND ({has_ip:UInt8} = 0 OR src_addr = toIPv6({ip:String}) OR dst_addr = toIPv6({ip:String}))
  AND ({port:UInt16} = 0 OR src_port = {port:UInt16} OR dst_port = {port:UInt16})
  AND ({app:String} = '' OR app = {app:String})
  AND ({zone:String} = '' OR in_zone = {zone:String} OR out_zone = {zone:String})
  AND ({verdict:String} = '' OR toString(verdict) = {verdict:String})
  AND ({user:String} = '' OR client_user = {user:String})
  AND ({text:String} = '' OR positionCaseInsensitive(sni, {text:String}) > 0 OR positionCaseInsensitive(ja4, {text:String}) > 0)
ORDER BY flows.ts DESC
LIMIT {limit:UInt16}`

// Flows lists flow records, newest first; session (non-zero) keeps one session's records.
func (c *Client) Flows(ctx context.Context, f Filter, session uint64) ([]FlowRecord, error) {
	p, err := f.params()
	if err != nil {
		return nil, err
	}
	p["session"] = strconv.FormatUint(session, 10)
	out := []FlowRecord{}
	if err := c.query(ctx, qFlowExplorer, p, &out); err != nil {
		return nil, err
	}
	for i := range out {
		r := &out[i]
		r.Src, r.Dst, r.NATSrc = unmap(r.Src), unmap(r.Dst), unmapOrEmpty(r.NATSrc)
		if r.Risks == nil {
			r.Risks = []string{}
		}
	}
	return out, nil
}
