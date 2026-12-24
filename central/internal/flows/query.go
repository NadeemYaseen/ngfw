package flows

import (
	"context"
	"net/netip"
	"strconv"
)

// Querier runs read-only ClickHouse queries (reporting.ClickHouse).
type Querier interface {
	Query(ctx context.Context, sql string, params map[string]string, dst any) error
}

// InterfaceLoad is an interface's traffic over a period.
type InterfaceLoad struct {
	Index    uint32 `json:"if_index"`
	Name     string `json:"if_name"`
	BytesIn  uint64 `json:"bytes_in"`
	BytesOut uint64 `json:"bytes_out"`
	Flows    uint64 `json:"flows"`
}

// Conversation is a pair of hosts' traffic over a period (estimated from sampled flows).
type Conversation struct {
	Src     string `json:"src_addr"`
	Dst     string `json:"dst_addr"`
	Proto   uint8  `json:"proto"`
	DstPort uint16 `json:"dst_port"`
	Bytes   uint64 `json:"bytes"`
	Packets uint64 `json:"packets"`
	Flows   uint64 `json:"flows"`
}

// Traffic is what a source carried over the last hours.
type Traffic struct {
	Hours         int             `json:"hours"`
	Interfaces    []InterfaceLoad `json:"interfaces"`
	Conversations []Conversation  `json:"conversations"`
}

// SourceTraffic returns a source's interface load and top 50 conversations over the last
// hours (1 to 720, within the flows' 30-day retention).
func SourceTraffic(ctx context.Context, q Querier, sourceID string, hours int) (Traffic, error) {
	t := Traffic{Hours: hours, Interfaces: []InterfaceLoad{}, Conversations: []Conversation{}}
	p := map[string]string{"src": sourceID, "h": strconv.Itoa(hours)}
	if err := q.Query(ctx, `SELECT if_index, any(if_name) AS if_name, sum(bytes_in) AS bytes_in, sum(bytes_out) AS bytes_out, sum(flows) AS flows
		FROM gencore.ext_interface_1h WHERE source_id = {src:String} AND ts >= toStartOfHour(now()) - toIntervalHour({h:UInt32} - 1)
		GROUP BY if_index ORDER BY bytes_in + bytes_out DESC LIMIT 200`, p, &t.Interfaces); err != nil {
		return t, err
	}
	if err := q.Query(ctx, `SELECT toString(src_addr) AS src_addr, toString(dst_addr) AS dst_addr, proto, dst_port,
		sum(bytes) AS bytes, sum(packets) AS packets, count() AS flows
		FROM gencore.ext_flows WHERE source_id = {src:String} AND ts > now64(3) - toIntervalHour({h:UInt32})
		GROUP BY src_addr, dst_addr, proto, dst_port ORDER BY bytes DESC LIMIT 50`, p, &t.Conversations); err != nil {
		return t, err
	}
	for i := range t.Conversations {
		for _, a := range []*string{&t.Conversations[i].Src, &t.Conversations[i].Dst} {
			if v, err := netip.ParseAddr(*a); err == nil {
				*a = v.Unmap().String()
			}
		}
	}
	return t, nil
}
