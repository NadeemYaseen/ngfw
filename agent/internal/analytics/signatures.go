package analytics

import (
	"context"
	"fmt"
	"strconv"
)

// SignatureStat is one IDS signature's alerts in a window (UI-07 rule tuning, ADR-0105): how
// often it fired, from how many sources to how many destinations, and its busiest source and
// destination, which a per-host suppression would name.
type SignatureStat struct {
	SID          uint32 `json:"sid"`
	GID          uint32 `json:"gid"`
	Signature    string `json:"signature"`
	Category     string `json:"category"`
	Severity     uint8  `json:"severity"`
	Alerts       uint64 `json:"alerts"`
	Blocked      uint64 `json:"blocked" jsonschema:"description=Alerts whose packet Suricata dropped"`
	Sources      uint64 `json:"sources"`
	Destinations uint64 `json:"destinations"`
	TopSource    string `json:"top_source"`
	TopDest      string `json:"top_destination"`
	Last         int64  `json:"last"` // unix ms
}

const qSignatures = `SELECT sid, gid, any(signature) AS signature, any(category) AS category, min(severity) AS severity,
  count() AS alerts, countIf(action = 'blocked') AS blocked,
  uniqExact(src_addr) AS sources, uniqExact(dst_addr) AS destinations,
  IPv6NumToString(topK(1)(src_addr)[1]) AS top_source, IPv6NumToString(topK(1)(dst_addr)[1]) AS top_destination,
  toUnixTimestamp64Milli(max(ids_alerts.ts)) AS last
FROM ids_alerts
WHERE device_id = {device:String} AND ids_alerts.ts >= now() - toIntervalMinute({minutes:UInt32})
GROUP BY sid, gid
ORDER BY alerts DESC, sid
LIMIT {limit:UInt16}`

// Signatures returns the window's signatures by alert count, most first.
func (c *Client) Signatures(ctx context.Context, window string, limit int) ([]SignatureStat, error) {
	minutes, ok := Windows[window]
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrBadWindow, window)
	}
	if limit <= 0 || limit > 500 {
		limit = 50
	}
	out := []SignatureStat{}
	if err := c.query(ctx, qSignatures, map[string]string{"minutes": strconv.Itoa(minutes), "limit": strconv.Itoa(limit)}, &out); err != nil {
		return nil, err
	}
	for i := range out {
		out[i].TopSource, out[i].TopDest = unmap(out[i].TopSource), unmap(out[i].TopDest)
	}
	return out, nil
}
