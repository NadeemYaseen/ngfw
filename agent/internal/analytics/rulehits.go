package analytics

import (
	"context"
	"fmt"
	"strconv"
	"time"
)

// RuleHitHistory is one policy rule's use in a window (FW-05), from rule_hits_1h (migration
// 015): connections it allowed, attempts it denied, bytes, and its last hit.
type RuleHitHistory struct {
	RuleID      string    `json:"rule_id" jsonschema:"description=Rule id\\, or default / intra:<zone> for the zone defaults"`
	Connections uint64    `json:"connections"`
	Denied      uint64    `json:"denied"`
	Bytes       float64   `json:"bytes"`
	LastHit     time.Time `json:"last_hit"`
}

// RuleHistory is the rules' use in a window; a rule not listed was not hit in it.
type RuleHistory struct {
	Window      string           `json:"window"`
	GeneratedAt time.Time        `json:"generated_at"`
	Rules       []RuleHitHistory `json:"rules"`
}

// RuleWindows are the windows of rule hit history (minutes); the summary is kept two years.
var RuleWindows = map[string]int{"24h": 1440, "7d": 10080, "30d": 43200, "90d": 129600, "365d": 525600}

const qRuleHits = `SELECT rule_id, uniqMerge(connections) AS connections, uniqMerge(denied) AS denied,
       toFloat64(sum(bytes)) AS bytes, toUnixTimestamp(max(last_hit)) AS last_unix
FROM rule_hits_1h
WHERE device_id = {device:String} AND ts >= toStartOfHour(now() - toIntervalMinute({minutes:UInt32}))
GROUP BY rule_id
ORDER BY rule_id
LIMIT 10000`

// RuleHits returns each rule's hits in a window (default 30d).
func (c *Client) RuleHits(ctx context.Context, window string) (*RuleHistory, error) {
	if window == "" {
		window = "30d"
	}
	minutes, ok := RuleWindows[window]
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrBadWindow, window)
	}
	var rows []struct {
		RuleID      string  `json:"rule_id"`
		Connections uint64  `json:"connections"`
		Denied      uint64  `json:"denied"`
		Bytes       float64 `json:"bytes"`
		LastUnix    int64   `json:"last_unix"`
	}
	if err := c.query(ctx, qRuleHits, map[string]string{"minutes": strconv.Itoa(minutes)}, &rows); err != nil {
		return nil, err
	}
	out := &RuleHistory{Window: window, GeneratedAt: time.Now().UTC(), Rules: make([]RuleHitHistory, 0, len(rows))}
	for _, r := range rows {
		out.Rules = append(out.Rules, RuleHitHistory{RuleID: r.RuleID, Connections: r.Connections, Denied: r.Denied, Bytes: r.Bytes,
			LastHit: time.Unix(r.LastUnix, 0).UTC()})
	}
	return out, nil
}
