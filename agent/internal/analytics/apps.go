package analytics

import (
	"context"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// AppStat is one application's use in a window (UI-07).
type AppStat struct {
	App      string  `json:"app"`
	Category string  `json:"category"`
	Bytes    float64 `json:"bytes"`
	Flows    float64 `json:"flows"`
	Clients  uint64  `json:"clients" jsonschema:"description=Distinct client addresses"`
}

// Applications is the Applications page: every application in the window, and the throughput
// of the five largest over time.
type Applications struct {
	Window       string    `json:"window"`
	GeneratedAt  time.Time `json:"generated_at"`
	Applications []AppStat `json:"applications"`
	Top          []Series  `json:"top" jsonschema:"description=Throughput (bit/s) of the five largest applications over time"`
}

const (
	qApps = `SELECT a.app AS app, a.category AS category, a.bytes AS bytes, a.flows AS flows, c.clients AS clients
FROM (
  SELECT if(app = '', 'Unknown', app) AS app, anyIf(app_category, app_category != '') AS category,
         toFloat64(sum(bytes)) AS bytes, toFloat64(sum(flows)) AS flows
  FROM app_stats_1m
  WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
  GROUP BY app
) AS a
LEFT JOIN (
  SELECT if(app = '', 'Unknown', app) AS app, uniqExact(src_addr) AS clients
  FROM client_stats_1m
  WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
  GROUP BY app
) AS c ON c.app = a.app
ORDER BY bytes DESC
LIMIT 500`

	qAppSeries = `SELECT toUnixTimestamp(toStartOfInterval(ts, toIntervalSecond({bucket:UInt32}))) * 1000 AS t,
       if(app = '', 'Unknown', app) AS label, sum(bytes) * 8 / {bucket:UInt32} AS bps
FROM app_stats_1m
WHERE device_id = {device:String} AND ts >= now() - toIntervalMinute({minutes:UInt32})
  AND if(app = '', 'Unknown', app) IN ({apps:Array(String)})
GROUP BY t, label ORDER BY t, label`
)

// Applications lists the applications of a window with the series of the top five.
func (c *Client) Applications(ctx context.Context, window string) (*Applications, error) {
	if window == "" {
		window = "24h"
	}
	minutes, ok := Windows[window]
	if !ok {
		return nil, fmt.Errorf("%w %q", ErrBadWindow, window)
	}
	m := strconv.Itoa(minutes)
	out := &Applications{Window: window, GeneratedAt: time.Now().UTC(), Applications: []AppStat{}, Top: []Series{}}
	if err := c.query(ctx, qApps, map[string]string{"minutes": m}, &out.Applications); err != nil {
		return nil, err
	}
	var top []string
	for i := 0; i < len(out.Applications) && i < 5; i++ {
		top = append(top, out.Applications[i].App)
	}
	if len(top) == 0 {
		return out, nil
	}
	var rows []struct {
		T     float64 `json:"t"`
		Label string  `json:"label"`
		Bps   float64 `json:"bps"`
	}
	if err := c.query(ctx, qAppSeries, map[string]string{"minutes": m, "bucket": strconv.Itoa(bucketFor(minutes)), "apps": arrayParam(top)}, &rows); err != nil {
		return nil, err
	}
	// Every bucket of the window gets a point (0 without traffic), so a chart shows idle periods
	// instead of drawing a line across them.
	bucket := int64(bucketFor(minutes))
	end := time.Now().Unix() / bucket * bucket
	start := (time.Now().Unix() - int64(minutes)*60) / bucket * bucket
	vals := map[string]map[int64]float64{}
	for _, a := range top {
		vals[a] = map[int64]float64{}
	}
	for _, r := range rows {
		if v := vals[r.Label]; v != nil {
			v[int64(r.T)/1000] = r.Bps
		}
	}
	for _, a := range top {
		s := Series{Name: a, Points: make([]Point, 0, (end-start)/bucket+1)}
		for t := start; t <= end; t += bucket {
			s.Points = append(s.Points, Point{float64(t * 1000), vals[a][t]})
		}
		out.Top = append(out.Top, s)
	}
	return out, nil
}

// arrayParam renders an Array(String) query parameter literal: ['a','b'] with \ and ' escaped.
func arrayParam(values []string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, v := range values {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteByte('\'')
		b.WriteString(strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(v))
		b.WriteByte('\'')
	}
	b.WriteByte(']')
	return b.String()
}
