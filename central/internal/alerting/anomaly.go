package alerting

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/gencore/ngfw/central/internal/store"
)

// Baseline is how a telemetry_anomaly rule compares the current window with its history
// (ADR-0123): the same window at the same time of day or week in each of the last periods.
type Baseline struct {
	Season      string  `json:"season,omitempty" jsonschema:"enum=weekly,enum=daily,description=Default weekly"`
	Periods     int     `json:"periods,omitempty" jsonschema:"description=Past periods compared: weekly 2-4 (default 4)\\, daily 3-28 (default 7)"`
	Sensitivity float64 `json:"sensitivity,omitempty" jsonschema:"description=Robust standard deviations from the median that make an anomaly (default 3\\, 1.5-10)"`
}

func (b *Baseline) normalise() error {
	if b.Season == "" {
		b.Season = "weekly"
	}
	lo, hi, def := 2, 4, 4
	switch b.Season {
	case "weekly":
	case "daily":
		lo, hi, def = 3, 28, 7
	default:
		return errors.New("params.baseline.season must be weekly or daily")
	}
	if b.Periods == 0 {
		b.Periods = def
	}
	if b.Periods < lo || b.Periods > hi {
		return fmt.Errorf("params.baseline.periods must be %d-%d for a %s baseline", lo, hi, b.Season)
	}
	if b.Sensitivity == 0 {
		b.Sensitivity = 3
	}
	if b.Sensitivity < 1.5 || b.Sensitivity > 10 || math.IsNaN(b.Sensitivity) {
		return errors.New("params.baseline.sensitivity must be 1.5-10")
	}
	return nil
}

// periodSeconds is the length of a season.
func (b *Baseline) periodSeconds() int {
	if b.Season == "daily" {
		return 86400
	}
	return 7 * 86400
}

// maxAnomalyCandidates bounds the per-client rows read before scoring.
const maxAnomalyCandidates = 1000

// anomalySQL reads the current window (k = 0) and the same window in each past period
// (k = 1..Periods), per subject: only those K+1 windows are scanned.
func (q *Query) anomalySQL(devices []string, window int, b Baseline) (string, map[string]string) {
	table, value, client, where, params := q.parts(devices)
	p := b.periodSeconds()
	params["p"], params["ws"] = strconv.Itoa(p), strconv.Itoa(window*60)
	var ranges []string
	for k := 0; k <= b.Periods; k++ {
		o := "o" + strconv.Itoa(k)
		params[o] = strconv.Itoa(k * p)
		ranges = append(ranges, "(ts > now64(3) - toIntervalSecond({"+o+":UInt32} + {ws:UInt32}) AND ts <= now64(3) - toIntervalSecond({"+o+":UInt32}))")
	}
	cond := strings.Join(append(where, "("+strings.Join(ranges, " OR ")+")"), " AND ")
	dev, cl := "device_id", "''"
	switch q.Per {
	case "fleet":
		dev = "''"
	case "client":
		cl = "toString(" + client + ")"
	}
	inner := "SELECT " + dev + " AS dev, " + cl + " AS client, intDiv(toUInt64(dateDiff('second', ts, now64(3))), {p:UInt32}) AS k, toFloat64(" + value + ") AS v FROM " + table +
		" WHERE " + cond + " GROUP BY dev, client, k"
	outer := "SELECT dev, client, groupArray(k) AS ks, groupArray(v) AS vs, arraySum(arrayMap((x, kk) -> if(kk = 0, x, 0), vs, ks)) AS cur FROM (" + inner + ") GROUP BY dev, client"
	if q.Per == "client" {
		params["thr"] = strconv.FormatFloat(q.Threshold, 'f', -1, 64)
		outer += " HAVING cur >= {thr:Float64} ORDER BY cur DESC LIMIT " + strconv.Itoa(maxAnomalyCandidates)
	}
	return outer, params
}

// score compares cur with the history (index 0 = last period): the median, and how many robust
// standard deviations cur is from it. ok is false without enough history (ADR-0123 §3).
func score(cur float64, hist []float64) (median, z float64, ok bool) {
	present := 0
	for _, v := range hist {
		if v > 0 {
			present++
		}
	}
	if len(hist) == 0 || present*2 < len(hist) {
		return 0, 0, false
	}
	median = medianOf(hist)
	dev := make([]float64, len(hist))
	for i, v := range hist {
		dev[i] = math.Abs(v - median)
	}
	sigma := math.Max(1.4826*medianOf(dev), math.Max(0.1*median, 1))
	return median, (cur - median) / sigma, true
}

func medianOf(vs []float64) float64 {
	s := slices.Clone(vs)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return s[n/2]
	}
	return (s[n/2-1] + s[n/2]) / 2
}

type anomalyRow struct {
	Dev    string    `json:"dev"`
	Client string    `json:"client"`
	Ks     []uint64  `json:"ks"`
	Vs     []float64 `json:"vs"`
}

func (e *Engine) matchAnomaly(ctx context.Context, r store.AlertRule, p Params) ([]store.Subject, error) {
	if e.CH == nil {
		return nil, errors.New("telemetry_anomaly needs the ClickHouse telemetry store")
	}
	q, b := p.Query, *p.Baseline
	active, err := e.St.ActiveDevicesIn(ctx, r.GroupID)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	ids := make([]string, 0, len(active))
	for _, d := range active {
		names[d.ID] = d.Name
		ids = append(ids, d.ID)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	sort.Strings(ids)
	sql, params := q.anomalySQL(ids, p.WindowMinutes, b)
	raw, err := e.chJSON(ctx, sql, params)
	if err != nil {
		return nil, err
	}
	type hit struct {
		sub store.Subject
		z   float64
	}
	var hits []hit
	for _, line := range raw {
		var row anomalyRow
		if err := json.Unmarshal(line, &row); err != nil {
			return nil, fmt.Errorf("anomaly row: %w", err)
		}
		cur, hist := 0.0, make([]float64, b.Periods)
		for i, k := range row.Ks {
			switch {
			case k == 0:
				cur = row.Vs[i]
			case int(k) <= b.Periods:
				hist[k-1] = row.Vs[i]
			}
		}
		med, z, ok := score(cur, hist)
		if !ok {
			continue
		}
		fires := z >= b.Sensitivity && cur >= q.Threshold && cur > med
		if q.Op == "below" {
			fires = -z >= b.Sensitivity && med >= q.Threshold && cur < med
		}
		if !fires {
			continue
		}
		sub := store.Subject{ID: "fleet", Name: "fleet", Value: cur, Baseline: med}
		switch q.Per {
		case "device":
			name, known := names[row.Dev]
			if !known {
				continue
			}
			sub.ID, sub.Name = row.Dev, name
		case "client":
			name, known := names[row.Dev]
			if !known {
				continue
			}
			addr := row.Client
			if a, err := netip.ParseAddr(addr); err == nil {
				addr = a.Unmap().String()
			}
			sub.ID, sub.Name = row.Dev+"/"+addr, addr+" on "+name
		}
		hits = append(hits, hit{sub, math.Abs(z)})
	}
	// The furthest from usual first, at most the per-client bound.
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].z > hits[j].z })
	out := make([]store.Subject, 0, min(len(hits), maxClientSubjects))
	for _, h := range hits[:min(len(hits), maxClientSubjects)] {
		out = append(out, h.sub)
	}
	return out, nil
}

// anomalyMessage says what happened and what is usual (ADR-0123 §5).
func anomalyMessage(q *Query, b *Baseline, sub store.Subject, window int, transition string) string {
	what := q.describe()
	if transition == "resolved" {
		return fmt.Sprintf("resolved: %s: %s back within its usual range", sub.Name, what)
	}
	unit := "weeks"
	if b.Season == "daily" {
		unit = "days"
	}
	return fmt.Sprintf("%s: %s %s in %d minutes, usually %s (median, same time, last %d %s)", sub.Name, what, q.amount(sub.Value), window, q.amount(sub.Baseline), b.Periods, unit)
}
