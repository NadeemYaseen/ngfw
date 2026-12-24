// Package correlate is the correlation engine v1 (TEL-06): it folds flow records, IDS alerts and
// client identity into one gencore.sessions row per session, inside ClickHouse.
//
// Each tick processes the flows ingested since the previous tick (by the server-side ingested_at
// column, so late or replayed rows are counted exactly once), aggregates them per session,
// merges the result with the session's current row and inserts the merged row with a higher
// version (ReplacingMergeTree keeps the latest). Alerts and identity are recomputed for every
// touched session. A second statement closes sessions that saw no flow for IdleTimeout; a third
// closes sessions the data plane reported ended (gencore.session_ends, ADR-0101), with its reason.
// Sessions are keyed by the gfw session id when the data plane supplies it, otherwise by a hash of
// the direction-normalised 5-tuple and a 15-minute start bucket. Design: ADR-0013.
package correlate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// versionEpoch is 2026-01-01T00:00:00Z, the origin of session versions.
const versionEpoch = 1767225600

// Options configures the engine.
type Options struct {
	URL, Database, Username, Password string
	DeviceID                          string
	// Interval between ticks (default 60 s).
	Interval time.Duration
	// Lateness is how far behind now a window ends, so in-flight inserts are complete (default 30 s).
	Lateness time.Duration
	// Lookback bounds how old a session may be to still receive updates (default 6 h).
	Lookback time.Duration
	// IdleTimeout closes sessions without flows for this long (default 5 min).
	IdleTimeout time.Duration
	// StateFile persists the watermark (default: none; restart resumes from now - Interval).
	StateFile string
	// State persists the watermark elsewhere (Central keeps it in PostgreSQL); it takes
	// precedence over StateFile.
	State WatermarkStore
	// Rules maps rule ids to names for sessions.rule_name; called every tick.
	Rules      func() map[string]string
	Logger     *slog.Logger
	Registerer prometheus.Registerer
	Now        func() time.Time
	Client     *http.Client
}

// Engine runs the correlation statements.
type Engine struct {
	opts  Options
	log   *slog.Logger
	base  *url.URL
	http  *http.Client
	mu    sync.Mutex
	water time.Time // flows with ingested_at <= water are processed

	mTicks    *prometheus.CounterVec
	mDuration prometheus.Histogram
	mLag      prometheus.Gauge
}

// New validates options.
func New(opts Options) (*Engine, error) {
	u, err := url.Parse(opts.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("correlate: clickhouse url must be http(s)://host:port, got %q", opts.URL)
	}
	if opts.Database == "" {
		opts.Database = "gencore"
	}
	if opts.Interval <= 0 {
		opts.Interval = time.Minute
	}
	if opts.Lateness <= 0 {
		opts.Lateness = 30 * time.Second
	}
	if opts.Lookback <= 0 {
		opts.Lookback = 6 * time.Hour
	}
	if opts.IdleTimeout <= 0 {
		opts.IdleTimeout = 5 * time.Minute
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	h := opts.Client
	if h == nil {
		h = &http.Client{Timeout: 5 * time.Minute}
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/"
	u.RawQuery = ""
	e := &Engine{opts: opts, log: opts.Logger.With("component", "correlate"), base: u, http: h}
	e.mTicks = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_correlate_ticks_total", Help: "Correlation ticks by result (ok, error)."}, []string{"result"})
	e.mDuration = prometheus.NewHistogram(prometheus.HistogramOpts{Name: "gencore_correlate_tick_seconds", Help: "Correlation tick duration.", Buckets: prometheus.ExponentialBuckets(0.05, 2, 12)})
	e.mLag = prometheus.NewGauge(prometheus.GaugeOpts{Name: "gencore_correlate_lag_seconds", Help: "Age of the correlation watermark."})
	if opts.Registerer != nil {
		opts.Registerer.MustRegister(e.mTicks, e.mDuration, e.mLag)
	}
	e.water = e.loadWatermark()
	return e, nil
}

type state struct {
	WatermarkMS int64 `json:"watermark_ms"`
}

// WatermarkStore loads and saves the processed-up-to ingestion time.
type WatermarkStore interface {
	// LoadWatermark returns the zero time when nothing is stored.
	LoadWatermark() (time.Time, error)
	SaveWatermark(time.Time) error
}

func (e *Engine) loadWatermark() time.Time {
	if e.opts.State != nil {
		if t, err := e.opts.State.LoadWatermark(); err == nil && !t.IsZero() {
			return t.UTC()
		}
	}
	if e.opts.StateFile != "" {
		if b, err := os.ReadFile(e.opts.StateFile); err == nil {
			var s state
			if json.Unmarshal(b, &s) == nil && s.WatermarkMS > 0 {
				return time.UnixMilli(s.WatermarkMS).UTC()
			}
		}
	}
	return e.opts.Now().Add(-e.opts.Lateness - e.opts.Interval).UTC()
}

func (e *Engine) saveWatermark(t time.Time) error {
	if e.opts.State != nil {
		return e.opts.State.SaveWatermark(t)
	}
	if e.opts.StateFile == "" {
		return nil
	}
	b, _ := json.Marshal(state{WatermarkMS: t.UnixMilli()})
	tmp := e.opts.StateFile + ".tmp"
	if err := os.MkdirAll(filepath.Dir(e.opts.StateFile), 0o750); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, b, 0o640); err != nil {
		return err
	}
	return os.Rename(tmp, e.opts.StateFile)
}

// Watermark returns the processed-up-to ingestion time.
func (e *Engine) Watermark() time.Time { e.mu.Lock(); defer e.mu.Unlock(); return e.water }

// exec runs a statement with bound parameters (POST: writes are allowed).
func (e *Engine) exec(ctx context.Context, sql string, params map[string]string) error {
	q := url.Values{}
	q.Set("database", e.opts.Database)
	q.Set("param_device", e.opts.DeviceID)
	for k, v := range params {
		q.Set("param_"+k, v)
	}
	u := *e.base
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), strings.NewReader(sql))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	if e.opts.Username != "" {
		req.Header.Set("X-ClickHouse-User", e.opts.Username)
		req.Header.Set("X-ClickHouse-Key", e.opts.Password)
	}
	resp, err := e.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clickhouse %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// arrayParam renders an Array(String) query parameter literal: ['a','b'] with \\ and \' escaped.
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

// Tick closes idle sessions and folds the next ingestion window into sessions.
func (e *Engine) Tick(ctx context.Context) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	start := time.Now()
	now := e.opts.Now().UTC()
	to := now.Add(-e.opts.Lateness)
	from := e.water
	if !to.After(from) {
		return nil
	}
	// Never reach back past the lookback (e.g. after a long outage): older flows only age out.
	if min := now.Add(-e.opts.Lookback); from.Before(min) {
		from = min
	}
	var ids, names []string
	if e.opts.Rules != nil {
		for id, name := range e.opts.Rules() {
			ids, names = append(ids, id), append(names, name)
		}
	}
	// sessions.version is UInt32: seconds since 2026-01-01, times four so the four statements
	// of a tick get distinct, increasing versions (lasts until ~2060; always above the tripled
	// and doubled versions of earlier releases at the same time).
	base := (now.Unix() - versionEpoch) * 4
	version := strconv.FormatInt(base, 10)
	params := map[string]string{
		"from_ms":   strconv.FormatInt(from.UnixMilli(), 10),
		"to_ms":     strconv.FormatInt(to.UnixMilli(), 10),
		"now_ms":    strconv.FormatInt(now.UnixMilli(), 10),
		"lookback":  strconv.Itoa(int(e.opts.Lookback / time.Second)),
		"idle":      strconv.Itoa(int(e.opts.IdleTimeout / time.Second)),
		"version":   version,
		"rule_ids":  arrayParam(ids),
		"rule_name": arrayParam(names),
	}
	err := e.exec(ctx, qClose, params)
	if err == nil {
		params["version"] = strconv.FormatInt(base+1, 10)
		err = e.exec(ctx, qMerge, params)
	}
	if err == nil {
		params["version"] = strconv.FormatInt(base+2, 10)
		err = e.exec(ctx, qEnd, params)
	}
	if err == nil {
		params["version"] = strconv.FormatInt(base+3, 10)
		err = e.exec(ctx, qCapture, params)
	}
	e.mDuration.Observe(time.Since(start).Seconds())
	if err != nil {
		e.mTicks.WithLabelValues("error").Inc()
		return err
	}
	e.water = to
	e.mLag.Set(now.Sub(to).Seconds())
	e.mTicks.WithLabelValues("ok").Inc()
	if err := e.saveWatermark(to); err != nil {
		e.log.Warn("cannot persist correlation watermark", "err", err)
	}
	return nil
}

// Run ticks until ctx ends. It satisfies the agent's component contract (nil on cancellation).
func (e *Engine) Run(ctx context.Context) error {
	t := time.NewTicker(e.opts.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			if err := e.Tick(ctx); err != nil && !errors.Is(err, context.Canceled) {
				e.log.Warn("correlation tick failed", "err", err)
			}
		}
	}
}

// sessionColumns is the insert column list shared by both statements.
const sessionColumns = `session_id, device_id, version, start_ts, end_ts, closed, close_reason, in_zone, out_zone, vrf, ip_version, proto,
  src_addr, dst_addr, src_port, dst_port, nat_src_addr, nat_src_port, nat_dst_addr, nat_dst_port, rule_id, rule_name, verdict,
  app, app_category, sni, ja4, dpi_risks, client_mac, client_host, client_user, client_device_type, dst_country, dst_asn,
  pkts_fwd, pkts_rev, bytes_fwd, bytes_rev, ids_alert_count, ids_max_severity, ips_action, capture_ref`

// qClose re-inserts open sessions idle for longer than {idle} seconds as closed.
const qClose = `INSERT INTO sessions (` + sessionColumns + `)
SELECT session_id, device_id, {version:UInt32}, start_ts, end_ts, 1, 'timeout', in_zone, out_zone, vrf, ip_version, proto,
  src_addr, dst_addr, src_port, dst_port, nat_src_addr, nat_src_port, nat_dst_addr, nat_dst_port, rule_id, rule_name, verdict,
  app, app_category, sni, ja4, dpi_risks, client_mac, client_host, client_user, client_device_type, dst_country, dst_asn,
  pkts_fwd, pkts_rev, bytes_fwd, bytes_rev, ids_alert_count, ids_max_severity, ips_action, capture_ref
FROM sessions FINAL
WHERE device_id = {device:String}
  AND start_ts >= fromUnixTimestamp64Milli({now_ms:Int64}) - toIntervalSecond({lookback:UInt32})
  AND closed = 0
  AND end_ts < fromUnixTimestamp64Milli({now_ms:Int64}) - toIntervalSecond({idle:UInt32})`

// endWindow is how far back session ends are read on every tick: an end ingested before its
// session's flows (flowprobe exports on its own timers) still closes it a tick or two later.
const endWindow = "900"

// qEnd closes open sessions the data plane ended (ADR-0101), matched by the initiator's tuple
// and time, with the reason and end time it reported. A short flow that ended before its
// classification record gets the application from the end record.
const qEnd = `INSERT INTO sessions (` + sessionColumns + `)
SELECT s.session_id, s.device_id, {version:UInt32}, s.start_ts, greatest(s.end_ts, e.e_ts), 1, e.e_reason,
  s.in_zone, s.out_zone, s.vrf, s.ip_version, s.proto,
  s.src_addr, s.dst_addr, s.src_port, s.dst_port, s.nat_src_addr, s.nat_src_port, s.nat_dst_addr, s.nat_dst_port, s.rule_id, s.rule_name,
  if(e.e_reason = 'policy', 'deny', toString(s.verdict)),
  if(s.app != '', s.app, e.e_app), if(s.app_category != '', s.app_category, e.e_cat), if(s.sni != '', s.sni, e.e_sni), s.ja4,
  arrayDistinct(arrayConcat(s.dpi_risks, e.e_risks)),
  s.client_mac, s.client_host, s.client_user, s.client_device_type, s.dst_country, s.dst_asn,
  s.pkts_fwd, s.pkts_rev, s.bytes_fwd, s.bytes_rev, s.ids_alert_count, s.ids_max_severity, s.ips_action, s.capture_ref
FROM (
  SELECT * FROM sessions FINAL
  WHERE device_id = {device:String} AND closed = 0
    AND start_ts >= fromUnixTimestamp64Milli({now_ms:Int64}) - toIntervalSecond({lookback:UInt32})
) AS s
INNER JOIN (
  SELECT proto AS e_proto, src_addr AS e_saddr, src_port AS e_sport, dst_addr AS e_daddr, dst_port AS e_dport,
         ts AS e_ts, start_ts AS e_start, reason AS e_reason, app AS e_app, app_category AS e_cat, sni AS e_sni, dpi_risks AS e_risks
  FROM session_ends
  WHERE device_id = {device:String}
    AND ingested_at > fromUnixTimestamp64Milli({to_ms:Int64}) - toIntervalSecond(` + endWindow + `)
    AND ingested_at <= fromUnixTimestamp64Milli({to_ms:Int64})
) AS e
ON e.e_proto = s.proto AND e.e_saddr = s.src_addr AND e.e_sport = s.src_port AND e.e_daddr = s.dst_addr AND e.e_dport = s.dst_port
-- The same connection: it ended after the session started, and began before the session's last flow.
WHERE e.e_ts >= s.start_ts - toIntervalSecond(5) AND e.e_start <= s.end_ts + toIntervalSecond(5)`

// qCapture sets capture_ref on sessions that have packets in the capture index (CAP-03,
// ADR-0060): the id of the first pcapng segment holding them. The index row is written when a
// segment closes, often after the session's last flows, so this runs on its own each tick and
// only touches sessions still without a reference. Capture and flow export share gdpi's session
// id, which is the session key when set.
var qCapture = func() string {
	var sel []string
	for _, c := range strings.Split(sessionColumns, ",") {
		switch c = strings.TrimSpace(c); c {
		case "version":
			sel = append(sel, "{version:UInt32}")
		case "capture_ref":
			sel = append(sel, "c.ref")
		default:
			sel = append(sel, "s."+c)
		}
	}
	return `INSERT INTO sessions (` + sessionColumns + `)
SELECT ` + strings.Join(sel, ", ") + `
FROM (
  SELECT * FROM sessions FINAL
  WHERE device_id = {device:String} AND capture_ref = ''
    AND start_ts >= fromUnixTimestamp64Milli({now_ms:Int64}) - toIntervalSecond({lookback:UInt32})
) AS s
INNER JOIN (
  SELECT session_id AS c_sid, toString(argMin(file_id, first_ts)) AS ref
  FROM capture_index
  WHERE device_id = {device:String} AND session_id != 0
    AND first_ts >= fromUnixTimestamp64Milli({now_ms:Int64}) - toIntervalSecond({lookback:UInt32}) - toIntervalMinute(15)
  GROUP BY session_id
) AS c ON c.c_sid = s.session_id`
}()

// closedByDataPlane is how qMerge keeps a session the data plane ended closed when flowprobe's
// last records of it arrive later; a session the engine closed for idleness reopens on new flows.
const closedByDataPlane = `p.closed = 1 AND p.close_reason IN ('fin', 'rst', 'policy', 'idle')`

// qMerge folds the window's flows into sessions.
const qMerge = `INSERT INTO sessions (` + sessionColumns + `)
WITH
  fresh AS (
    SELECT
      key,
      min(r_start) AS start_ts,
      max(r_end) AS end_ts,
      -- A zone can be missing on one record (an ingress-only record has no egress interface), so
      -- take it from the initiator's record when set, else from the reverse record.
      if(anyIf(r_in_zone, r_dir = 'fwd' AND r_in_zone != '') != '', anyIf(r_in_zone, r_dir = 'fwd' AND r_in_zone != ''), anyIf(r_out_zone, r_dir = 'rev' AND r_out_zone != '')) AS in_zone,
      if(anyIf(r_out_zone, r_dir = 'fwd' AND r_out_zone != '') != '', anyIf(r_out_zone, r_dir = 'fwd' AND r_out_zone != ''), anyIf(r_in_zone, r_dir = 'rev' AND r_in_zone != '')) AS out_zone,
      any(r_vrf) AS vrf, any(r_ipv) AS ip_version, any(r_proto) AS proto,
      any(r_caddr) AS c_addr, any(r_saddr) AS s_addr, any(r_cport) AS c_port, any(r_sport) AS s_port,
      anyIf(r_nat_saddr, r_dir = 'fwd' AND r_nat_saddr != toIPv6('::')) AS nat_src_addr,
      anyIf(r_nat_sport, r_dir = 'fwd' AND r_nat_sport != 0) AS nat_src_port,
      anyIf(r_nat_daddr, r_dir = 'fwd' AND r_nat_daddr != toIPv6('::')) AS nat_dst_addr,
      anyIf(r_nat_dport, r_dir = 'fwd' AND r_nat_dport != 0) AS nat_dst_port,
      anyIf(r_rule, r_rule != '') AS rule_id,
      if(countIf(r_verdict != 'allow') > 0, anyIf(r_verdict, r_verdict != 'allow'), 'allow') AS verdict,
      argMaxIf(r_app, r_conf, r_app != '') AS app,
      argMaxIf(r_cat, r_conf, r_cat != '') AS app_category,
      anyIf(r_sni, r_sni != '') AS sni,
      anyIf(r_ja4, r_ja4 != '') AS ja4,
      groupUniqArrayArray(r_risks) AS dpi_risks,
      anyIf(r_country, r_dir = 'fwd') AS dst_country,
      anyIf(r_asn, r_dir = 'fwd') AS dst_asn,
      sumIf(r_pkts, r_dir = 'fwd') AS pkts_fwd, sumIf(r_pkts, r_dir = 'rev') AS pkts_rev,
      sumIf(r_bytes, r_dir = 'fwd') AS bytes_fwd, sumIf(r_bytes, r_dir = 'rev') AS bytes_rev,
      -- The user the collector stamped on the flows (ADR-0055); the latest record's wins.
      argMaxIf(r_user, r_end, r_user != '') AS client_user
    FROM (
      SELECT
        toString(direction) AS r_dir, flow_start AS r_start, flow_end AS r_end, in_zone AS r_in_zone, out_zone AS r_out_zone,
        vrf AS r_vrf, ip_version AS r_ipv, proto AS r_proto,
        if(direction = 'fwd', src_addr, dst_addr) AS r_caddr, if(direction = 'fwd', src_port, dst_port) AS r_cport,
        if(direction = 'fwd', dst_addr, src_addr) AS r_saddr, if(direction = 'fwd', dst_port, src_port) AS r_sport,
        nat_src_addr AS r_nat_saddr, nat_src_port AS r_nat_sport, nat_dst_addr AS r_nat_daddr, nat_dst_port AS r_nat_dport,
        rule_id AS r_rule, toString(verdict) AS r_verdict, app AS r_app, app_category AS r_cat, app_confidence AS r_conf,
        sni AS r_sni, ja4 AS r_ja4, dpi_risks AS r_risks, dst_country AS r_country, dst_asn AS r_asn, packets AS r_pkts, bytes AS r_bytes, client_user AS r_user,
        if(session_id != 0, session_id,
           sipHash64({device:String}, vrf, proto, r_caddr, r_cport, r_saddr, r_sport, toStartOfInterval(flow_start, toIntervalMinute(15)))) AS key
      FROM flows
      WHERE device_id = {device:String}
        AND ts >= fromUnixTimestamp64Milli({now_ms:Int64}) - toIntervalSecond({lookback:UInt32})
        AND ingested_at > fromUnixTimestamp64Milli({from_ms:Int64})
        AND ingested_at <= fromUnixTimestamp64Milli({to_ms:Int64})
    )
    GROUP BY key
  ),
  prev AS (
    SELECT * FROM sessions FINAL
    WHERE device_id = {device:String}
      AND start_ts >= fromUnixTimestamp64Milli({now_ms:Int64}) - toIntervalSecond({lookback:UInt32}) - toIntervalMinute(15)
      AND session_id IN (SELECT key FROM fresh)
  ),
  ident AS (
    SELECT ip, argMax(mac, updated_at) AS mac, argMax(hostname, updated_at) AS host,
           argMax(user, updated_at) AS usr, argMax(device_type, updated_at) AS dtype
    FROM client_identity WHERE device_id = {device:String} GROUP BY ip
  ),
  -- NAT translations from the NAT event log (ADR-0039): flowprobe observes the inside interface,
  -- so a flow carries no post-NAT tuple; the session create event of the same inside endpoint
  -- supplies it. The latest create wins when an inside port is reused within the window.
  natlog AS (
    SELECT src_addr AS n_addr, src_port AS n_port, proto AS n_proto,
           argMax(nat_src_addr, ts) AS n_saddr, argMax(nat_src_port, ts) AS n_sport
    FROM nat_events
    WHERE device_id = {device:String} AND event = 'create'
      AND ts >= fromUnixTimestamp64Milli({now_ms:Int64}) - toIntervalSecond({lookback:UInt32}) - toIntervalMinute(15)
    GROUP BY n_addr, n_port, n_proto
  ),
  alerts AS (
    SELECT
      if((src_addr, src_port) <= (dst_addr, dst_port), src_addr, dst_addr) AS e1a,
      if((src_addr, src_port) <= (dst_addr, dst_port), src_port, dst_port) AS e1p,
      if((src_addr, src_port) <= (dst_addr, dst_port), dst_addr, src_addr) AS e2a,
      if((src_addr, src_port) <= (dst_addr, dst_port), dst_port, src_port) AS e2p,
      toUInt32(count()) AS n, min(severity) AS sev, max(action = 'blocked') AS blocked
    FROM ids_alerts
    WHERE device_id = {device:String} AND ts >= fromUnixTimestamp64Milli({now_ms:Int64}) - toIntervalSecond({lookback:UInt32})
    GROUP BY e1a, e1p, e2a, e2p
  )
SELECT
  f.key, {device:String}, {version:UInt32},
  if(p.session_id = 0, f.start_ts, least(p.start_ts, f.start_ts)) AS start_ts_m,
  greatest(p.end_ts, f.end_ts) AS end_ts_m,
  if(` + closedByDataPlane + `, 1, 0), if(` + closedByDataPlane + `, p.close_reason, ''),
  if(p.in_zone != '', p.in_zone, f.in_zone), if(p.out_zone != '', p.out_zone, f.out_zone),
  f.vrf, f.ip_version, f.proto,
  f.c_addr, f.s_addr, f.c_port, f.s_port,
  multiIf(p.nat_src_addr != toIPv6('::'), p.nat_src_addr, f.nat_src_addr != toIPv6('::'), f.nat_src_addr, n.n_saddr),
  multiIf(p.nat_src_port != 0, p.nat_src_port, f.nat_src_port != 0, f.nat_src_port, n.n_sport),
  if(p.nat_dst_addr != toIPv6('::'), p.nat_dst_addr, f.nat_dst_addr), if(p.nat_dst_port != 0, p.nat_dst_port, f.nat_dst_port),
  if(p.rule_id != '', p.rule_id, f.rule_id) AS rid,
  transform(rid, {rule_ids:Array(String)}, {rule_name:Array(String)}, ''),
  if(f.verdict != 'allow', f.verdict, if(p.session_id = 0, 'allow', toString(p.verdict))),
  if(f.app != '', f.app, p.app), if(f.app_category != '', f.app_category, p.app_category),
  if(f.sni != '', f.sni, p.sni), if(f.ja4 != '', f.ja4, p.ja4),
  arrayDistinct(arrayConcat(p.dpi_risks, f.dpi_risks)),
  i.mac, i.host, multiIf(f.client_user != '', f.client_user, p.client_user != '', p.client_user, i.usr), i.dtype,
  if(p.session_id = 0, f.dst_country, p.dst_country), if(p.dst_asn != 0, p.dst_asn, f.dst_asn),
  p.pkts_fwd + f.pkts_fwd, p.pkts_rev + f.pkts_rev, p.bytes_fwd + f.bytes_fwd, p.bytes_rev + f.bytes_rev,
  a.n, a.sev, multiIf(a.blocked = 1, 'drop', a.n > 0, 'alert', 'none'),
  p.capture_ref
FROM fresh AS f
LEFT JOIN prev AS p ON p.session_id = f.key
LEFT JOIN ident AS i ON i.ip = f.c_addr
LEFT JOIN natlog AS n ON n.n_addr = f.c_addr AND n.n_port = f.c_port AND n.n_proto = f.proto
LEFT JOIN alerts AS a ON a.e1a = if((f.c_addr, f.c_port) <= (f.s_addr, f.s_port), f.c_addr, f.s_addr)
  AND a.e1p = if((f.c_addr, f.c_port) <= (f.s_addr, f.s_port), f.c_port, f.s_port)
  AND a.e2a = if((f.c_addr, f.c_port) <= (f.s_addr, f.s_port), f.s_addr, f.c_addr)
  AND a.e2p = if((f.c_addr, f.c_port) <= (f.s_addr, f.s_port), f.s_port, f.c_port)`
