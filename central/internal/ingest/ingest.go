// Package ingest is Central's telemetry gateway (ADR-0020): it accepts JSONEachRow batches from
// enrolled devices, stamps each row with the device's identity and forwards the batch to
// ClickHouse with Central's own credentials.
package ingest

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"
)

// Tables devices may write (ADR-0020 §2).
var Tables = map[string]bool{
	"flows": true, "session_ends": true, "l2_events": true, "ids_alerts": true, "dns_events": true, "tls_events": true, "http_events": true,
	"client_identity": true, "capture_index": true, "device_health": true,
	// gdpi's DHCP messages and DNS answers (ADR-0129); Central's own view builds dhcp_devices.
	"dhcp_events": true, "dns_answers": true,
	// E-mail metadata from Suricata's SMTP parser (ADR-0149).
	"email_events": true,
	"file_events":  true,
	// What the appliance's resolver blocked (ADR-0153).
	"dns_blocks": true,
	// The TLS inspection proxy's connections and requests (ADR-0181 §6).
	"web_requests": true,
	// Who held which address and port (ADR-0183): translations, logins, port blocks, mappings, gaps.
	"nat_events": true, "logins": true, "nat_blocks": true, "nat_mappings": true, "ipdr_gaps": true,
	// The Zeek sensor's logs (IDS-10, ADR-0126).
	"zeek_conn": true, "zeek_dns": true, "zeek_http": true, "zeek_ssl": true, "zeek_files": true, "zeek_notice": true, "zeek_weird": true,
}

// Limits (ADR-0020 §4).
const (
	MaxCompressed   = 8 << 20
	MaxUncompressed = 64 << 20
	MaxRow          = 1 << 20
	MaxInFlight     = 2
)

// Errors mapped to HTTP statuses by the API.
var (
	ErrTable       = errors.New("ingest: table not writable by devices")
	ErrRows        = errors.New("ingest: malformed rows")
	ErrIdentity    = errors.New("ingest: row names another device")
	ErrTooLarge    = errors.New("ingest: batch too large")
	ErrBusy        = errors.New("ingest: too many batches in flight for this device")
	ErrUnavailable = errors.New("ingest: telemetry store unavailable")
	ErrRejected    = errors.New("ingest: telemetry store rejected the batch")
)

// Config locates ClickHouse.
type Config struct {
	URL, Database, Username, Password string
	Client                            *http.Client
	Registerer                        prometheus.Registerer
}

// Gateway forwards device batches.
type Gateway struct {
	cfg      Config
	base     *url.URL
	mu       sync.Mutex
	inflight map[string]int

	mRows    *prometheus.CounterVec
	mBatches *prometheus.CounterVec
	// buf, when set, stores device batches in JetStream instead of writing them (ADR-0164).
	buf *buffer
}

// New builds a gateway.
func New(cfg Config) (*Gateway, error) {
	u, err := url.Parse(strings.TrimRight(cfg.URL, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("ingest: clickhouse url must be http(s)://host:port, got %q", cfg.URL)
	}
	if cfg.Database == "" {
		cfg.Database = "gencore"
	}
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 60 * time.Second}
	}
	g := &Gateway{cfg: cfg, base: u, inflight: map[string]int{}}
	g.mRows = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_central_ingest_rows_total", Help: "Rows forwarded by table."}, []string{"table"})
	g.mBatches = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_central_ingest_batches_total", Help: "Batches by outcome."}, []string{"outcome"})
	if cfg.Registerer != nil {
		cfg.Registerer.MustRegister(g.mRows, g.mBatches)
	}
	return g, nil
}

func (g *Gateway) acquire(device string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inflight[device] >= MaxInFlight {
		return false
	}
	g.inflight[device]++
	return true
}

func (g *Gateway) release(device string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inflight[device]--; g.inflight[device] <= 0 {
		delete(g.inflight, device)
	}
}

// Stamp validates rows and sets their device_id; it returns the re-encoded batch and row count.
func Stamp(r io.Reader, deviceID string) ([]byte, int, error) {
	idJSON, _ := json.Marshal(deviceID)
	var out bytes.Buffer
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), MaxRow)
	n := 0
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		var row map[string]json.RawMessage
		if err := json.Unmarshal(line, &row); err != nil || row == nil {
			return nil, 0, fmt.Errorf("%w: line %d is not a JSON object", ErrRows, n+1)
		}
		if v, ok := row["device_id"]; ok && !bytes.Equal(bytes.TrimSpace(v), idJSON) {
			return nil, 0, ErrIdentity
		}
		row["device_id"] = idJSON
		b, err := json.Marshal(row)
		if err != nil {
			return nil, 0, err
		}
		out.Write(b)
		out.WriteByte('\n')
		n++
		if out.Len() > MaxUncompressed {
			return nil, 0, ErrTooLarge
		}
	}
	if err := sc.Err(); err != nil {
		if errors.Is(err, bufio.ErrTooLong) {
			return nil, 0, fmt.Errorf("%w: a row exceeds %d bytes", ErrTooLarge, MaxRow)
		}
		return nil, 0, fmt.Errorf("%w: %v", ErrRows, err)
	}
	return out.Bytes(), n, nil
}

// Ingest validates, stamps and forwards one batch. body is the raw request body; gzipped says
// whether it is gzip-compressed.
func (g *Gateway) Ingest(ctx context.Context, deviceID, table string, body io.Reader, gzipped bool) (int, error) {
	outcome := "ok"
	defer func() { g.mBatches.WithLabelValues(outcome).Inc() }()
	if !Tables[table] {
		outcome = "bad_table"
		return 0, ErrTable
	}
	if !g.acquire(deviceID) {
		outcome = "busy"
		return 0, ErrBusy
	}
	defer g.release(deviceID)
	r := io.LimitReader(body, MaxCompressed+1)
	if gzipped {
		zr, err := gzip.NewReader(r)
		if err != nil {
			outcome = "bad_rows"
			return 0, fmt.Errorf("%w: invalid gzip", ErrRows)
		}
		defer zr.Close()
		r = io.LimitReader(zr, MaxUncompressed+1)
	}
	rows, n, err := Stamp(r, deviceID)
	if err != nil {
		outcome = map[bool]string{true: "identity", false: "bad_rows"}[errors.Is(err, ErrIdentity)]
		if errors.Is(err, ErrTooLarge) {
			outcome = "too_large"
		}
		return 0, err
	}
	if n == 0 {
		return 0, nil
	}
	if g.buf != nil {
		if err := g.buf.publish(ctx, deviceID, table, rows, n); err != nil {
			outcome = "unavailable"
			return 0, err
		}
		outcome = "buffered"
		return n, nil
	}
	if err := g.forward(ctx, table, rows); err != nil {
		outcome = map[bool]string{true: "unavailable", false: "rejected"}[errors.Is(err, ErrUnavailable)]
		return 0, err
	}
	g.mRows.WithLabelValues(table).Add(float64(n))
	return n, nil
}

// Insert writes JSONEachRow rows that Central produced itself into a table, bypassing the
// device allow-list and stamping (for example third-party flows, ADR-0125).
func (g *Gateway) Insert(ctx context.Context, table string, rows []byte) error {
	if err := g.forward(ctx, table, rows); err != nil {
		g.mBatches.WithLabelValues("error").Inc()
		return err
	}
	g.mBatches.WithLabelValues("ok").Inc()
	return nil
}

func (g *Gateway) forward(ctx context.Context, table string, rows []byte) error {
	return g.forwardToken(ctx, table, rows, "")
}

// forwardToken inserts rows; a non-empty token is ClickHouse's insert_deduplication_token.
func (g *Gateway) forwardToken(ctx context.Context, table string, rows []byte, token string) error {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(rows)
	_ = zw.Close()
	q := url.Values{}
	q.Set("query", fmt.Sprintf("INSERT INTO %s.%s FORMAT JSONEachRow", g.cfg.Database, table))
	q.Set("input_format_skip_unknown_fields", "1")
	q.Set("date_time_input_format", "best_effort")
	if token != "" {
		q.Set("insert_deduplication_token", token)
	}
	u := *g.base
	u.Path += "/"
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Content-Encoding", "gzip")
	if g.cfg.Username != "" {
		req.Header.Set("X-ClickHouse-User", g.cfg.Username)
		req.Header.Set("X-ClickHouse-Key", g.cfg.Password)
	}
	resp, err := g.cfg.Client.Do(req)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
		return fmt.Errorf("%w: %s", ErrUnavailable, resp.Status)
	}
	return fmt.Errorf("%w: %s %s", ErrRejected, resp.Status, strings.TrimSpace(string(msg)))
}
