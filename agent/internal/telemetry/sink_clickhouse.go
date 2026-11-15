package telemetry

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Sink receives batches. rows is JSONEachRow text (one JSON object per line); count is the
// number of lines. Implementations must be safe for concurrent use.
type Sink interface {
	Write(ctx context.Context, table string, rows []byte, count int) error
	Ping(ctx context.Context) error
}

var reIdent = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,63}$`)

// ClickHouseConfig configures the HTTP sink.
type ClickHouseConfig struct {
	URL      string // http://127.0.0.1:8123
	Database string // gencore
	Username string
	Password string
	Timeout  time.Duration // per request (default 30s)
	Client   *http.Client  // optional
}

// ClickHouseHTTP inserts batches through the ClickHouse HTTP interface
// (INSERT ... FORMAT JSONEachRow, gzip-compressed). See ADR-0010.
type ClickHouseHTTP struct {
	cfg    ClickHouseConfig
	client *http.Client
	base   *url.URL
}

// NewClickHouseHTTP validates the configuration and returns a sink.
func NewClickHouseHTTP(cfg ClickHouseConfig) (*ClickHouseHTTP, error) {
	if cfg.Database == "" {
		cfg.Database = "gencore"
	}
	if !reIdent.MatchString(cfg.Database) {
		return nil, fmt.Errorf("telemetry: invalid database name %q", cfg.Database)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	u, err := url.Parse(cfg.URL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("telemetry: clickhouse url must be http(s)://host:port, got %q", cfg.URL)
	}
	u.Path = strings.TrimRight(u.Path, "/")
	u.RawQuery = ""
	c := cfg.Client
	if c == nil {
		c = &http.Client{Timeout: cfg.Timeout}
	}
	return &ClickHouseHTTP{cfg: cfg, client: c, base: u}, nil
}

func (s *ClickHouseHTTP) auth(req *http.Request) {
	if s.cfg.Username != "" {
		req.Header.Set("X-ClickHouse-User", s.cfg.Username)
		req.Header.Set("X-ClickHouse-Key", s.cfg.Password)
	}
}

// Write inserts rows into database.table.
func (s *ClickHouseHTTP) Write(ctx context.Context, table string, rows []byte, count int) error {
	if !reIdent.MatchString(table) {
		return fmt.Errorf("telemetry: invalid table name %q", table)
	}
	if count == 0 || len(rows) == 0 {
		return nil
	}
	var body bytes.Buffer
	gz := gzip.NewWriter(&body)
	if _, err := gz.Write(rows); err != nil {
		return err
	}
	if err := gz.Close(); err != nil {
		return err
	}
	q := url.Values{}
	q.Set("query", fmt.Sprintf("INSERT INTO %s.%s FORMAT JSONEachRow", s.cfg.Database, table))
	q.Set("input_format_skip_unknown_fields", "1")
	q.Set("date_time_input_format", "best_effort")
	u := *s.base
	u.Path += "/"
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Content-Encoding", "gzip")
	s.auth(req)
	resp, err := s.client.Do(req)
	if err != nil {
		return &SinkError{Err: err, Retryable: true}
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		// 4xx with a ClickHouse exception means the rows are bad (schema mismatch): not retryable.
		retry := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
		return &SinkError{Err: fmt.Errorf("clickhouse %s: %s", resp.Status, strings.TrimSpace(string(msg))), Retryable: retry, Status: resp.StatusCode}
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// Ping checks the server is up (GET /ping).
func (s *ClickHouseHTTP) Ping(ctx context.Context) error {
	u := *s.base
	u.Path += "/ping"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clickhouse ping: %s", resp.Status)
	}
	return nil
}

// SinkError wraps a write failure with a retry hint.
type SinkError struct {
	Err       error
	Retryable bool
	Status    int
}

func (e *SinkError) Error() string { return e.Err.Error() }
func (e *SinkError) Unwrap() error { return e.Err }

// retryable reports whether a batch should be kept for a later attempt.
func retryable(err error) bool {
	var se *SinkError
	if errors.As(err, &se) {
		return se.Retryable
	}
	return true // unknown errors (timeouts, network) are retried
}
