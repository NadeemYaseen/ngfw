// Package chquery runs read-only queries against a ClickHouse telemetry store over HTTP.
package chquery

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ClickHouse runs queries with {name:Type} parameters. It is the Querier of pkg/reports and pkg/ipdr.
type ClickHouse struct {
	URL, Username, Password string
	// Timeout bounds one query (default 60 s); MaxRows bounds its result (default 100000).
	Timeout time.Duration
	MaxRows int
	HTTP    *http.Client
}

// Query runs sql with params ({name:Type} placeholders) and decodes the rows into dst.
func (c *ClickHouse) Query(ctx context.Context, sql string, params map[string]string, dst any) error {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = time.Minute
	}
	rows := c.MaxRows
	if rows <= 0 {
		rows = 100000
	}
	q := url.Values{}
	q.Set("query", sql)
	q.Set("database", "gencore")
	q.Set("default_format", "JSON")
	q.Set("output_format_json_quote_64bit_integers", "0")
	q.Set("max_execution_time", fmt.Sprint(int(timeout/time.Second)))
	q.Set("max_result_rows", fmt.Sprint(rows))
	q.Set("result_overflow_mode", "break")
	q.Set("readonly", "2") // reads only; settings in this request still apply
	for k, v := range params {
		q.Set("param_"+k, v)
	}
	ctx, cancel := context.WithTimeout(ctx, timeout+5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(c.URL, "/")+"/?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	if c.Username != "" {
		req.Header.Set("X-ClickHouse-User", c.Username)
		req.Header.Set("X-ClickHouse-Key", c.Password)
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("clickhouse %s: %s", resp.Status, strings.TrimSpace(string(body[:min(len(body), 500)])))
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return fmt.Errorf("clickhouse: decode response: %w", err)
	}
	if len(env.Data) == 0 {
		env.Data = []byte("[]")
	}
	return json.Unmarshal(env.Data, dst)
}
