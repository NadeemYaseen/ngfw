package central

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/enroll"
)

// TelemetrySink sends batches to Central's ingest gateway over the mTLS device channel
// (ADR-0020) instead of to ClickHouse. It keeps the pipeline's retry contract: network errors,
// 429 and 5xx are retryable; other 4xx are not.
func (c *Client) TelemetrySink() telemetry.Sink { return centralSink{c} }

type centralSink struct{ c *Client }

func (s centralSink) Write(ctx context.Context, table string, rows []byte, count int) error {
	if count == 0 || len(rows) == 0 {
		return nil
	}
	var body bytes.Buffer
	zw := gzip.NewWriter(&body)
	if _, err := zw.Write(rows); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.c.st.URL+enroll.PathTelemetry+"/"+table, &body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-ndjson")
	req.Header.Set("Content-Encoding", "gzip")
	resp, err := s.c.http.Do(req)
	if err != nil {
		return &telemetry.SinkError{Err: err, Retryable: true}
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 == 2 {
		_, _ = io.Copy(io.Discard, resp.Body)
		return nil
	}
	msg, _ := io.ReadAll(io.LimitReader(resp.Body, 1024))
	retry := resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests
	return &telemetry.SinkError{Err: fmt.Errorf("central ingest %s: %s", resp.Status, strings.TrimSpace(string(msg))), Retryable: retry, Status: resp.StatusCode}
}

// Ping checks that the device listener answers.
func (s centralSink) Ping(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.c.st.URL+"/healthz", nil)
	if err != nil {
		return err
	}
	resp, err := s.c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("central: device listener answered %s", resp.Status)
	}
	return nil
}
