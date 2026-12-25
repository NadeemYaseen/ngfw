package correlator

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/central/internal/chmigrate"
	"github.com/gencore/ngfw/central/internal/pgtest"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/central/migrations"
	"github.com/gencore/ngfw/pkg/chtest"
)

func chExec(t *testing.T, base, sql string) string {
	t.Helper()
	resp, err := http.Post(base+"/?query="+url.QueryEscape(sql), "text/plain", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("%s: %s", sql, b)
	}
	return strings.TrimSpace(string(b))
}

// TestCorrelatorIntegration needs GENCORE_PG_URL and GENCORE_CH_URL (it recreates gencore).
func TestCorrelatorIntegration(t *testing.T) {
	ch := os.Getenv("GENCORE_CH_URL")
	if ch == "" {
		t.Skip("GENCORE_CH_URL not set")
	}
	chtest.Lock(t, ch)
	ctx := tenancy.Default(context.Background())
	st := store.New(pgtest.Migrated(t))
	chExec(t, ch, "DROP DATABASE IF EXISTS gencore SYNC")
	if _, err := chmigrate.Migrate(ctx, chmigrate.Config{URL: ch}, migrations.ClickHouse, "clickhouse", nil); err != nil {
		t.Fatal(err)
	}
	dev := "6f1c2a3e-1b2c-4d5e-8f90-0000000000ee"
	if _, err := st.CreateDevice(ctx, store.DeviceInput{ID: dev, Name: "edge"}); err != nil {
		t.Fatal(err)
	}
	active := "active"
	_, _ = st.UpdateDevice(ctx, dev, store.DevicePatch{Status: &active})
	rule := "11111111-1111-4111-8111-111111111111"
	doc := `{"policy":{"rules":[{"id":"` + rule + `","name":"lan to internet"}]}}`
	if _, err := st.CreateConfigVersion(ctx, dev, store.NewConfigVersion{Document: json.RawMessage(doc), ContentHash: "h", Author: "t"}); err != nil {
		t.Fatal(err)
	}
	if err := st.TouchTelemetry(ctx, dev); err != nil {
		t.Fatal(err)
	}

	now := time.Now().UTC()
	ms := func(t time.Time) string { return t.Format("2006-01-02 15:04:05.000") }
	row := func(dir, src, dst string, sport, dport int, bytes int) string {
		return fmt.Sprintf(`{"ts":"%s","flow_start":"%s","flow_end":"%s","device_id":"%s","session_id":0,"in_zone":"lan","out_zone":"wan","direction":"%s","ip_version":4,"proto":6,"src_addr":"::ffff:%s","dst_addr":"::ffff:%s","src_port":%d,"dst_port":%d,"nat_src_addr":"::","nat_dst_addr":"::","packets":10,"bytes":%d,"verdict":"allow","app":"TLS","rule_id":"%s","exporter":"vpp"}`,
			ms(now), ms(now.Add(-10*time.Second)), ms(now), dev, dir, src, dst, sport, dport, bytes, rule)
	}
	body := row("fwd", "10.0.0.5", "1.1.1.1", 50000, 443, 2000) + "\n" + row("rev", "1.1.1.1", "10.0.0.5", 443, 50000, 9000) + "\n"
	resp, err := http.Post(ch+"/?query="+url.QueryEscape("INSERT INTO gencore.flows FORMAT JSONEachRow")+"&date_time_input_format=best_effort", "application/x-ndjson", strings.NewReader(body))
	if err != nil || resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("insert flows: %v %s", err, b)
	}
	resp.Body.Close()
	time.Sleep(50 * time.Millisecond)

	r := New(Options{Store: st, URL: ch, Lateness: 10 * time.Millisecond, Logger: slog.New(slog.DiscardHandler)})
	release, leader, err := st.TryLeader(ctx, leaderKey)
	if err != nil || !leader {
		t.Fatalf("leader: %v %v", leader, err)
	}
	if _, second, _ := st.TryLeader(ctx, leaderKey); second {
		t.Fatal("two leaders")
	}
	n, err := r.Pass(ctx)
	release()
	if err != nil || n != 1 {
		t.Fatalf("pass: %d %v", n, err)
	}
	got := chExec(t, ch, "SELECT count(), any(rule_name), sum(bytes_fwd), sum(bytes_rev) FROM gencore.sessions FINAL WHERE device_id = '"+dev+"'")
	if got != "1\tlan to internet\t2000\t9000" {
		t.Fatalf("sessions: %q", got)
	}
	if w, err := st.CorrelationWatermark(dev).LoadWatermark(); err != nil || w.IsZero() {
		t.Fatalf("watermark not persisted: %v %v", w, err)
	}
}
