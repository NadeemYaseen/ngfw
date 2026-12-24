package integration

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/analytics"
	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/agent/internal/zeek"
)

// TestZeekLogs runs the Zeek collector over real Zeek 9.0.2 logs (agent/internal/zeek/testdata)
// into a real ClickHouse with migration 012, then reads them back through the API's query
// (IDS-10, ADR-0126). The logs' times are moved to now, so the rows fall inside the window and
// the tables' TTL.
func TestZeekLogs(t *testing.T) {
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	sink, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	reTS := regexp.MustCompile(`"ts":1798151\d{3}\.\d+`)
	now := float64(time.Now().Add(-time.Minute).UnixMicro()) / 1e6
	want := map[string]int{}
	for _, l := range zeek.Logs {
		b, err := os.ReadFile(filepath.Join("..", "zeek", "testdata", l.Name+".log"))
		if err != nil {
			t.Fatal(err)
		}
		s := reTS.ReplaceAllString(string(b), fmt.Sprintf(`"ts":%.6f`, now))
		want[l.Table] = strings.Count(s, "\n")
		if err := os.WriteFile(filepath.Join(dir, l.Name+".2026-12-24-22-30-00.log"), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	c := zeek.New(zeek.Options{Dir: dir, Poll: 20 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.Run(ctx) }()
	go func() { _ = c.Run(ctx, p) }()
	count := func(table string) int {
		var n int
		_, _ = fmt.Sscan(exec(t, base, "SELECT count() FROM gencore."+table), &n)
		return n
	}
	deadline := time.Now().Add(20 * time.Second)
	for _, table := range zeek.Tables() {
		for count(table) < want[table] && time.Now().Before(deadline) {
			time.Sleep(100 * time.Millisecond)
		}
		if got := count(table); got != want[table] {
			t.Fatalf("%s: %d rows, want %d (collector %+v)", table, got, want[table], c.Status())
		}
	}

	ac, err := analytics.New(analytics.Config{URL: base, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}
	// HTTP to example.com: the 404, by text.
	rows, err := ac.ZeekLogs(ctx, analytics.Filter{Window: "1h", Text: "/NOPE"}, "http", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Fields["status_code"] != "404" || rows[0].Fields["host"] != "example.com" || rows[0].Src != "172.17.0.6" || rows[0].DstPort != 80 {
		t.Fatalf("http: %+v", rows)
	}
	// Every log of that connection, by its uid.
	uid := rows[0].UID
	for log, n := range map[string]int{"conn": 1, "http": 1, "files": 1, "dns": 0} {
		got, err := ac.ZeekLogs(ctx, analytics.Filter{Window: "1h"}, log, uid)
		if err != nil || len(got) != n {
			t.Fatalf("%s of %s: %d rows (want %d), %v", log, uid, len(got), n, err)
		}
	}
	// By address and port: DNS to 8.8.8.8.
	dns, err := ac.ZeekLogs(ctx, analytics.Filter{Window: "1h", IP: "8.8.8.8", Port: 53}, "dns", "")
	if err != nil || len(dns) != want["zeek_dns"] || dns[0].Fields["query"] == "" {
		t.Fatalf("dns: %d rows %v %+v", len(dns), err, dns)
	}
	// Notices, TLS validation, files' hashes and weirds are searchable.
	for _, c := range []struct{ log, text, field, want string }{
		{"notice", "invalid_server_cert", "note", "SSL::Invalid_Server_Cert"},
		{"ssl", "self signed", "server_name", "self-signed.badssl.com"},
		{"files", "355d228d75", "mime_type", "text/html"},
		{"weird", "bad_tcp_checksum", "source", "TCP"},
		{"conn", "dns", "proto", "udp"},
	} {
		got, err := ac.ZeekLogs(ctx, analytics.Filter{Window: "1h", Text: c.text}, c.log, "")
		if err != nil || len(got) == 0 || got[0].Fields[c.field] != c.want {
			t.Fatalf("%s %q: %v %+v", c.log, c.text, err, got)
		}
	}
	if _, err := ac.ZeekLogs(ctx, analytics.Filter{}, "x509", ""); err == nil {
		t.Fatal("x509 is not a kept log")
	}
	if _, err := ac.ZeekLogs(ctx, analytics.Filter{}, "conn", "C'); DROP"); err == nil {
		t.Fatal("a uid with quotes was accepted")
	}
	// Another device sees nothing.
	other, _ := analytics.New(analytics.Config{URL: base, DeviceID: "dev-2"})
	if got, err := other.ZeekLogs(ctx, analytics.Filter{Window: "1h"}, "conn", ""); err != nil || len(got) != 0 {
		t.Fatalf("dev-2: %v %+v", err, got)
	}
}

// TestZeekCollectDir collects a directory of rotated logs from a real Zeek run
// (GENCORE_ZEEK_DIR, e.g. Zeek on the dev VPP's gc-zeek; ADR-0126) into ClickHouse: every
// line of every stored log becomes a row, and every file is consumed. The directory is copied
// first, so it can be used again.
func TestZeekCollectDir(t *testing.T) {
	src := os.Getenv("GENCORE_ZEEK_DIR")
	if src == "" {
		t.Skip("GENCORE_ZEEK_DIR not set")
	}
	base := strings.TrimRight(chURL(t), "/")
	applySchema(t, base)
	sink, err := telemetry.NewClickHouseHTTP(telemetry.ClickHouseConfig{URL: base})
	if err != nil {
		t.Fatal(err)
	}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1"})
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ents, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]int{}
	tables := map[string]string{}
	for _, l := range zeek.Logs {
		tables[l.Name] = l.Table
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".log") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if table, ok := tables[strings.SplitN(e.Name(), ".", 2)[0]]; ok {
			want[table] += strings.Count(string(b), "\n")
		}
		if err := os.WriteFile(filepath.Join(dir, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if want["zeek_conn"] == 0 {
		t.Fatalf("no conn log in %s", src)
	}
	c := zeek.New(zeek.Options{Dir: dir, Poll: 20 * time.Millisecond})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = p.Run(ctx) }()
	go func() { _ = c.Run(ctx, p) }()
	deadline := time.Now().Add(20 * time.Second)
	for table, n := range want {
		got := 0
		for ; time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if _, _ = fmt.Sscan(exec(t, base, "SELECT count() FROM gencore."+table), &got); got >= n {
				break
			}
		}
		if got != n {
			t.Fatalf("%s: %d rows, want %d (collector %+v)", table, got, n, c.Status())
		}
		t.Logf("%s: %d rows", table, got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.log")); len(left) != 0 {
		t.Fatalf("files left: %v", left)
	}
	if st := c.Status(); len(st.Errors) != 0 {
		t.Fatalf("collector errors: %+v", st.Errors)
	}
}
