package eve

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
)

func spoolConsumer(t *testing.T, dir string) (*Consumer, *tables) {
	t.Helper()
	_, p, _, _ := setup(t)
	c := New(Options{Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry(), MaxLine: 4096,
		AlertDir: dir, SpoolPoll: 5 * time.Millisecond})
	tb, err := c.tables(p)
	if err != nil {
		t.Fatal(err)
	}
	return c, tb
}

func alerts(c *Consumer) int { return int(testutil.ToFloat64(c.mLines.WithLabelValues("alert"))) }

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func appendFile(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
}

// Alerts written while the agent is down are read when it is back, once (ADR-0036).
func TestAlertSpoolSurvivesRestart(t *testing.T) {
	dir := t.TempDir()
	f1, f2 := filepath.Join(dir, "alerts-2026-11-26-1000.json"), filepath.Join(dir, "alerts-2026-11-26-1010.json")
	appendFile(t, f1, alertJSON+"\n"+alertJSON+"\n"+alertJSON[:50]) // a line still being written

	c, tb := spoolConsumer(t, dir)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { c.runSpool(ctx, tb, "dev-1"); close(done) }()
	waitFor(t, "two alerts", func() bool { return alerts(c) == 2 })

	// Suricata finishes the line and rotates: the first file is read to its end, then deleted.
	appendFile(t, f1, alertJSON[50:]+"\n")
	appendFile(t, f2, alertJSON+"\n")
	waitFor(t, "rotation", func() bool {
		_, err := os.Stat(f1)
		return alerts(c) == 4 && os.IsNotExist(err)
	})
	cancel()
	<-done

	// The agent is down: Suricata writes two more alerts.
	appendFile(t, f2, alertJSON+"\n"+alertJSON+"\n")
	c2, tb2 := spoolConsumer(t, dir)
	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})
	go func() { c2.runSpool(ctx2, tb2, "dev-1"); close(done2) }()
	waitFor(t, "alerts written while down", func() bool { return alerts(c2) == 2 })
	time.Sleep(30 * time.Millisecond)
	cancel2()
	<-done2
	if n := alerts(c2); n != 2 {
		t.Fatalf("after restart: %d alerts, want 2 (no re-reads)", n)
	}
}

// The unread spool is bounded: the oldest files go, the one Suricata writes stays.
func TestAlertSpoolLimit(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"alerts-1.json", "alerts-2.json", "alerts-3.json"} {
		appendFile(t, filepath.Join(dir, n), alertJSON+"\n")
	}
	c, _ := spoolConsumer(t, dir)
	c.opts.SpoolMaxBytes = int64(len(alertJSON)+1) * 2
	c.trimSpool(c.spoolFiles(), "")
	if got := c.spoolFiles(); len(got) != 2 || got[0] != "alerts-2.json" {
		t.Fatalf("after trim: %v", got)
	}
	if testutil.ToFloat64(c.mErrors.WithLabelValues("spool_dropped")) != 1 {
		t.Fatal("drop not counted")
	}
}
