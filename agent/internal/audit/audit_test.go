package audit

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func openTest(t *testing.T, dir string, maxBytes int64) *Log {
	t.Helper()
	noSync := false
	now := time.Date(2026, 11, 14, 12, 0, 0, 0, time.UTC)
	l, err := Open(dir, Options{MaxFileBytes: maxBytes, KeepFiles: 3, Sync: &noSync, Now: func() time.Time { now = now.Add(time.Second); return now }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestChainAndVerify(t *testing.T) {
	dir := t.TempDir()
	l := openTest(t, dir, 1<<20)
	for i := 0; i < 5; i++ {
		e, err := l.Append(Entry{Actor: Actor{Name: "admin", Method: "session"}, Action: "config.commit", Detail: JSON(map[string]int{"n": i})})
		if err != nil {
			t.Fatal(err)
		}
		if e.Seq != uint64(i+1) || e.Hash == "" || e.Result != ResultSuccess {
			t.Fatalf("entry = %+v", e)
		}
	}
	if n, err := l.Verify(); err != nil || n != 5 {
		t.Fatalf("verify = %d %v", n, err)
	}
	tail, err := l.Tail(2, 0)
	if err != nil || len(tail) != 2 || tail[0].Seq != 5 || tail[1].Seq != 4 {
		t.Fatalf("tail = %+v %v", tail, err)
	}
	tail, _ = l.Tail(10, 3)
	if len(tail) != 2 || tail[0].Seq != 2 {
		t.Fatalf("tail before 3 = %+v", tail)
	}
	// Reopen continues the chain.
	_ = l.Close()
	l2 := openTest(t, dir, 1<<20)
	seq, prev := l2.Head()
	if seq != 5 || prev == "" {
		t.Fatalf("head = %d %q", seq, prev)
	}
	e, _ := l2.Append(Entry{Action: "auth.login", Result: ResultFailure})
	if e.Seq != 6 || e.Prev != prev {
		t.Fatalf("chain not continued: %+v", e)
	}
	if n, err := l2.Verify(); err != nil || n != 6 {
		t.Fatalf("verify after reopen = %d %v", n, err)
	}
}

func TestTamperDetected(t *testing.T) {
	dir := t.TempDir()
	l := openTest(t, dir, 1<<20)
	for i := 0; i < 3; i++ {
		if _, err := l.Append(Entry{Action: "a", Actor: Actor{Name: "u"}}); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(dir, currentName)
	b, _ := os.ReadFile(p)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	// Modify the actor of entry 2.
	lines[1] = strings.Replace(lines[1], `"name":"u"`, `"name":"x"`, 1)
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Verify(); err == nil || !strings.Contains(err.Error(), "entry 2") {
		t.Fatalf("tamper not detected: %v", err)
	}
	// Delete entry 2 entirely → chain break at entry 3.
	lines = append(lines[:1], lines[2:]...)
	_ = os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600)
	if _, err := l.Verify(); err == nil || !strings.Contains(err.Error(), "broken chain") {
		t.Fatalf("deletion not detected: %v", err)
	}
}

func TestRotation(t *testing.T) {
	dir := t.TempDir()
	l := openTest(t, dir, 600) // ~2-3 entries per file
	for i := 0; i < 12; i++ {
		if _, err := l.Append(Entry{Action: "config.commit", Actor: Actor{Name: "admin"}, Target: "/api/v1/config/commit"}); err != nil {
			t.Fatal(err)
		}
	}
	rotated, _ := filepath.Glob(filepath.Join(dir, "audit.*.jsonl"))
	if len(rotated) != 3 {
		t.Fatalf("rotated files = %v (want 3 kept)", rotated)
	}
	// Chain across the kept files still verifies; the oldest files were pruned so the first
	// kept entry's prev is unverifiable but internally consistent.
	n, err := l.Verify()
	if err != nil {
		t.Fatal(err)
	}
	if n < 6 || n > 12 {
		t.Fatalf("verified %d entries", n)
	}
	tail, err := l.Tail(5, 0)
	if err != nil || len(tail) != 5 || tail[0].Seq != 12 || tail[4].Seq != 8 {
		t.Fatalf("tail across files = %v %v", tail, err)
	}
	_ = l.Close()
	l2 := openTest(t, dir, 600)
	if seq, _ := l2.Head(); seq != 12 {
		t.Fatalf("head after reopen = %d", seq)
	}
}

func TestOnAppendHook(t *testing.T) {
	noSync := false
	var got []Entry
	l, err := Open(t.TempDir(), Options{Sync: &noSync, OnAppend: func(e Entry) { got = append(got, e) }})
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	e, _ := l.Append(Entry{Action: "auth.login", Result: ResultDenied})
	if len(got) != 1 || got[0].Seq != e.Seq || got[0].Hash != e.Hash {
		t.Fatalf("hook entries = %+v", got)
	}
}

// TestFullDiskKeepsChain reproduces the chaos test's full disk (2026-12-24): an append that the
// disk takes only half of must leave no partial line, so the next append after space is freed
// continues an intact chain.
func TestFullDiskKeepsChain(t *testing.T) {
	dir := t.TempDir()
	l := openTest(t, dir, 1<<20)
	if _, err := l.Append(Entry{Action: "auth.login"}); err != nil {
		t.Fatal(err)
	}
	saved := writeLine
	writeLine = func(f *os.File, line []byte) (int, error) {
		n, _ := f.Write(line[:len(line)/2])
		return n, syscall.ENOSPC
	}
	if _, err := l.Append(Entry{Action: "config.commit"}); !errors.Is(err, syscall.ENOSPC) {
		t.Fatalf("append on a full disk = %v", err)
	}
	writeLine = saved
	if _, err := l.Append(Entry{Action: "config.commit"}); err != nil {
		t.Fatal(err)
	}
	if n, err := l.Verify(); err != nil || n != 2 {
		t.Fatalf("verify after the full disk = %d %v", n, err)
	}
}

// TestTornTailRepaired: a power cut during an append leaves a torn last line. Open cuts it off
// (keeping it in a .torn file), and the chain goes on.
func TestTornTailRepaired(t *testing.T) {
	dir := t.TempDir()
	l := openTest(t, dir, 1<<20)
	for i := 0; i < 3; i++ {
		if _, err := l.Append(Entry{Action: "config.commit"}); err != nil {
			t.Fatal(err)
		}
	}
	_ = l.Close()
	f, err := os.OpenFile(filepath.Join(dir, currentName), os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = f.WriteString(`{"seq":4,"ts":"2026-12-24T23:10:07Z","actor":{"method":"none"},"src_ip":"1`)
	_ = f.Close()
	l = openTest(t, dir, 1<<20)
	e, err := l.Append(Entry{Action: "auth.login"})
	if err != nil || e.Seq != 4 {
		t.Fatalf("append after the repair = %+v %v", e, err)
	}
	if n, err := l.Verify(); err != nil || n != 4 {
		t.Fatalf("verify = %d %v", n, err)
	}
	torn, _ := filepath.Glob(filepath.Join(dir, currentName+".torn-*"))
	if len(torn) != 1 {
		t.Fatalf("torn tail not kept: %v", torn)
	}
	if b, _ := os.ReadFile(torn[0]); !strings.HasSuffix(string(b), `"src_ip":"1`) {
		t.Fatalf("torn file = %q", b)
	}
}
