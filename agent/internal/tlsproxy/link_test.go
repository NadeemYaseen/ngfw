package tlsproxy

import (
	"context"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestLink(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "d", "agent.sock")
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var mu sync.Mutex
	var got []Record
	asked := 0
	go func() {
		_ = ServeLink(ctx, sock, -1, LinkHandlers{Categories: func(h string) []string {
			mu.Lock()
			asked++
			mu.Unlock()
			if h == "mybank.test" {
				return []string{"bank"}
			}
			return nil
		}, Records: func(rs []Record) { mu.Lock(); got = append(got, rs...); mu.Unlock() },
			Upstream: func() netip.Addr { return netip.MustParseAddr("169.254.45.2") }})
	}()
	l := &Link{Path: sock}
	var cats []string
	for range 50 {
		if cats = l.Categories("mybank.test"); len(cats) > 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if len(cats) != 1 || cats[0] != "bank" {
		t.Fatalf("categories %v", cats)
	}
	if a := l.Source4(); a != netip.MustParseAddr("169.254.45.2") {
		t.Fatalf("upstream source %v", a)
	}
	l.Categories("mybank.test") // cached
	mu.Lock()
	if asked != 1 {
		t.Fatalf("asked %d times", asked)
	}
	mu.Unlock()
	go l.Run(ctx)
	l.Record(Record{SNI: "a.test", URL: "https://a.test/x", Status: 200})
	l.Record(Record{SNI: "b.test", Action: Bypass, Reason: "bypass category", Category: "bank"})
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("records %d", n)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if got[0].URL != "https://a.test/x" || got[1].Category != "bank" {
		t.Fatalf("records %+v", got)
	}
}
