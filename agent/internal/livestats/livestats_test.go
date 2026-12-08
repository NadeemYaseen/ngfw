package livestats

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/vppconn"
)

type fakeSrc struct {
	ifs []vppconn.InterfaceCounter
	err error
}

func (f *fakeSrc) InterfaceCounters(context.Context) ([]vppconn.InterfaceCounter, error) {
	return f.ifs, f.err
}

func TestSamplerRates(t *testing.T) {
	src := &fakeSrc{}
	s := New(src, time.Second, 3)
	clock := time.UnixMilli(1_000_000)
	s.now = func() time.Time { return clock }
	step := func(rx, tx uint64) {
		src.ifs = []vppconn.InterfaceCounter{
			{Name: "wan", RxBytes: rx, TxBytes: tx, RxPackets: rx / 100, TxPackets: tx / 100},
			{Name: "local0"}, {Name: "tap4090", RxBytes: rx}, {Name: "deleted"},
		}
		s.sample(context.Background())
		clock = clock.Add(time.Second)
	}
	step(0, 0)
	if r := s.Rates(0); len(r.Interfaces) != 1 || len(r.Interfaces[0].Points) != 0 {
		t.Fatalf("first sample has no rate yet: %+v", r)
	}
	step(1_000, 500)   // 8000 / 4000 bit/s
	step(3_000, 500)   // 16000 / 0
	step(6_000, 1_500) // 24000 / 8000
	step(10_000, 1_500)
	r := s.Rates(0)
	if len(r.Interfaces) != 1 || r.Interfaces[0].Name != "wan" {
		t.Fatalf("internal interfaces must be left out: %+v", r.Interfaces)
	}
	w := r.Interfaces[0]
	if len(w.Points) != 3 {
		t.Fatalf("ring keeps 3 points, got %d", len(w.Points))
	}
	if w.Points[0][1] != 16000 || w.Points[2][1] != 32000 || w.RxBps != 32000 || w.TxBps != 0 || w.RxPps != 40 {
		t.Fatalf("rates: %+v", w)
	}
	after := int64(w.Points[1][0])
	if got := s.Rates(after).Interfaces[0].Points; len(got) != 1 || got[0][1] != 32000 {
		t.Fatalf("after %d: %+v", after, got)
	}

	// A counter going backwards (VPP restarted) restarts the series.
	step(100, 100)
	if got := s.Rates(0).Interfaces[0].Points; len(got) != 0 {
		t.Fatalf("restart: %+v", got)
	}
	step(1_100, 100)
	if got := s.Rates(0).Interfaces[0].Points; len(got) != 1 || got[0][1] != 8000 {
		t.Fatalf("after restart: %+v", got)
	}

	// VPP down: nothing, and not up.
	src.err = errors.New("no stats")
	s.sample(context.Background())
	if s.Up() || len(s.Rates(0).Interfaces) != 0 {
		t.Fatal("VPP down must empty the rates")
	}
}
