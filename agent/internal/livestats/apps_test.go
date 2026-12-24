package livestats

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/vppconn"
)

type appSrc struct {
	cs  []vppconn.AppCounter
	err error
}

func (a *appSrc) AppCounters(context.Context) ([]vppconn.AppCounter, error) { return a.cs, a.err }

func TestAppSampler(t *testing.T) {
	src := &appSrc{cs: []vppconn.AppCounter{{ID: 7, Name: "HTTP", Flows: 10, Packets: 100, Bytes: 10000}, {ID: 124, Name: "YouTube", Flows: 2, Packets: 50, Bytes: 50000}}}
	s := NewApps(src, 2*time.Second)
	now := time.Unix(1000, 0)
	s.now = func() time.Time { return now }
	s.sample(context.Background())
	if a := s.Apps(); !a.Available || len(a.Applications) != 2 || a.Applications[0].Name != "YouTube" || a.Applications[0].Bps != 0 {
		t.Fatalf("first = %+v", a)
	}
	now = now.Add(2 * time.Second)
	src.cs = []vppconn.AppCounter{{ID: 7, Name: "HTTP", Flows: 14, Packets: 300, Bytes: 260000}, {ID: 124, Name: "YouTube", Flows: 2, Packets: 60, Bytes: 60000}}
	s.sample(context.Background())
	a := s.Apps()
	if a.Applications[0].Name != "HTTP" || a.Applications[0].Bps != 1_000_000 || a.Applications[0].Pps != 100 || a.Applications[0].FlowsPerS != 2 || a.Applications[1].Bps != 40000 {
		t.Fatalf("rates = %+v", a.Applications)
	}
	// VPP restarted: counters went back; no negative rate.
	now = now.Add(2 * time.Second)
	src.cs = []vppconn.AppCounter{{ID: 7, Name: "HTTP", Flows: 1, Packets: 5, Bytes: 500}}
	s.sample(context.Background())
	if a := s.Apps(); len(a.Applications) != 1 || a.Applications[0].Bps != 0 {
		t.Fatalf("after restart = %+v", a)
	}
	src.err = errors.New("down")
	s.sample(context.Background())
	if a := s.Apps(); a.Available || len(a.Applications) != 0 {
		t.Fatalf("down = %+v", a)
	}
}
