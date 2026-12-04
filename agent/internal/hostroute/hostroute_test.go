package hostroute

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

type fakeTable struct {
	routes []Route
	ops    []string
	fail   map[string]bool // routes (String) whose add fails
}

func (f *fakeTable) List() ([]Route, error) { return slices.Clone(f.routes), nil }
func (f *fakeTable) Add(r Route) error {
	if f.fail[r.String()] {
		return errors.New("no such device")
	}
	f.ops = append(f.ops, "add "+r.String())
	f.routes = append(f.routes, r)
	return nil
}
func (f *fakeTable) Del(r Route) error {
	f.ops = append(f.ops, "del "+r.String())
	f.routes = slices.DeleteFunc(f.routes, func(x Route) bool { return compare(x, r) == 0 })
	return nil
}

var (
	def = Route{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("100.64.0.1"), Dev: "pppoe0", Metric: 1}
	lan = Route{Prefix: netip.MustParsePrefix("10.20.0.0/16"), Gateway: netip.MustParseAddr("10.0.1.254"), Metric: 1}
	bh  = Route{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Blackhole: true, Metric: 1}
)

func TestSync(t *testing.T) {
	f := &fakeTable{}
	if err := Sync(f, []Route{lan, def, bh, def}); err != nil {
		t.Fatal(err)
	}
	if len(f.routes) != 3 {
		t.Fatalf("duplicates not removed: %v", f.routes)
	}
	f.ops = nil
	if err := Sync(f, []Route{def, bh, lan}); err != nil || len(f.ops) != 0 {
		t.Fatalf("second sync changed %v (%v)", f.ops, err)
	}

	// A new preference replaces the route; a removed one goes; deletes come first.
	moved := lan
	moved.Metric = 5
	if err := Sync(f, []Route{def, moved}); err != nil {
		t.Fatal(err)
	}
	want := []string{"del 10.20.0.0/16 via 10.0.1.254 metric 1", "del blackhole 192.0.2.0/24 metric 1", "add 10.20.0.0/16 via 10.0.1.254 metric 5"}
	if !slices.Equal(f.ops, want) {
		t.Fatalf("ops %q, want %q", f.ops, want)
	}

	// A failed add does not stop the others and is reported; the next sync retries it.
	f = &fakeTable{fail: map[string]bool{def.String(): true}}
	err := Sync(f, []Route{def, lan})
	if err == nil || len(f.routes) != 1 {
		t.Fatalf("err %v routes %v", err, f.routes)
	}
	delete(f.fail, def.String())
	if err := Sync(f, []Route{def, lan}); err != nil || len(f.routes) != 2 {
		t.Fatalf("retry: %v %v", err, f.routes)
	}
}

func TestDiffMasksPrefixes(t *testing.T) {
	a := Route{Prefix: netip.MustParsePrefix("10.20.1.1/16"), Dev: "eth1", Metric: 1}
	b := Route{Prefix: netip.MustParsePrefix("10.20.0.0/16"), Dev: "eth1", Metric: 1}
	if del, add := Diff([]Route{a}, []Route{b}); len(del)+len(add) != 0 {
		t.Fatalf("del %v add %v", del, add)
	}
}
