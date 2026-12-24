package hostroute

import (
	"errors"
	"net/netip"
	"slices"
	"testing"
)

type fakeTable struct {
	routes []Route
	rules  []Rule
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

func (f *fakeTable) Rules() ([]Rule, error) { return slices.Clone(f.rules), nil }
func (f *fakeTable) AddRule(r Rule) error {
	f.ops = append(f.ops, "add "+r.String())
	f.rules = append(f.rules, r)
	return nil
}
func (f *fakeTable) DelRule(r Rule) error {
	f.ops = append(f.ops, "del "+r.String())
	f.rules = slices.DeleteFunc(f.rules, func(x Rule) bool { return x == r })
	return nil
}

var (
	def = Route{Prefix: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("100.64.0.1"), Dev: "pppoe0", Metric: 1}
	lan = Route{Prefix: netip.MustParsePrefix("10.20.0.0/16"), Gateway: netip.MustParseAddr("10.0.1.254"), Metric: 1}
	bh  = Route{Prefix: netip.MustParsePrefix("192.0.2.0/24"), Blackhole: true, Metric: 1}
)

func TestSync(t *testing.T) {
	f := &fakeTable{}
	if err := Sync(f, []Route{lan, def, bh, def}, nil); err != nil {
		t.Fatal(err)
	}
	if len(f.routes) != 3 {
		t.Fatalf("duplicates not removed: %v", f.routes)
	}
	f.ops = nil
	if err := Sync(f, []Route{def, bh, lan}, nil); err != nil || len(f.ops) != 0 {
		t.Fatalf("second sync changed %v (%v)", f.ops, err)
	}

	// A new preference replaces the route; a removed one goes; deletes come first.
	moved := lan
	moved.Metric = 5
	if err := Sync(f, []Route{def, moved}, nil); err != nil {
		t.Fatal(err)
	}
	want := []string{"del 10.20.0.0/16 via 10.0.1.254 metric 1", "del blackhole 192.0.2.0/24 metric 1", "add 10.20.0.0/16 via 10.0.1.254 metric 5"}
	if !slices.Equal(f.ops, want) {
		t.Fatalf("ops %q, want %q", f.ops, want)
	}

	// A failed add does not stop the others and is reported; the next sync retries it.
	f = &fakeTable{fail: map[string]bool{def.String(): true}}
	err := Sync(f, []Route{def, lan}, nil)
	if err == nil || len(f.routes) != 1 {
		t.Fatalf("err %v routes %v", err, f.routes)
	}
	delete(f.fail, def.String())
	if err := Sync(f, []Route{def, lan}, nil); err != nil || len(f.routes) != 2 {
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

// A multi-WAN link's table and source rule (ADR-0073 §2): the rule goes after the routes, and
// before them when removed.
func TestSyncLinkTable(t *testing.T) {
	link := Route{Table: 0x47571234, Prefix: netip.MustParsePrefix("0.0.0.0/0"), Gateway: netip.MustParseAddr("192.0.2.254"), Dev: "eth2", Metric: 1}
	rule := Rule{Src: netip.MustParseAddr("192.0.2.1"), Table: 0x47571234}
	f := &fakeTable{}
	if err := Sync(f, []Route{def, link}, []Rule{rule, rule}); err != nil {
		t.Fatal(err)
	}
	want := []string{"add 0.0.0.0/0 via 100.64.0.1 dev pppoe0 metric 1", "add 0.0.0.0/0 via 192.0.2.254 dev eth2 metric 1 table 1196888628", "add from 192.0.2.1 lookup 1196888628"}
	if !slices.Equal(f.ops, want) {
		t.Fatalf("ops %q, want %q", f.ops, want)
	}
	f.ops = nil
	if err := Sync(f, []Route{def, link}, []Rule{rule}); err != nil || len(f.ops) != 0 {
		t.Fatalf("second sync changed %v (%v)", f.ops, err)
	}
	if err := Sync(f, []Route{def}, nil); err != nil {
		t.Fatal(err)
	}
	want = []string{"del from 192.0.2.1 lookup 1196888628", "del 0.0.0.0/0 via 192.0.2.254 dev eth2 metric 1 table 1196888628"}
	if !slices.Equal(f.ops, want) {
		t.Fatalf("ops %q, want %q", f.ops, want)
	}
}

func TestTunnelRules(t *testing.T) {
	f := &fakeTable{}
	in := Rule{IIF: "ovpn0", Table: 1194}
	bh := Rule{IIF: "ovpn0", Blackhole: true}
	def := Route{Table: 1194, Prefix: netip.MustParsePrefix("0.0.0.0/0"), Dev: "gc-ovpn0", Metric: 1}
	if err := Sync(f, []Route{def}, []Rule{bh, in}); err != nil {
		t.Fatal(err)
	}
	if len(f.rules) != 2 || in.priority() != RulePriority || bh.priority() != RulePriority+1 {
		t.Fatalf("rules %v", f.rules)
	}
	if got := bh.String(); got != "iif ovpn0 blackhole" {
		t.Fatalf("String %q", got)
	}
	// Removing the server removes both.
	if err := Sync(f, nil, nil); err != nil || len(f.rules) != 0 {
		t.Fatalf("left %v (%v)", f.rules, err)
	}
}
