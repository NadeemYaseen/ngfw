package vpprender

import (
	"net/netip"
	"slices"
	"sync"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

func TestAccessChanges(t *testing.T) {
	p := netip.MustParsePrefix
	on := func(ps ...string) AccessState {
		s := AccessState{On: true}
		for _, x := range ps {
			s.Allowed = append(s.Allowed, p(x))
		}
		return s
	}
	str := func(as []netip.Addr) []string {
		var out []string
		for _, a := range as {
			out = append(out, a.String())
		}
		return out
	}
	for _, c := range []struct {
		name          string
		before, after AccessState
		known         bool
		cut, uncut    []string
		all           bool
	}{
		{"revoked", on("10.0.1.5/32", "10.0.1.6/32"), on("10.0.1.6/32"), true, []string{"10.0.1.5"}, nil, false},
		{"approved again", on("10.0.1.6/32"), on("10.0.1.5/32", "10.0.1.6/32"), true, nil, []string{"10.0.1.5"}, false},
		{"IPv6 sign-out", on("fd00::5/128"), on(), true, []string{"fd00::5"}, nil, false},
		{"now inside an exempt network", on("10.0.1.5/32"), on("10.0.1.0/28"), true, nil, nil, false},
		{"an exempt network removed: not a device", on("10.0.9.0/24"), on(), true, nil, nil, false},
		{"unchanged", on("10.0.1.5/32"), on("10.0.1.5/32"), true, nil, nil, false},
		{"access control turned on", AccessState{}, on("10.0.1.5/32"), true, nil, []string{"10.0.1.5"}, false},
		{"access control turned off", on("10.0.1.5/32"), AccessState{}, true, nil, nil, true},
		{"stays off", AccessState{}, AccessState{}, true, nil, nil, false},
		{"first reconcile, on", AccessState{}, on("10.0.1.5/32"), false, nil, []string{"10.0.1.5"}, false},
		{"first reconcile, off", AccessState{}, AccessState{}, false, nil, nil, true},
	} {
		cut, uncut, all := AccessChanges(c.before, c.after, c.known)
		if !slices.Equal(str(cut), c.cut) || !slices.Equal(str(uncut), c.uncut) || all != c.all {
			t.Errorf("%s: cut %v uncut %v all %v, want %v %v %v", c.name, cut, uncut, all, c.cut, c.uncut, c.all)
		}
	}
}

// TestRendererCutsRevokedDevice: once a device's authorization ends, the reconcile that
// restricts it also ends its established flows in gdpi, keeping those with the appliance's own
// addresses (ADR-0169); a device still authorized, or access control turned off, cuts nothing.
func TestRendererCutsRevokedDevice(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	var mu sync.Mutex
	authorized := []netip.Addr{netip.MustParseAddr("10.0.1.5"), netip.MustParseAddr("10.0.1.6")}
	set := func(as ...string) {
		mu.Lock()
		defer mu.Unlock()
		authorized = nil
		for _, a := range as {
			authorized = append(authorized, netip.MustParseAddr(a))
		}
	}
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }, Authorized: func() []netip.Addr {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(authorized)
	}})
	cfg := fwConfig()
	cfg.Identity = &appconfig.Identity{AccessControl: &appconfig.AccessControl{Zones: []string{"lan"}, Mode: appconfig.AccessApproval}}
	ops := func(kind OpKind) []Op {
		var out []Op
		for _, op := range fake.Ops {
			if op.Kind == kind {
				out = append(out, op)
			}
		}
		return out
	}
	cuts := func() []Op {
		out := ops(OpCutAddr)
		fake.Ops = nil
		return out
	}
	if err := r.Apply(t.Context(), cfg, nil); err != nil {
		t.Fatal(err)
	}
	// The first reconcile removes any cut of the allowed devices (the agent may have restarted).
	if u := ops(OpUncutAddr); len(u) != 2 {
		t.Fatalf("first apply: uncuts %v", u)
	}
	if c := cuts(); len(c) != 0 {
		t.Fatalf("first apply cut %v", c)
	}
	set("10.0.1.6")
	if _, err := r.Resync(t.Context()); err != nil {
		t.Fatal(err)
	}
	c := cuts()
	if len(c) != 1 || c[0].Cut != netip.MustParseAddr("10.0.1.5") {
		t.Fatalf("revocation: cuts %v", c)
	}
	for _, own := range []string{"10.0.1.1", "10.20.0.1", "192.0.2.1"} {
		if !slices.Contains(c[0].Keep, netip.MustParseAddr(own)) {
			t.Errorf("the appliance's %s is not kept: %v", own, c[0].Keep)
		}
	}
	if _, err := r.Resync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if c := cuts(); len(c) != 0 {
		t.Fatalf("nothing changed, yet cuts %v", c)
	}
	set("10.0.1.5", "10.0.1.6")
	if _, err := r.Resync(t.Context()); err != nil {
		t.Fatal(err)
	}
	if u := ops(OpUncutAddr); len(u) != 1 || u[0].Cut != netip.MustParseAddr("10.0.1.5") {
		t.Fatalf("approved again: uncuts %v", u)
	}
	fake.Ops = nil
	off := fwConfig()
	if err := r.Apply(t.Context(), off, nil); err != nil {
		t.Fatal(err)
	}
	if u := ops(OpUncutAddr); len(u) != 1 || u[0].Cut.IsValid() {
		t.Fatalf("access control turned off: uncuts %v", u)
	}
	if c := cuts(); len(c) != 0 {
		t.Fatalf("access control turned off: cuts %v", c)
	}
}
