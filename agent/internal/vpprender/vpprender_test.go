package vpprender

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"reflect"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
)

var ports = map[string]Port{"eth1": {}, "eth2": {Host: "ens5"}, "eth3": {Device: "TenGigabitEthernet3/0/0"}}

func demoConfig() *appconfig.Config {
	cfg := &appconfig.Config{}
	n := &cfg.Network
	n.VRFs = []appconfig.VRF{{Name: "guest", TableID: 10}}
	n.Interfaces = []appconfig.Interface{
		{Name: "mgmt0", IPConfig: appconfig.IPConfig{Management: true, Addresses: []string{"192.168.0.2/24"}}},
		{Name: "eth1", MAC: "02:00:00:00:00:01", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24", "2001:db8:1::1/64"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{DHCPClient: true, MTU: 9000}},
	}
	n.VLANs = []appconfig.VLAN{{Name: "eth1.20", Parent: "eth1", ID: 20, IPConfig: appconfig.IPConfig{VRF: "guest", Addresses: []string{"10.20.0.1/24"}}}}
	n.StaticRoutes = []appconfig.StaticRoute{
		{Prefix: "0.0.0.0/0", NextHop: "10.0.1.254"},
		{Prefix: "10.99.0.0/16", Blackhole: true, VRF: "guest", Metric: 5},
		{Prefix: "172.16.0.0/12", Interface: "mgmt0"},
	}
	return cfg
}

func TestCompile(t *testing.T) {
	st, probs := Compile(demoConfig(), ports)
	if len(probs) != 0 {
		t.Fatalf("problems: %v", probs)
	}
	if _, ok := st.Interfaces["mgmt0"]; ok {
		t.Fatal("management interface compiled into the data plane")
	}
	e1, e2, v := st.Interfaces["eth1"], st.Interfaces["eth2"], st.Interfaces["eth1.20"]
	if e1.Kind != KindDevice || e1.Port != "eth1" || e1.MTU != 1500 || !e1.Up || !e1.LCP || len(e1.Addresses) != 2 || e1.MAC != "02:00:00:00:00:01" {
		t.Fatalf("eth1: %+v", e1)
	}
	if e2.Kind != KindAFPacket || e2.Port != "ens5" || !e2.DHCP || e2.MTU != 9000 || len(e2.Addresses) != 0 {
		t.Fatalf("eth2: %+v", e2)
	}
	if v.Kind != KindVLAN || v.Parent != "eth1" || v.VLAN != 20 || v.Table != 10 || v.MTU != 1500 {
		t.Fatalf("vlan: %+v", v)
	}
	// A VLAN without its own MTU takes its parent's (the kernel holds it there).
	small := demoConfig()
	small.Network.Interfaces[1].MTU = 1400
	if st, _ := Compile(small, ports); st.Interfaces["eth1"].MTU != 1400 || st.Interfaces["eth1.20"].MTU != 1400 {
		t.Fatalf("vlan of a 1400 parent: %d", st.Interfaces["eth1.20"].MTU)
	}
	if len(st.Routes) != 2 || st.Tables[10] != "guest" {
		t.Fatalf("routes/tables: %+v %+v", st.Routes, st.Tables)
	}

	cfg := demoConfig()
	cfg.Network.Interfaces = append(cfg.Network.Interfaces, appconfig.Interface{Name: "eth9"})
	cfg.Network.Bonds = []appconfig.Bond{{Name: "bond0", Mode: appconfig.BondLACP, Members: []string{"eth3"}}}
	_, probs = Compile(cfg, ports)
	codes := []string{}
	for _, p := range probs {
		codes = append(codes, p.Path+" "+p.Code)
	}
	if strings.Join(codes, ",") != "/network/interfaces/3 dataplane.no_port,/network/bonds/0/members/0 dataplane.bad_member" {
		t.Fatalf("problems: %v", codes)
	}
}

func apply(t *testing.T, fake *FakeDataplane, cfg *appconfig.Config) []Op {
	t.Helper()
	want, probs := Compile(cfg, ports)
	if probs.HasErrors() {
		t.Fatalf("compile: %v", probs)
	}
	return applyState(t, fake, want)
}

// applyState applies a compiled state to the fake and checks that it converged.
func applyState(t *testing.T, fake *FakeDataplane, want *State) []Op {
	t.Helper()
	cur, _ := fake.Dump(context.Background())
	ops := Diff(cur, want)
	for _, op := range ops {
		if err := fake.Exec(context.Background(), op); err != nil {
			t.Fatalf("exec %s: %v\nplan:\n%s", op, err, plan(ops))
		}
	}
	after, _ := fake.Dump(context.Background())
	if again := Diff(after, want); len(again) != 0 {
		t.Fatalf("not converged, still:\n%s", plan(again))
	}
	return ops
}

func plan(ops []Op) string {
	var b strings.Builder
	for _, o := range ops {
		b.WriteString(o.String() + "\n")
	}
	return b.String()
}

func TestDiffOrderAndChanges(t *testing.T) {
	fake := NewFakeDataplane("eth1", "TenGigabitEthernet3/0/0")
	ops := apply(t, fake, demoConfig())
	if ops[0].Kind != OpAddTable || ops[len(ops)-1].Kind != OpAddRoute {
		t.Fatalf("order:\n%s", plan(ops))
	}

	// Move the VLAN to the default table, change its id and drop the VRF: re-create the
	// sub-interface, remove addresses before the table change, delete the table last.
	cfg := demoConfig()
	cfg.Network.VRFs = nil
	cfg.Network.VLANs[0].ID, cfg.Network.VLANs[0].VRF = 30, ""
	cfg.Network.StaticRoutes = cfg.Network.StaticRoutes[:1]
	cfg.Network.Interfaces[1].Addresses = []string{"10.0.1.1/24"}
	ops = apply(t, fake, cfg)
	if ops[len(ops)-1].Kind != OpDelTable {
		t.Fatalf("table not removed last:\n%s", plan(ops))
	}

	// Moving eth1 (with addresses and a child) to a new VRF.
	cfg.Network.VRFs = []appconfig.VRF{{Name: "red", TableID: 7}}
	cfg.Network.Interfaces[1].VRF = "red"
	cfg.Network.StaticRoutes[0].VRF = "red"
	apply(t, fake, cfg)

	// Back to the original and then to nothing at all.
	apply(t, fake, demoConfig())
	if ops := apply(t, fake, &appconfig.Config{}); len(ops) == 0 {
		t.Fatal("teardown did nothing")
	}
	if st, _ := fake.Dump(context.Background()); len(st.Interfaces)+len(st.Routes)+len(st.Tables) != 0 {
		t.Fatalf("left behind: %+v", st)
	}
}

// TestDiffRandomSequences applies random configurations in sequence; the strict fake refuses any
// misordered plan and every step must converge.
func TestDiffRandomSequences(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	random := func() *appconfig.Config {
		cfg := &appconfig.Config{}
		n := &cfg.Network
		vrfs := []string{""}
		for k := range rng.IntN(3) {
			name := fmt.Sprintf("v%d", k)
			n.VRFs = append(n.VRFs, appconfig.VRF{Name: name, TableID: uint32(10 + rng.IntN(4)*10 + k)})
			vrfs = append(vrfs, name)
		}
		var ifaces []string
		for _, name := range []string{"eth1", "eth2", "eth3"} {
			if rng.IntN(4) == 0 {
				continue
			}
			ip := appconfig.IPConfig{VRF: vrfs[rng.IntN(len(vrfs))], Disabled: rng.IntN(5) == 0, MTU: []int{0, 1500, 9000}[rng.IntN(3)]}
			if rng.IntN(5) == 0 {
				ip.DHCPClient = true
			} else {
				for a := range rng.IntN(3) {
					ip.Addresses = append(ip.Addresses, fmt.Sprintf("10.%d.%d.1/24", len(ifaces), a+rng.IntN(2)))
				}
			}
			n.Interfaces = append(n.Interfaces, appconfig.Interface{Name: name, IPConfig: ip})
			ifaces = append(ifaces, name)
		}
		var all []string
		all = append(all, ifaces...)
		for _, p := range ifaces {
			for range rng.IntN(3) {
				id := 10 + rng.IntN(4)
				name := fmt.Sprintf("%s.%d", p, id)
				dup := false
				for _, v := range n.VLANs {
					dup = dup || v.Name == name
				}
				if dup {
					continue
				}
				n.VLANs = append(n.VLANs, appconfig.VLAN{Name: name, Parent: p, ID: id,
					IPConfig: appconfig.IPConfig{VRF: vrfs[rng.IntN(len(vrfs))], Addresses: []string{fmt.Sprintf("10.100.%d.1/24", id)}}})
				all = append(all, name)
			}
		}
		for k := range rng.IntN(4) {
			r := appconfig.StaticRoute{Prefix: fmt.Sprintf("192.168.%d.0/24", k), VRF: vrfs[rng.IntN(len(vrfs))], Metric: rng.IntN(3)}
			switch {
			case len(all) > 0 && rng.IntN(2) == 0:
				r.Interface = all[rng.IntN(len(all))]
			case rng.IntN(2) == 0:
				r.Blackhole = true
			default:
				r.NextHop = fmt.Sprintf("10.0.0.%d", 1+rng.IntN(3))
			}
			n.StaticRoutes = append(n.StaticRoutes, r)
		}
		return cfg
	}
	fake := NewFakeDataplane("eth1", "TenGigabitEthernet3/0/0")
	for step := range 400 {
		cfg := random()
		t.Run(fmt.Sprint(step), func(t *testing.T) { apply(t, fake, cfg) })
		if t.Failed() {
			return
		}
	}
}

func TestRenderer(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "TenGigabitEthernet3/0/0")
	connected := false
	var drifted []Op
	r := New(Options{Ports: ports, OnDrift: func(ops []Op) { drifted = ops },
		Dataplane: func() (Dataplane, error) {
			if !connected {
				return nil, ErrUnavailable
			}
			return fake, nil
		}})

	if probs, _ := r.DryRun(ctx, demoConfig()); len(probs) != 0 {
		t.Fatalf("dry run: %v", probs)
	}
	err := r.Apply(ctx, demoConfig(), nil)
	var probs appconfig.Problems
	if !errors.As(err, &probs) || probs[0].Code != "dataplane.unavailable" {
		t.Fatalf("apply while VPP is down: %v", err)
	}
	connected = true
	if err := r.Apply(ctx, demoConfig(), nil); err != nil {
		t.Fatal(err)
	}
	if st := r.Status(); st.Operations == 0 || st.LastError != "" {
		t.Fatalf("status: %+v", st)
	}

	// A failure mid-way returns an error; re-applying the previous document converges back.
	next := demoConfig()
	next.Network.Interfaces[1].Addresses = []string{"10.0.1.1/24", "10.0.9.1/24"}
	fake.FailOn = "add-address eth1 10.0.9.1/24"
	if err := r.Apply(ctx, next, demoConfig()); err == nil || !strings.Contains(err.Error(), "injected") {
		t.Fatalf("expected failure: %v", err)
	}
	fake.FailOn = ""
	if err := r.Apply(ctx, demoConfig(), next); err != nil {
		t.Fatal(err)
	}

	// VPP restart: the connect hook's resync rebuilds everything.
	fake.Reset()
	if ops, err := r.Resync(ctx); err != nil || len(ops) == 0 {
		t.Fatalf("resync after restart: %d %v", len(ops), err)
	}
	// Drift behind the agent's back is found and repaired.
	fake.Mutate(func(s *State) {
		i := s.Interfaces["eth1"]
		i.Up = false
		s.Interfaces["eth1"] = i
	})
	r.checkDrift(ctx)
	if len(drifted) != 1 || drifted[0].Kind != OpSetInterface || r.Status().DriftRepairs != 1 {
		t.Fatalf("drift: %v %+v", drifted, r.Status())
	}
	got, _ := fake.Dump(ctx)
	want, _ := Compile(demoConfig(), ports)
	if !reflect.DeepEqual(got.Interfaces["eth1"], want.Interfaces["eth1"]) {
		t.Fatalf("eth1 after repair: %+v", got.Interfaces["eth1"])
	}
	// No drift: nothing happens.
	drifted = nil
	r.checkDrift(ctx)
	if drifted != nil {
		t.Fatalf("spurious drift: %v", drifted)
	}
}
