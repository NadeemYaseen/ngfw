package vpprender

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// queueOf looks an address up in a compiled queue table as gdpi does: the longest prefix.
func queueOf(table map[netip.Prefix]uint16, a string) (uint16, bool) {
	addr := netip.MustParseAddr(a)
	for bits := 32; bits >= 0; bits-- {
		p, _ := addr.Prefix(bits)
		if c, ok := table[p]; ok {
			return c, true
		}
	}
	return 0, false
}

func queueConfig() *appconfig.Config {
	cfg := fwConfig()
	cfg.Identity = &appconfig.Identity{RADIUSAccounting: &appconfig.RADIUSAccounting{Clients: []appconfig.RADIUSClient{{Address: "10.0.1.5", Secret: "secret://wlc"}}}}
	cfg.Policy.Queues = []policy.Queue{
		{Name: "lan", Enabled: true, Addresses: []string{policy.AnyClient}, Zones: []string{"lan"}, DownloadKbps: 10000, UploadKbps: 2000},
		{Name: "admins", Enabled: true, Addresses: []string{"admins"}, DownloadKbps: 50000, Per: policy.QueueShared},
		{Name: "boss", Enabled: true, Users: []string{"boss"}, DownloadKbps: 100000, Per: policy.QueuePerUser},
		{Name: "off", Enabled: false, Addresses: []string{"web"}, DownloadKbps: 1},
	}
	return cfg
}

var bossAt = func(names []string) []netip.Addr {
	if slices.Contains(names, "boss") {
		return []netip.Addr{netip.MustParseAddr("10.0.1.20"), netip.MustParseAddr("10.30.0.9")}
	}
	return nil
}

// TestQueuesCompile checks ADR-0066 §1: a class per enabled queue after the rules' classes,
// and a table where the most specific target wins: a user over an address range over the
// zone's networks.
func TestQueuesCompile(t *testing.T) {
	cfg := queueConfig()
	cfg.Policy.Rules[0].RateLimitKbps = 30000 // one rule class first
	st, probs := CompileWith(cfg, fwPorts, CompileOptions{Users: bossAt})
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if len(st.QoS.Classes) != 4 || len(st.QoS.QueueClass) != 3 {
		t.Fatalf("classes %+v queues %v", st.QoS.Classes, st.QoS.QueueClass)
	}
	lan, admins, boss := st.QoS.QueueClass["lan"], st.QoS.QueueClass["admins"], st.QoS.QueueClass["boss"]
	if lan != 1 || admins != 2 || boss != 3 {
		t.Fatalf("queue classes after the rule class: %v", st.QoS.QueueClass)
	}
	if c := st.QoS.Classes[lan]; c.Name != "queue lan" || c.Per != QoSPerClient || c.DownKbps != 10000 || c.UpKbps != 2000 || c.DSCP != NoDSCP {
		t.Fatalf("lan class: %+v", c)
	}
	if st.QoS.Classes[admins].Per != QoSPerRule || st.QoS.Classes[boss].Per != QoSPerUser {
		t.Fatalf("scopes: %+v", st.QoS.Classes)
	}
	for _, c := range []struct {
		addr string
		want uint16
		ok   bool
	}{
		{"10.0.1.50", lan, true},    // the LAN subnet
		{"10.77.0.1", lan, true},    // behind the LAN's core router (10.0.0.0/8 route)
		{"10.0.1.15", admins, true}, // in the admins range
		{"10.0.1.20", boss, true},   // in the range too, but the boss is logged in there
		{"10.30.0.9", boss, true},
		{"10.20.0.10", 0, false}, // DMZ: no queue (the disabled one would cover it)
		{"8.8.8.8", 0, false},
	} {
		if got, ok := queueOf(st.QoS.Queues, c.addr); ok != c.ok || got != c.want {
			t.Errorf("%s: queue class %d %t, want %d %t", c.addr, got, ok, c.want, c.ok)
		}
	}

	// Two queues naming the same network: refused, naming both.
	cfg = queueConfig()
	cfg.Policy.Queues = append(cfg.Policy.Queues, policy.Queue{Name: "lan2", Enabled: true, Addresses: []string{policy.AnyClient}, Zones: []string{"lan"}, DownloadKbps: 1})
	_, probs = CompileWith(cfg, fwPorts, CompileOptions{Users: bossAt})
	if !slices.ContainsFunc(probs, func(p appconfig.Problem) bool {
		return p.Code == "dataplane.queue_overlap" && strings.Contains(p.Message, `"lan" and "lan2"`) && p.Path == "/policy/queues/4"
	}) {
		t.Fatalf("overlap: %v", probs)
	}

	// The WAN zone holds the default route: a warning, not an error.
	cfg = queueConfig()
	cfg.Policy.Queues[0].Zones = []string{"wan"}
	_, probs = CompileWith(cfg, fwPorts, CompileOptions{Users: bossAt})
	if probs.HasErrors() || !slices.ContainsFunc(probs, func(p appconfig.Problem) bool { return p.Code == "dataplane.queue_internet" }) {
		t.Fatalf("wan zone: %v", probs)
	}

	// Users without an identity source: a warning.
	cfg = queueConfig()
	cfg.Identity = nil
	_, probs = CompileWith(cfg, fwPorts, CompileOptions{})
	if !slices.ContainsFunc(probs, func(p appconfig.Problem) bool { return p.Code == "dataplane.queue_no_identity" }) {
		t.Fatalf("no identity: %v", probs)
	}

	// Without DPI: a warning, nothing programmed.
	cfg = queueConfig()
	cfg.Security.DPI.Disabled = true
	st, probs = CompileWith(cfg, fwPorts, CompileOptions{Users: bossAt})
	if st.QoS.used() || len(st.QoS.Queues) != 0 || !slices.ContainsFunc(probs, func(p appconfig.Problem) bool {
		return p.Code == "dataplane.not_enforced" && p.Path == "/policy/queues"
	}) {
		t.Fatalf("without DPI: %+v %v", st.QoS, probs)
	}
}

// TestQueuesReconcile applies queues to the fake data plane: the table after its classes,
// before classes it stops using are deleted (the fake, like gdpi, refuses that order), and
// lowered when gdpi predates queues.
func TestQueuesReconcile(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	apply := func(cfg *appconfig.Config) []Op {
		t.Helper()
		want, probs := CompileWith(cfg, fwPorts, CompileOptions{Users: bossAt})
		if probs.HasErrors() {
			t.Fatal(probs)
		}
		cur, _ := fake.Dump(t.Context())
		lowerQoS(want, cur.NoDPI || cur.NoQoS)
		lowerQueues(want, cur.NoQueues)
		ops := Diff(cur, want)
		for _, op := range ops {
			if err := fake.Exec(t.Context(), op); err != nil {
				t.Fatalf("%s: %v\n%s", op, err, plan(ops))
			}
		}
		after, _ := fake.Dump(t.Context())
		if again := Diff(after, want); len(again) != 0 {
			t.Fatalf("not converged:\n%s", plan(again))
		}
		return ops
	}
	cfg := queueConfig()
	ops := apply(cfg)
	set := slices.IndexFunc(ops, func(o Op) bool { return o.Kind == OpSetQueues })
	if set < 0 || slices.IndexFunc(ops, func(o Op) bool { return o.Kind == OpSetQoSClass }) > set {
		t.Fatalf("queue table after its classes:\n%s", plan(ops))
	}
	// A rate change changes the class in place; the table stays.
	cfg.Policy.Queues[0].DownloadKbps = 20000
	if ops = apply(cfg); len(ops) != 1 || ops[0].Kind != OpSetQoSClass {
		t.Fatalf("rate change:\n%s", plan(ops))
	}
	// A queue removed: the table first, then its class.
	cfg.Policy.Queues = cfg.Policy.Queues[:2]
	ops = apply(cfg)
	set = slices.IndexFunc(ops, func(o Op) bool { return o.Kind == OpSetQueues })
	del := slices.IndexFunc(ops, func(o Op) bool { return o.Kind == OpDelQoSClass })
	if set < 0 || del < 0 || del < set {
		t.Fatalf("removal order:\n%s", plan(ops))
	}
	// No queues: table and classes gone.
	cfg.Policy.Queues = nil
	apply(cfg)
	if st, _ := fake.Dump(t.Context()); st.QoS.used() || len(st.QoS.Queues) != 0 {
		t.Fatalf("queues left: %+v", st.QoS)
	}
	// A gdpi without queues: nothing programmed for them, rules' limits still are.
	fake.Mutate(func(s *State) { s.NoQueues = true })
	cfg = queueConfig()
	cfg.Policy.Rules[0].RateLimitKbps = 1000
	ops = apply(cfg)
	if slices.ContainsFunc(ops, func(o Op) bool { return o.Kind == OpSetQueues }) ||
		slices.ContainsFunc(ops, func(o Op) bool { return o.Kind == OpSetQoSClass && strings.HasPrefix(o.QoSClass.Name, "queue ") }) ||
		!slices.ContainsFunc(ops, func(o Op) bool { return o.Kind == OpSetQoSClass }) {
		t.Fatalf("lowered queues:\n%s", plan(ops))
	}
}

// TestQueueOf answers which queue a client gets from the last applied configuration, as gdpi
// looks it up, and names the queue classes.
func TestQueueOf(t *testing.T) {
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }, Users: bossAt})
	if r.QueueOf(netip.MustParseAddr("10.0.1.50")) != "" {
		t.Fatal("a queue before any configuration")
	}
	if err := r.Apply(t.Context(), queueConfig(), nil); err != nil {
		t.Fatal(err)
	}
	for addr, want := range map[string]string{"10.0.1.50": "lan", "::ffff:10.0.1.15": "admins", "10.0.1.20": "boss", "10.20.0.10": "", "fd00::1": ""} {
		if got := r.QueueOf(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s: queue %q, want %q", addr, got, want)
		}
	}
	names := r.QueueClasses()
	if len(names) != 3 || names[0] != "lan" || names[2] != "boss" {
		t.Fatalf("queue classes: %v", names)
	}
}

// TestQueuesDevices: a queue by MAC object covers the device's addresses; a device overrides an
// address range, a logged-in user overrides the device, and devices never make a commit fail
// (two queues for one device: the first wins).
func TestQueuesDevices(t *testing.T) {
	cfg := queueConfig()
	cfg.Policy.AddressObjects = append(cfg.Policy.AddressObjects,
		policy.AddressObject{Name: "tv", Type: policy.AddressMAC, Values: []string{"02:00:00:00:00:0a"}},
		policy.AddressObject{Name: "devices", Type: policy.AddressGroup, Members: []string{"tv", "admins"}})
	cfg.Policy.Queues = append(cfg.Policy.Queues,
		policy.Queue{Name: "tv", Enabled: true, Addresses: []string{"tv"}, DownloadKbps: 4000},
		policy.Queue{Name: "tv2", Enabled: true, Addresses: []string{"tv"}, DownloadKbps: 1000})
	mac := func(m string) []netip.Addr {
		if m == "02:00:00:00:00:0a" {
			return []netip.Addr{netip.MustParseAddr("10.0.1.15"), netip.MustParseAddr("10.0.1.20")}
		}
		return nil
	}
	st, probs := CompileWith(cfg, fwPorts, CompileOptions{Users: bossAt, MAC: mac})
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	tv, boss, admins := st.QoS.QueueClass["tv"], st.QoS.QueueClass["boss"], st.QoS.QueueClass["admins"]
	for addr, want := range map[string]uint16{"10.0.1.15": tv, "10.0.1.20": boss, "10.0.1.16": admins} {
		if got, ok := queueOf(st.QoS.Queues, addr); !ok || got != want {
			t.Errorf("%s: class %d, want %d", addr, got, want)
		}
	}
	// In a group with static members, the group's static part stays static.
	cfg.Policy.Queues[1].Addresses = []string{"devices"}
	cfg.Policy.Queues = cfg.Policy.Queues[:4]
	st, probs = CompileWith(cfg, fwPorts, CompileOptions{Users: bossAt, MAC: mac})
	if probs.HasErrors() {
		t.Fatal(probs)
	}
	if got, _ := queueOf(st.QoS.Queues, "10.0.1.16"); got != st.QoS.QueueClass["admins"] {
		t.Errorf("group: 10.0.1.16 in class %d", got)
	}
}
