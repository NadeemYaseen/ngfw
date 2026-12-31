package alertblock

import (
	"context"
	"net/netip"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/eve"
	"github.com/gencore/ngfw/pkg/appconfig"
)

type fakeVPP struct {
	mu      sync.Mutex
	flows   map[string]uint8 // "src>dst" → profile of a tracked flow
	blocked map[string]bool
	addrs   map[netip.Addr]bool
	own     []netip.Addr
	calls   int
}

func newFake() *fakeVPP {
	return &fakeVPP{flows: map[string]uint8{}, blocked: map[string]bool{}, addrs: map[netip.Addr]bool{}}
}

func fk(src, dst netip.Addr, sport, dport uint16) string {
	a, b := netip.AddrPortFrom(src, sport).String(), netip.AddrPortFrom(dst, dport).String()
	if a > b {
		a, b = b, a
	}
	return a + ">" + b
}

func (f *fakeVPP) FlowBlock(_ context.Context, _ uint8, src, dst netip.Addr, sport, dport uint16, mask uint64) (bool, bool, uint8, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	k := fk(src, dst, sport, dport)
	p, ok := f.flows[k]
	if !ok {
		return false, false, 0xff, nil
	}
	if f.blocked[k] {
		return true, true, p, nil
	}
	if p < 64 && mask&(1<<p) != 0 {
		f.blocked[k] = true
		return true, true, p, nil
	}
	return true, false, p, nil
}

func (f *fakeVPP) AddrBlock(_ context.Context, a netip.Addr, add bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if add {
		f.addrs[a] = true
	} else {
		delete(f.addrs, a)
	}
	return nil
}

func (f *fakeVPP) AddrBlocks(context.Context) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []netip.Addr
	for a := range f.addrs {
		out = append(out, a)
	}
	return out, nil
}

func (f *fakeVPP) OwnAddresses(context.Context) ([]netip.Addr, error) { return f.own, nil }

var (
	client  = netip.MustParseAddr("192.168.1.10")
	server  = netip.MustParseAddr("203.0.113.5")
	wanAddr = netip.MustParseAddr("198.51.100.2")
)

func config(profiles ...appconfig.IPSProfile) *appconfig.Config {
	c := &appconfig.Config{}
	c.Security.IPSProfiles = profiles
	return c
}

type harness struct {
	b      *Blocker
	vpp    *fakeVPP
	now    time.Time
	cfg    *appconfig.Config
	audits []string
}

func newHarness(t *testing.T, cfg *appconfig.Config) *harness {
	h := &harness{vpp: newFake(), now: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC), cfg: cfg}
	h.vpp.own = []netip.Addr{wanAddr}
	h.b = New(Options{VPP: func() VPP { return h.vpp }, Config: func() *appconfig.Config { return h.cfg },
		StateFile: filepath.Join(t.TempDir(), "alertblock.json"), Now: func() time.Time { return h.now }})
	h.b.SetAudit(func(action, target string, _ any) { h.audits = append(h.audits, action+" "+target) })
	return h
}

func ev(src, dst netip.Addr, sport, dport uint16, sev uint8, cat string) *eve.Event {
	return &eve.Event{EventType: "alert", Proto: "TCP", SrcIP: src.String(), DestIP: dst.String(), SrcPort: sport, DestPort: dport,
		Alert: &eve.Alert{Severity: sev, Category: cat, Signature: "test sig", SignatureID: 9000001}}
}

// alert handles one alert synchronously, as Run does.
func (h *harness) alert(e *eve.Event) {
	a, ok := parse(e)
	if !ok {
		return
	}
	h.b.handle(context.Background(), a)
}

func TestMask(t *testing.T) {
	ps := []appconfig.IPSProfile{
		{Name: "off"},
		{Name: "high", Block: appconfig.AlertBlock{OnSeverity: 1}},
		{Name: "med", Block: appconfig.AlertBlock{OnSeverity: 2, Categories: []string{"Malware Command and Control Activity Detected"}}},
	}
	for _, c := range []struct {
		sev  uint8
		cat  string
		want uint64
	}{
		{1, "x", 0b010},
		{1, "malware command and control activity detected", 0b110},
		{2, "Malware Command and Control Activity Detected", 0b100},
		{3, "Malware Command and Control Activity Detected", 0},
		{0, "x", 0},
	} {
		if got := Mask(ps, c.sev, c.cat); got != c.want {
			t.Errorf("Mask(sev %d, %q) = %b, want %b", c.sev, c.cat, got, c.want)
		}
	}
}

func TestBlocksFlowAndSource(t *testing.T) {
	h := newHarness(t, config(
		appconfig.IPSProfile{Name: "watch", Mode: "ids"},
		appconfig.IPSProfile{Name: "guard", Mode: "ids", Block: appconfig.AlertBlock{OnSeverity: 2, Address: "source", AddressMinutes: 30}},
	))
	h.vpp.flows[fk(server, client, 443, 50000)] = 1
	h.alert(ev(server, client, 443, 50000, 1, "x"))
	s := h.b.Snapshot()
	if s.Stats.FlowsBlocked != 1 || len(s.Flows) != 1 || s.Flows[0].Profile != "guard" {
		t.Fatalf("flow not blocked: %+v", s)
	}
	if len(s.Addresses) != 1 || s.Addresses[0].Addr != server || !s.Addresses[0].Until.Equal(h.now.Add(30*time.Minute)) {
		t.Fatalf("addresses = %+v", s.Addresses)
	}
	if !h.vpp.addrs[server] {
		t.Fatal("address not in VPP")
	}
	// The same flow again: not sent.
	calls := h.vpp.calls
	h.alert(ev(client, server, 50000, 443, 1, "x"))
	if h.vpp.calls != calls || h.b.Snapshot().Stats.Duplicates != 1 {
		t.Fatalf("duplicate alert was sent: calls %d→%d", calls, h.vpp.calls)
	}
	if !slices.Contains(h.audits, "ids.block_address "+server.String()) {
		t.Fatalf("audits = %v", h.audits)
	}
}

func TestProfileNotBlocking(t *testing.T) {
	h := newHarness(t, config(
		appconfig.IPSProfile{Name: "watch", Mode: "ids"},
		appconfig.IPSProfile{Name: "guard", Mode: "ids", Block: appconfig.AlertBlock{OnSeverity: 1, Address: "both"}},
	))
	h.vpp.flows[fk(server, client, 443, 50000)] = 0 // the flow is in "watch"
	h.alert(ev(server, client, 443, 50000, 1, "x"))
	s := h.b.Snapshot()
	if s.Stats.FlowsBlocked != 0 || s.Stats.OtherProfile != 1 || len(s.Addresses) != 0 {
		t.Fatalf("snapshot = %+v", s)
	}
	// Severity below the policy: not even sent.
	h.alert(ev(client, wanAddr, 1, 2, 3, "x"))
	if h.vpp.calls != 1 {
		t.Fatalf("calls = %d", h.vpp.calls)
	}
}

func TestExceptionsAndOwnAddresses(t *testing.T) {
	cfg := config(appconfig.IPSProfile{Name: "guard", Mode: "ids", Block: appconfig.AlertBlock{OnSeverity: 1, Address: "both"}})
	cfg.Security.BlockExceptions = []string{"10.0.0.0/8", "203.0.113.99"}
	h := newHarness(t, cfg)
	ex := netip.MustParseAddr("10.1.2.3")
	h.vpp.flows[fk(ex, server, 1000, 80)] = 0
	h.alert(ev(ex, server, 1000, 80, 1, "x"))
	if s := h.b.Snapshot(); s.Stats.Exceptions != 1 || h.vpp.calls != 0 {
		t.Fatalf("exception not honoured: %+v", s.Stats)
	}
	// An outbound flow after SNAT: the appliance's own address is never blocked.
	h.vpp.flows[fk(wanAddr, server, 40000, 80)] = 0
	h.alert(ev(wanAddr, server, 40000, 80, 1, "x"))
	s := h.b.Snapshot()
	if s.Stats.FlowsBlocked != 1 || len(s.Addresses) != 1 || s.Addresses[0].Addr != server {
		t.Fatalf("snapshot = %+v", s)
	}
}

func TestExpiryReconcileAndPersistence(t *testing.T) {
	cfg := config(appconfig.IPSProfile{Name: "guard", Mode: "ids", Block: appconfig.AlertBlock{OnSeverity: 1, Address: "destination", AddressMinutes: 10}})
	h := newHarness(t, cfg)
	h.vpp.flows[fk(client, server, 50000, 443)] = 0
	h.alert(ev(client, server, 50000, 443, 1, "x"))
	// VPP restarted: its list is empty, and it holds a stray entry.
	stray := netip.MustParseAddr("192.0.2.77")
	h.vpp.addrs = map[netip.Addr]bool{stray: true}
	h.b.reconcile(context.Background())
	if !h.vpp.addrs[server] || h.vpp.addrs[stray] {
		t.Fatalf("not reconciled: %v", h.vpp.addrs)
	}
	// A new agent with the same state file keeps the block.
	b2 := New(Options{VPP: func() VPP { return h.vpp }, Config: func() *appconfig.Config { return cfg }, StateFile: h.b.o.StateFile, Now: func() time.Time { return h.now }})
	if s := b2.Snapshot(); len(s.Addresses) != 1 || len(s.Flows) != 1 {
		t.Fatalf("state not kept: %+v", s)
	}
	h.now = h.now.Add(11 * time.Minute)
	h.b.reconcile(context.Background())
	if len(h.b.Snapshot().Addresses) != 0 || h.vpp.addrs[server] {
		t.Fatalf("not expired: %v", h.vpp.addrs)
	}
	if !slices.Contains(h.audits, "ids.unblock_address "+server.String()) {
		t.Fatalf("audits = %v", h.audits)
	}
}

func TestUnblock(t *testing.T) {
	h := newHarness(t, config(appconfig.IPSProfile{Name: "guard", Mode: "ids", Block: appconfig.AlertBlock{OnSeverity: 1, Address: "source"}}))
	h.vpp.flows[fk(server, client, 443, 50000)] = 0
	h.alert(ev(server, client, 443, 50000, 1, "x"))
	if err := h.b.Unblock(context.Background(), server); err != nil {
		t.Fatal(err)
	}
	if h.vpp.addrs[server] || len(h.b.Snapshot().Addresses) != 0 {
		t.Fatal("still blocked")
	}
	if err := h.b.Unblock(context.Background(), server); err != ErrNotBlocked {
		t.Fatalf("second unblock: %v", err)
	}
}

func TestQueueNeverBlocks(t *testing.T) {
	h := newHarness(t, config())
	for range queueSize + 10 {
		h.b.OnAlert(ev(client, server, 1, 2, 1, "x"))
	}
	if d := h.b.Snapshot().Stats.Dropped; d != 10 {
		t.Fatalf("dropped = %d", d)
	}
	// Mixed families are ignored; IPv6 alerts are parsed (ADR-0098), ICMPv6 without ports.
	e := ev(client, server, 1, 2, 1, "x")
	e.SrcIP = "2001:db8::1"
	if _, ok := parse(e); ok {
		t.Fatal("an alert with an IPv6 and an IPv4 endpoint parsed")
	}
	e.DestIP = "2001:db8::2"
	if a, ok := parse(e); !ok || a.proto != 6 || a.sport != 1 || a.dport != 2 {
		t.Fatalf("IPv6 alert: %+v %v", a, ok)
	}
	e.Proto = "IPv6-ICMP"
	if a, ok := parse(e); !ok || a.proto != 58 || a.sport != 0 {
		t.Fatalf("ICMPv6 alert: %+v %v", a, ok)
	}
}

func TestRateLimit(t *testing.T) {
	h := newHarness(t, config())
	h.b.o.Rate, h.b.o.Burst, h.b.tokens = 1000, 3, 3
	start := time.Now()
	h.b.o.Now = time.Now
	for range 6 {
		if err := h.b.wait(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if d := time.Since(start); d < 2*time.Millisecond {
		t.Fatalf("6 tokens with burst 3 at 1000/s took %v", d)
	}
}

func TestManualAddressBlock(t *testing.T) {
	cfg := config(appconfig.IPSProfile{Name: "guard", Mode: "ids", Block: appconfig.AlertBlock{OnSeverity: 1, Address: "source", AddressMinutes: 10}})
	h := newHarness(t, cfg)
	ctx := context.Background()
	if err := h.b.Block(ctx, wanAddr, time.Time{}, "", "admin"); err != ErrOwnAddress {
		t.Fatalf("own address: %v", err)
	}
	if err := h.b.Block(ctx, netip.MustParseAddr("fe80::1"), time.Time{}, "", "admin"); err == nil {
		t.Fatal("a link-local address accepted")
	}
	v6 := netip.MustParseAddr("2001:db8::1")
	if err := h.b.Block(ctx, v6, time.Time{}, "", "admin"); err != nil {
		t.Fatalf("IPv6 (ADR-0098): %v", err)
	}
	if err := h.b.Unblock(ctx, v6); err != nil {
		t.Fatal(err)
	}
	if err := h.b.Block(ctx, client, time.Time{}, "abuse", "admin"); err != nil {
		t.Fatal(err)
	}
	if !h.vpp.addrs[client] {
		t.Fatal("not applied at once")
	}
	// An alert on the client does not shorten the block to the profile's 10 minutes.
	h.vpp.flows[fk(client, server, 50000, 443)] = 0
	h.alert(ev(client, server, 50000, 443, 1, "x"))
	h.now = h.now.Add(365 * 24 * time.Hour)
	h.b.reconcile(ctx)
	s := h.b.Snapshot()
	if len(s.Addresses) != 1 || !s.Addresses[0].Manual || s.Addresses[0].Reason != "abuse" || !h.vpp.addrs[client] {
		t.Fatalf("manual block without end not kept: %+v", s.Addresses)
	}
	// With an end: expires.
	if err := h.b.Block(ctx, client, h.now.Add(time.Hour), "abuse", "admin"); err != nil {
		t.Fatal(err)
	}
	h.now = h.now.Add(2 * time.Hour)
	h.b.reconcile(ctx)
	if h.vpp.addrs[client] || !slices.Contains(h.audits, "security.unblock_address "+client.String()) {
		t.Fatalf("timed block not expired: %v %v", h.vpp.addrs, h.audits)
	}
}

func TestUserBlockFollowsLogins(t *testing.T) {
	h := newHarness(t, config())
	ctx := context.Background()
	logins := map[string][]netip.Addr{"bob": {client}}
	h.b.o.Logins = func() map[string][]netip.Addr { return logins }
	if err := h.b.BlockUser(ctx, "bob", time.Time{}, "", "admin"); err != nil {
		t.Fatal(err)
	}
	if !h.vpp.addrs[client] {
		t.Fatal("logged-in address not blocked at once")
	}
	// bob moves to another address: the reconcile follows.
	other := netip.MustParseAddr("192.168.1.77")
	logins = map[string][]netip.Addr{"bob": {other}}
	h.b.reconcile(ctx)
	if h.vpp.addrs[client] || !h.vpp.addrs[other] {
		t.Fatalf("not following the login: %v", h.vpp.addrs)
	}
	if s := h.b.Snapshot(); len(s.Users) != 1 || len(s.Users[0].Addresses) != 1 || s.Users[0].Addresses[0] != other {
		t.Fatalf("snapshot: %+v", s.Users)
	}
	// Kept across restarts.
	b2 := New(Options{VPP: func() VPP { return h.vpp }, StateFile: h.b.o.StateFile, Now: func() time.Time { return h.now }})
	if len(b2.Snapshot().Users) != 1 {
		t.Fatal("user block not kept")
	}
	if err := h.b.UnblockUser(ctx, "bob"); err != nil || h.vpp.addrs[other] {
		t.Fatalf("unblock: %v %v", err, h.vpp.addrs)
	}
	if err := h.b.UnblockUser(ctx, "bob"); err != ErrNotBlocked {
		t.Fatalf("second unblock: %v", err)
	}
}

// TestDecryptedDropEndsFlow (ADR-0182 §4): a drop rule that matched TLS inspection's decrypted
// copy ends the real flow whatever the profile's block policy; addresses are blocked only when
// the policy says so. An alert on the copy that is not a drop follows the policy as usual.
func TestDecryptedDropEndsFlow(t *testing.T) {
	h := newHarness(t, config(
		appconfig.IPSProfile{Name: "prevent", Mode: "ips"},
		appconfig.IPSProfile{Name: "guard", Mode: "ips", Block: appconfig.AlertBlock{OnSeverity: 1, Address: "source"}},
	))
	copyAlert := func(sport uint16, sev uint8, action string) *eve.Event {
		e := ev(client, server, sport, 443, sev, "x")
		e.Decrypted, e.Alert.Action = true, action
		return e
	}
	h.vpp.flows[fk(client, server, 50001, 443)] = 0 // profile "prevent", no block policy
	h.alert(copyAlert(50001, 3, "allowed"))
	if s := h.b.Snapshot(); s.Stats.FlowsBlocked != 0 || h.vpp.calls != 0 {
		t.Fatalf("an alert without a drop and no policy: %+v, calls %d", s.Stats, h.vpp.calls)
	}
	h.alert(copyAlert(50001, 3, "blocked"))
	if s := h.b.Snapshot(); s.Stats.FlowsBlocked != 1 || len(s.Addresses) != 0 || !h.vpp.blocked[fk(client, server, 50001, 443)] {
		t.Fatalf("drop on the copy: %+v", s)
	}
	h.vpp.flows[fk(client, server, 50002, 443)] = 1 // profile "guard": its policy blocks the source too
	h.alert(copyAlert(50002, 1, "blocked"))
	if s := h.b.Snapshot(); s.Stats.FlowsBlocked != 2 || len(s.Addresses) != 1 || s.Addresses[0].Addr != client {
		t.Fatalf("drop on the copy with a block policy: %+v", s)
	}
	// An ordinary blocked alert (inline IPS already dropped it) is not forced.
	h.vpp.flows[fk(client, server, 50003, 443)] = 0
	h.alert(ev(client, server, 50003, 443, 3, "x"))
	if s := h.b.Snapshot(); s.Stats.FlowsBlocked != 2 {
		t.Fatalf("ordinary alert: %+v", s.Stats)
	}
}
