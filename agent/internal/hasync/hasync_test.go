package hasync

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

func TestSeal(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	a, _ := newSealer("a-long-pair-key-1234", clock)
	b, _ := newSealer("a-long-pair-key-1234", clock)
	other, _ := newSealer("another-pair-key-9999", clock)
	msg, err := a.seal(dirPush, map[string]int{"x": 1})
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]int
	if err := b.open(dirPush, msg, &got); err != nil || got["x"] != 1 {
		t.Fatalf("open: %v %v", got, err)
	}
	if err := other.open(dirPush, msg, &got); err == nil {
		t.Fatal("opened with another key")
	}
	if err := b.open(dirAck, msg, &got); err == nil {
		t.Fatal("a push opened as an ack")
	}
	var e envelope
	_ = json.Unmarshal(msg, &e)
	e.Box[3] ^= 1
	bad, _ := json.Marshal(e)
	if err := b.open(dirPush, bad, &got); err == nil {
		t.Fatal("opened a tampered message")
	}
	_ = json.Unmarshal(msg, &e)
	e.Time += 1 // the time is authenticated
	bad, _ = json.Marshal(e)
	if err := b.open(dirPush, bad, &got); err == nil {
		t.Fatal("opened a message with a changed time")
	}
	now = now.Add(6 * time.Minute)
	if err := b.open(dirPush, msg, &got); err == nil || !strings.Contains(err.Error(), "clock") {
		t.Fatalf("stale message: %v", err)
	}
	if _, err := newSealer("short", clock); err == nil {
		t.Fatal("short key accepted")
	}
}

// node builds a node's document: interface eth1 with addr on 10.9.0.0/24, a shared policy.
func nodeDoc(role, addr, peer string) *appconfig.Config {
	c := &appconfig.Config{SchemaVersion: appconfig.SchemaVersion}
	c.System.Hostname = "fw-" + role
	c.System.AdminUsers = []appconfig.AdminUser{{Name: "admin", Role: "admin", PasswordHash: "secret://admin"}}
	c.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{addr + "/24"}}},
	}
	c.Network.Routing.BGP = &appconfig.BGP{ASN: 65001, RouterID: addr}
	c.HA = appconfig.HA{Mode: "active-passive", Role: role, PeerAddr: peer, PairKey: "secret://ha-pair",
		VRRP: []appconfig.VRRPGroup{{Interface: "eth1", VRID: 1, VIPs: []string{"10.9.0.1/24"}}}}
	return c
}

func TestMerge(t *testing.T) {
	prim := nodeDoc(appconfig.HAPrimary, "10.9.0.2", "10.9.0.3")
	prim.Policy = &policy.Policy{SchemaVersion: policy.SchemaVersion, Zones: []policy.Zone{{Name: "lan"}}, Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	prim.VPN.WireGuard = []appconfig.WireGuardInterface{{Name: "wg0", ListenPort: 51820, PrivateKey: "secret://wg0-key"}}
	sec := nodeDoc(appconfig.HASecondary, "10.9.0.3", "10.9.0.2")
	sec.Network.DNS.Resolver = &appconfig.Resolver{ListenInterfaces: []string{"eth1"}} // not on the primary: removed
	shared, err := SharedPart(prim)
	if err != nil {
		t.Fatal(err)
	}
	if refs := Refs(shared); len(refs) != 1 || refs[0] != "secret://wg0-key" {
		t.Fatalf("refs %v (the pair key is the node's own)", refs)
	}
	m, err := Merge(sec, shared)
	if err != nil {
		t.Fatal(err)
	}
	if m.System.Hostname != "fw-secondary" || m.Network.Interfaces[0].Addresses[0] != "10.9.0.3/24" ||
		m.HA.Role != appconfig.HASecondary || m.HA.PeerAddr != "10.9.0.2" {
		t.Fatalf("per-node values not kept: %+v %+v", m.System, m.HA)
	}
	if m.Network.Routing.BGP.RouterID != "10.9.0.3" || m.Network.Routing.BGP.ASN != 65001 {
		t.Fatalf("router id %+v", m.Network.Routing.BGP)
	}
	if m.Policy == nil || len(m.Policy.Zones) != 1 || len(m.VPN.WireGuard) != 1 || m.Network.DNS.Resolver != nil {
		t.Fatalf("shared sections: %+v %+v %+v", m.Policy, m.VPN, m.Network.DNS)
	}
	mine, _ := SharedPart(m)
	if !Equal(mine, shared) {
		t.Fatal("merged document's shared part differs from the primary's")
	}
}

type fakeNode struct {
	mu      sync.Mutex
	doc     *appconfig.Config
	ver     uint64
	secrets map[string]string
	commits int
}

func (f *fakeNode) running() (*appconfig.Config, uint64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	b, _ := json.Marshal(f.doc)
	var c appconfig.Config
	_ = json.Unmarshal(b, &c)
	return &c, f.ver
}

func (f *fakeNode) commit(_ context.Context, doc *appconfig.Config, _ string) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.doc, f.ver, f.commits = doc, f.ver+1, f.commits+1
	return f.ver, nil
}

func (f *fakeNode) secret(ref string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	v, ok := f.secrets[ref]
	if !ok {
		return "", errors.New("not set")
	}
	return v, nil
}

func (f *fakeNode) setSecret(ref, v string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secrets[ref] = v
	return nil
}

func TestPair(t *testing.T) {
	// The two nodes listen on loopback; Dial maps the peer's sync address to its listener.
	addrs := map[string]string{}
	var amu sync.Mutex
	listen := func(addr string) (net.Listener, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			amu.Lock()
			addrs[addr] = l.Addr().String()
			amu.Unlock()
		}
		return l, err
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		amu.Lock()
		real, ok := addrs[addr]
		amu.Unlock()
		if !ok {
			return nil, errors.New("no route")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, real)
	}
	key := "a-long-pair-key-1234"
	prim := &fakeNode{doc: nodeDoc(appconfig.HAPrimary, "10.9.0.2", "10.9.0.3"), ver: 10, secrets: map[string]string{"secret://ha-pair": key, "secret://wg0-key": "wg-private"}}
	sec := &fakeNode{doc: nodeDoc(appconfig.HASecondary, "10.9.0.3", "10.9.0.2"), ver: 4, secrets: map[string]string{"secret://ha-pair": key}}
	mk := func(f *fakeNode, id string) *Node {
		return New(Options{Running: f.running, Commit: f.commit, Secret: f.secret, SetSecret: f.setSecret, DeviceID: id,
			Listen: listen, Dial: dial, StateFile: filepath.Join(t.TempDir(), "sync.json")})
	}
	p, s := mk(prim, "dev-a"), mk(sec, "dev-b")
	ctx := context.Background()
	s.Step(ctx, false) // the secondary listens
	prim.doc.Policy = &policy.Policy{SchemaVersion: policy.SchemaVersion, Zones: []policy.Zone{{Name: "lan"}}, Defaults: policy.Defaults{InterZoneAction: policy.ActionDeny}}
	prim.doc.VPN.WireGuard = []appconfig.WireGuardInterface{{Name: "wg0", ListenPort: 51820, PrivateKey: "secret://wg0-key", Source: "10.9.0.1"}}
	p.Step(ctx, true)
	if st := p.Status(); !st.InSync || st.Error != "" || st.PeerVersion != 5 {
		t.Fatalf("primary %+v", st)
	}
	if sec.commits != 1 || sec.doc.Policy == nil || sec.doc.Metadata.Source != "ha-sync" || sec.secrets["secret://wg0-key"] != "wg-private" || sec.doc.System.Hostname != "fw-secondary" {
		t.Fatalf("secondary %d %+v %v", sec.commits, sec.doc.Metadata, sec.secrets)
	}
	if st := s.Status(); st.LastApplied != 5 || !st.InSync {
		t.Fatalf("secondary status %+v", st)
	}
	// Unchanged: acknowledged without a commit.
	p.Step(ctx, true)
	if sec.commits != 1 || !p.Status().InSync {
		t.Fatalf("re-push committed (%d)", sec.commits)
	}
	// A secret value change alone is synced.
	prim.secrets["secret://wg0-key"] = "rotated"
	p.Step(ctx, true)
	if sec.commits != 2 || sec.secrets["secret://wg0-key"] != "rotated" {
		t.Fatalf("secret rotation: %d %v", sec.commits, sec.secrets)
	}
	// An invalid result on the secondary is refused and reported to the primary.
	prim.mu.Lock()
	prim.doc.HA.VRRP[0].Interface = "eth9"
	prim.ver++
	prim.mu.Unlock()
	p.Step(ctx, true)
	if st := p.Status(); st.InSync || !strings.Contains(st.Error, "not valid here") || sec.commits != 2 {
		t.Fatalf("invalid push: %+v (%d commits)", st, sec.commits)
	}
	prim.doc.HA.VRRP[0].Interface = "eth1"
	// An older version from the same primary is refused (replay).
	prim.ver = 3
	p.Step(ctx, true)
	if st := p.Status(); !strings.Contains(st.Error, "older") {
		t.Fatalf("replay: %+v", st)
	}
	// Different pair keys: the secondary refuses the push.
	prim.ver = 20
	prim.secrets["secret://ha-pair"] = "a-different-key-5678"
	p.Step(ctx, true)
	if st := p.Status(); st.InSync || !strings.Contains(st.Error, "pair key") {
		t.Fatalf("wrong key: %+v", st)
	}
	// Pushing to a primary (both think they lead) is refused.
	prim.secrets["secret://ha-pair"] = key
	sec.mu.Lock()
	sec.doc.HA.Role = appconfig.HAPrimary
	sec.mu.Unlock()
	p.Step(ctx, true)
	if st := p.Status(); !strings.Contains(st.Error, "not the secondary") {
		t.Fatalf("two primaries: %+v", st)
	}
	// Standalone: no listener.
	sec.doc.HA = appconfig.HA{}
	s.Step(ctx, false)
	if s.Status().Listening != "" {
		t.Fatal("listening standalone")
	}
}

// fakeTable is a session table: export is the active node's (each connection's ID is its index
// + 1, judged at judged[ID], zero meaning long ago); imported counts the standby's imports.
type fakeTable struct {
	mu       sync.Mutex
	export   []Session
	imported map[Session]int
	calls    int
}

func (f *fakeTable) Export(_ context.Context, start uint32, max int, since time.Time) ([]Session, uint32, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	var out []Session
	for i := int(start); i < len(f.export); i++ {
		x := f.export[i]
		x.ID = uint64(i + 1)
		if !since.IsZero() && x.Judged.Before(since) {
			continue
		}
		if len(out) == max {
			return out, uint32(i), nil
		}
		out = append(out, x)
	}
	return out, 0, nil
}

func (f *fakeTable) Import(_ context.Context, in []Session) (ImportResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var r ImportResult
	for _, s := range in {
		if s.Zone == "unknown" {
			r.Refused++
			continue
		}
		if f.imported[s] > 0 {
			r.Refreshed++
		} else {
			r.Imported++
		}
		f.imported[s]++
	}
	return r, nil
}

func (f *fakeTable) importedTotal() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, c := range f.imported {
		n += c
	}
	return n
}

// wire is a connection as the standby gets it.
func wire(s Session) Session {
	s.ID, s.Judged = 0, time.Time{}
	return s
}

// AGT-11, ADR-0180: the first step sends every connection at once; later steps the new ones
// (by the data plane's filter) and a slice of a refresh pass that walks the table once every
// SessionFull; a peer that was away gets all at once again; an active node refuses imports;
// a peer that reads packed messages gets them.
func TestSessionSync(t *testing.T) {
	addrs := map[string]string{}
	var amu sync.Mutex
	listen := func(addr string) (net.Listener, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			amu.Lock()
			addrs[addr] = l.Addr().String()
			amu.Unlock()
		}
		return l, err
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		amu.Lock()
		real, ok := addrs[addr]
		amu.Unlock()
		if !ok {
			return nil, errors.New("no route")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, real)
	}
	key := "a-long-pair-key-1234"
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	prim := &fakeNode{doc: nodeDoc(appconfig.HAPrimary, "10.9.0.2", "10.9.0.3"), secrets: map[string]string{"secret://ha-pair": key}}
	sec := &fakeNode{doc: nodeDoc(appconfig.HASecondary, "10.9.0.3", "10.9.0.2"), secrets: map[string]string{"secret://ha-pair": key}}
	ta, tb := &fakeTable{imported: map[Session]int{}}, &fakeTable{imported: map[Session]int{}}
	stA, stB := "active", "standby"
	holdEnded := make(chan string, 2)
	mk := func(f *fakeNode, id string, tab *fakeTable, st *string) *Node {
		return New(Options{Running: f.running, Commit: f.commit, Secret: f.secret, SetSecret: f.setSecret, DeviceID: id,
			Listen: listen, Dial: dial, StateFile: filepath.Join(t.TempDir(), "sync.json"), Now: clock,
			Sessions: tab, HAState: func() string { return *st }, SessionFull: 30 * time.Second,
			OnHoldEnd: func() { holdEnded <- id }})
	}
	a, b := mk(prim, "dev-a", ta, &stA), mk(sec, "dev-b", tb, &stB)
	ctx := context.Background()
	b.Step(ctx, false)
	a.Step(ctx, false)
	// ADR-0147: a node that has just started holds preempt until it has a full session sync.
	if !b.HoldPreempt() {
		t.Fatal("no preempt hold at start")
	}
	conn := func(sport uint16, judged time.Time) Session {
		return Session{Zone: "lan", Proto: 6, Src: netip.MustParseAddr("10.0.1.5"), Dst: netip.MustParseAddr("10.0.2.7"), SPort: sport, DPort: 443, Judged: judged}
	}
	// 90 connections judged long ago, one just now.
	for k := range 90 {
		ta.export = append(ta.export, conn(uint16(10000+k), now.Add(-time.Hour)))
	}
	ta.export = append(ta.export, conn(20000, now))
	step := func() SessionStatus {
		t.Helper()
		now = now.Add(time.Second)
		a.StepSessions(ctx)
		return a.SessionStatus()
	}
	if st := step(); st.Error != "" || st.Sent != 91 || st.Known != 91 || st.LastFull == nil {
		t.Fatalf("first step %+v", st)
	}
	select {
	case id := <-holdEnded:
		if id != "dev-b" || b.HoldPreempt() {
			t.Fatalf("hold ended on %s, holding %t", id, b.HoldPreempt())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the full sync did not end the hold")
	}
	// The peer's ack said it reads packed messages.
	if !a.sync.peerPacked {
		t.Fatal("not packing for a peer that reads packed messages")
	}
	// A new connection: the next step sends it alone (the one judged just before the first step
	// is not sent again).
	ta.export = append(ta.export, conn(20001, now.Add(time.Second)))
	if st := step(); st.Sent != 1 || st.Known != 92 {
		t.Fatalf("delta %+v", st)
	}
	if tb.imported[wire(ta.export[91])] != 1 || tb.imported[wire(ta.export[0])] != 1 {
		t.Fatal("standby lacks the connections")
	}
	// Nothing new: nothing sent until the refresh pass is due.
	for range 27 {
		if st := step(); st.Sent != 0 {
			t.Fatalf("idle step %+v", st)
		}
	}
	// The pass starts 30 s after the first: over the next 30 steps every connection is sent once,
	// in slices (92 over 30 steps: about 4 a step), and the pass ends with its End.
	full := a.SessionStatus().LastFull
	before := tb.importedTotal()
	for k := 0; ; k++ {
		st := step()
		if st.Sent > 4 {
			t.Fatalf("slice of %d: not paced", st.Sent)
		}
		if st.LastFull.After(*full) {
			if k > 30 {
				t.Fatalf("pass took %d steps", k)
			}
			break
		}
		if k > 40 {
			t.Fatal("the pass did not end")
		}
	}
	if got := tb.importedTotal() - before; got != 92 {
		t.Fatalf("refresh pass sent %d of 92", got)
	}
	if st := b.SessionStatus(); st.Refreshed != 92 || st.Imported != 92 {
		t.Fatalf("standby %+v", st)
	}
	// The standby goes away: the failed step makes the next one send all at once, so a peer
	// that comes back gets every connection, not in up to SessionFull.
	amu.Lock()
	saved := addrs
	addrs = map[string]string{}
	amu.Unlock()
	ta.export = append(ta.export, conn(20002, now))
	if st := step(); st.Error == "" {
		t.Fatalf("no error with the peer away: %+v", st)
	}
	amu.Lock()
	addrs = saved
	amu.Unlock()
	if st := step(); st.Error != "" || st.Sent != 93 {
		t.Fatalf("after the peer came back %+v", st)
	}
	// A standby sends nothing; an active peer refuses (seen at the next send).
	stA, stB = "standby", "active"
	b.StepSessions(ctx)
	stA, stB = "active", "active"
	ta.export = append(ta.export, conn(20003, now.Add(time.Second)))
	if st := step(); !strings.Contains(st.Error, "this node is active") {
		t.Fatalf("split: %+v", st)
	}
}

type fakeNAT struct {
	mu       sync.Mutex
	export   []NATSession
	err      error
	imported map[NATSession]int
	// paged: ExportNATPage works (VPP patch 0021); else it returns ErrNoNATPaging. pages counts
	// its calls.
	paged bool
	pages int
}

// ExportNATPage pages export by position (next: the position after the page's last, once the
// page is full), keeping those created at or after since.
func (f *fakeNAT) ExportNATPage(_ context.Context, start uint64, max int, since time.Time) ([]NATSession, uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.paged {
		return nil, 0, ErrNoNATPaging
	}
	if f.err != nil {
		return nil, 0, f.err
	}
	f.pages++
	var out []NATSession
	for k := int(start); k < len(f.export); k++ {
		if f.export[k].Created.Before(since) {
			continue
		}
		if len(out) == max {
			return out, uint64(k), nil
		}
		out = append(out, f.export[k])
	}
	return out, 0, nil
}

func (f *fakeNAT) ExportNAT(context.Context) ([]NATSession, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.export), f.err
}

func (f *fakeNAT) ImportNAT(_ context.Context, in []NATSession) (ImportResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var r ImportResult
	for _, s := range in {
		if f.imported[s] > 0 {
			r.Refreshed++
		} else {
			r.Imported++
		}
		f.imported[s]++
	}
	return r, nil
}

// ADR-0146: NAT sessions travel with the connections. A data plane that cannot page them
// (ErrNoNATPaging) exports them whole: new ones each step, all every SessionFull; a peer
// without NAT sync refuses them and says so; an active node whose data plane cannot export NAT
// sessions still syncs its connections.
func TestNATSessionSync(t *testing.T) {
	addrs := map[string]string{}
	var amu sync.Mutex
	listen := func(addr string) (net.Listener, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			amu.Lock()
			addrs[addr] = l.Addr().String()
			amu.Unlock()
		}
		return l, err
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		amu.Lock()
		real, ok := addrs[addr]
		amu.Unlock()
		if !ok {
			return nil, errors.New("no route")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, real)
	}
	key := "a-long-pair-key-1234"
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	prim := &fakeNode{doc: nodeDoc(appconfig.HAPrimary, "10.9.0.2", "10.9.0.3"), secrets: map[string]string{"secret://ha-pair": key}}
	sec := &fakeNode{doc: nodeDoc(appconfig.HASecondary, "10.9.0.3", "10.9.0.2"), secrets: map[string]string{"secret://ha-pair": key}}
	ta, tb := &fakeTable{imported: map[Session]int{}}, &fakeTable{imported: map[Session]int{}}
	na, nb := &fakeNAT{imported: map[NATSession]int{}}, &fakeNAT{imported: map[NATSession]int{}}
	stA, stB := "active", "standby"
	var bNAT NATTable = nb
	a := New(Options{Running: prim.running, Commit: prim.commit, Secret: prim.secret, SetSecret: prim.setSecret, DeviceID: "dev-a",
		Listen: listen, Dial: dial, StateFile: filepath.Join(t.TempDir(), "sync.json"), Now: clock,
		Sessions: ta, NAT: na, HAState: func() string { return stA }, SessionFull: 30 * time.Second})
	b := New(Options{Running: sec.running, Commit: sec.commit, Secret: sec.secret, SetSecret: sec.setSecret, DeviceID: "dev-b",
		Listen: listen, Dial: dial, StateFile: filepath.Join(t.TempDir(), "sync.json"), Now: clock,
		Sessions: tb, NAT: bNAT, HAState: func() string { return stB }, SessionFull: 30 * time.Second})
	ctx := context.Background()
	b.Step(ctx, false)
	a.Step(ctx, false)
	ap := netip.MustParseAddrPort
	n1 := NATSession{Proto: 6, Inside: ap("10.0.1.5:40000"), Outside: ap("203.0.113.1:1025"), Remote: ap("198.51.100.7:443"), Established: true}
	n2 := NATSession{Proto: 17, Inside: ap("10.0.1.5:5000"), Outside: ap("203.0.113.1:1026"), Remote: ap("198.51.100.7:53")}
	step := func() {
		now = now.Add(time.Second)
		a.StepSessions(ctx)
	}
	na.export = []NATSession{n1}
	step()
	if st := a.SessionStatus(); st.Error != "" || st.NAT == nil || st.NAT.Sent != 1 || st.NAT.Known != 1 {
		t.Fatalf("first step %+v %+v", st, st.NAT)
	}
	na.export = []NATSession{n1, n2}
	step() // only the new one
	if st := a.SessionStatus(); st.NAT.Sent != 1 || st.NAT.Known != 2 {
		t.Fatalf("delta %+v", st.NAT)
	}
	if nb.imported[n1] != 1 || nb.imported[n2] != 1 {
		t.Fatalf("imported %v", nb.imported)
	}
	// A TCP session that changes state is a new entry, sent again.
	n1c := n1
	n1c.Established = false
	na.export = []NATSession{n1c, n2}
	step()
	if st := a.SessionStatus(); st.NAT.Sent != 1 {
		t.Fatalf("state change %+v", st.NAT)
	}
	now = now.Add(30 * time.Second)
	step() // all again
	if st := a.SessionStatus(); st.NAT.Sent != 2 {
		t.Fatalf("full %+v", st.NAT)
	}
	if st := b.SessionStatus(); st.NAT == nil || st.NAT.Received != 5 || st.NAT.Imported != 3 || st.NAT.Refreshed != 2 {
		t.Fatalf("standby %+v", st.NAT)
	}
	// The data plane cannot export NAT sessions: connections still go, the error shows.
	ta.export = []Session{{Zone: "lan", Proto: 6, Src: netip.MustParseAddr("10.0.1.5"), Dst: netip.MustParseAddr("10.0.2.7"), SPort: 40000, DPort: 443, Judged: now.Add(time.Second)}}
	na.err = errors.New("needs VPP patch 0013")
	step()
	if st := a.SessionStatus(); st.Error != "" || st.Sent != 1 || st.NAT.Error != "needs VPP patch 0013" {
		t.Fatalf("no NAT export %+v %+v", st, st.NAT)
	}
	na.err = nil
	// A standby that does not sync NAT sessions refuses them and says so.
	b.o.NAT = nil
	now = now.Add(31 * time.Second)
	step()
	if st := a.SessionStatus(); st.Error != "" || !strings.Contains(st.NAT.Error, "does not sync NAT") {
		t.Fatalf("peer without NAT %+v %+v", st, st.NAT)
	}
}

func TestSessionMessages(t *testing.T) {
	s := make([]Session, sessionBatch+5)
	n := make([]NATSession, sessionBatch)
	for k := range s {
		s[k].SPort = uint16(k)
	}
	ms := sessionMessages("a", false, false, s, n)
	if len(ms) != 3 || len(ms[0].Sessions) != sessionBatch || len(ms[0].NAT) != 0 ||
		len(ms[1].Sessions) != 5 || len(ms[1].NAT) != sessionBatch-5 || len(ms[2].NAT) != 5 {
		t.Fatalf("split %d", len(ms))
	}
	if ms := sessionMessages("a", true, true, s, n); len(ms) != 3 || ms[1].End || !ms[2].End || !ms[2].Full {
		t.Fatalf("full step end %+v", ms[2].End)
	}
	if ms := sessionMessages("a", true, true, nil, nil); len(ms) != 1 || !ms[0].Full || !ms[0].End {
		t.Fatalf("empty full step %+v", ms)
	}
	if ms := sessionMessages("a", true, false, nil, nil); len(ms) != 0 {
		t.Fatalf("empty delta %+v", ms)
	}
}

// TestPreemptHoldTimeout: without a full sync the hold ends after PreemptHold; without HA, or
// without session sync, there is none (ADR-0147).
func TestPreemptHoldTimeout(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeNode{doc: nodeDoc(appconfig.HASecondary, "10.9.0.3", "10.9.0.2")}
	n := New(Options{Running: f.running, Commit: f.commit, Secret: f.secret, SetSecret: f.setSecret,
		Now: func() time.Time { return now }, Sessions: &fakeTable{}})
	if !n.HoldPreempt() {
		t.Fatal("no hold")
	}
	now = now.Add(time.Minute)
	if n.HoldPreempt() {
		t.Fatal("hold after a minute")
	}
	if New(Options{Running: f.running, Now: func() time.Time { return now }}).HoldPreempt() {
		t.Fatal("hold without session sync")
	}
	if New(Options{Running: f.running, Sessions: &fakeTable{}, PreemptHold: -1}).HoldPreempt() {
		t.Fatal("hold switched off")
	}
	f.doc.HA.Mode = ""
	if New(Options{Running: f.running, Sessions: &fakeTable{}}).HoldPreempt() {
		t.Fatal("hold without HA")
	}
}

// ADR-0180 addendum (DP-22): a data plane that pages NAT sessions gives the new ones by creation
// time each step, and a refresh pass walks the whole table in slices over SessionFull.
func TestNATSessionSyncPaged(t *testing.T) {
	addrs := map[string]string{}
	var amu sync.Mutex
	listen := func(addr string) (net.Listener, error) {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err == nil {
			amu.Lock()
			addrs[addr] = l.Addr().String()
			amu.Unlock()
		}
		return l, err
	}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		amu.Lock()
		real, ok := addrs[addr]
		amu.Unlock()
		if !ok {
			return nil, errors.New("no route")
		}
		var d net.Dialer
		return d.DialContext(ctx, network, real)
	}
	key := "a-long-pair-key-1234"
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	prim := &fakeNode{doc: nodeDoc(appconfig.HAPrimary, "10.9.0.2", "10.9.0.3"), secrets: map[string]string{"secret://ha-pair": key}}
	sec := &fakeNode{doc: nodeDoc(appconfig.HASecondary, "10.9.0.3", "10.9.0.2"), secrets: map[string]string{"secret://ha-pair": key}}
	na, nb := &fakeNAT{imported: map[NATSession]int{}, paged: true}, &fakeNAT{imported: map[NATSession]int{}, paged: true}
	a := New(Options{Running: prim.running, Commit: prim.commit, Secret: prim.secret, SetSecret: prim.setSecret, DeviceID: "dev-a",
		Listen: listen, Dial: dial, StateFile: filepath.Join(t.TempDir(), "sync.json"), Now: clock,
		Sessions: &fakeTable{imported: map[Session]int{}}, NAT: na, HAState: func() string { return "active" }, SessionFull: 30 * time.Second})
	b := New(Options{Running: sec.running, Commit: sec.commit, Secret: sec.secret, SetSecret: sec.setSecret, DeviceID: "dev-b",
		Listen: listen, Dial: dial, StateFile: filepath.Join(t.TempDir(), "sync.json"), Now: clock,
		Sessions: &fakeTable{imported: map[Session]int{}}, NAT: nb, HAState: func() string { return "standby" }, SessionFull: 30 * time.Second})
	ctx := context.Background()
	b.Step(ctx, false)
	a.Step(ctx, false)
	step := func() int {
		now = now.Add(time.Second)
		a.StepSessions(ctx)
		st := a.SessionStatus()
		if st.Error != "" || st.NAT == nil || st.NAT.Error != "" {
			t.Fatalf("step %+v %+v", st, st.NAT)
		}
		return st.NAT.Sent
	}
	// 2500 old sessions (more than one export page) and one new.
	sess := func(k int, created time.Time) NATSession {
		return NATSession{Proto: 17, Inside: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, byte(k >> 8), byte(k)}), 5000),
			Outside: netip.AddrPortFrom(netip.MustParseAddr("203.0.113.1"), uint16(1024+k)), Remote: netip.MustParseAddrPort("198.51.100.7:53"),
			Created: created}
	}
	for k := range 2500 {
		na.export = append(na.export, sess(k, now.Add(-time.Hour)))
	}
	if n := step(); n != 2500 {
		t.Fatalf("first step sent %d, want all 2500", n)
	}
	// New sessions only, by creation time; the old ones are not exported again between passes.
	na.export = append(na.export, sess(3000, now.Add(time.Second)))
	na.pages = 0
	if n := step(); n != 1 {
		t.Fatalf("delta sent %d", n)
	}
	if na.pages > 1 {
		t.Fatalf("delta read %d pages: the new sessions fit in one", na.pages)
	}
	if n := step(); n != 0 {
		t.Fatalf("again sent %d", n)
	}
	// A new TCP session that becomes established within the lookback is sent again.
	tcp := NATSession{Proto: 6, Inside: netip.MustParseAddrPort("10.0.9.9:40000"), Outside: netip.MustParseAddrPort("203.0.113.1:9000"),
		Remote: netip.MustParseAddrPort("198.51.100.7:443"), Created: now}
	na.export = append(na.export, tcp)
	if n := step(); n != 1 {
		t.Fatalf("new TCP sent %d", n)
	}
	na.export[len(na.export)-1].Established = true
	if n := step(); n != 1 {
		t.Fatalf("established sent %d", n)
	}
	if st := a.SessionStatus(); st.NAT.Known != 2502 {
		t.Fatalf("known %d", st.NAT.Known)
	}
	// The refresh pass: SessionFull after the first, every session once, in slices.
	now = now.Add(30 * time.Second)
	total, most := 0, 0
	for range 30 {
		n := step()
		total += n
		most = max(most, n)
	}
	if total != 2502 || most > 2502/30+30 {
		t.Fatalf("pass sent %d, at most %d a step", total, most)
	}
	if st := b.SessionStatus(); st.NAT == nil || st.NAT.Received != 2500+1+1+1+2502 || st.NAT.Refused != 0 {
		t.Fatalf("standby %+v", st.NAT)
	}
	// A failed export starts over: everything at once at the next step.
	na.err = errors.New("dump failed")
	now = now.Add(time.Second)
	a.StepSessions(ctx)
	if st := a.SessionStatus(); st.NAT.Error != "dump failed" {
		t.Fatalf("error %+v", st.NAT)
	}
	na.err = nil
	if n := step(); n != 2502 {
		t.Fatalf("after a failure sent %d, want all", n)
	}
}
