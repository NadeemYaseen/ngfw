package hasync

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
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
