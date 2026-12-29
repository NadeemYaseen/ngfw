package vpprender

import (
	"context"
	"strings"
	"testing"

	"github.com/gencore/ngfw/pkg/policy"
)

// TestACLTimeouts: the v1 firewall's sessions take the policy's timeouts (the longer of UDP and
// ICMP for every non-TCP session), a change sets them again, and a VPP without the timeout API
// (no patch 0020) is left alone (FW-07, ADR-0177).
func TestACLTimeouts(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	r := New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return fake, nil }})
	cfg := fwConfig()
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	cur, _ := fake.Dump(ctx)
	if cur.ACLTimeouts != [3]uint32{policy.DefaultUDP, policy.DefaultTCPEstablished, policy.DefaultTCPClosing} {
		t.Fatalf("defaults: %v", cur.ACLTimeouts)
	}
	cfg.Policy.Defaults.SessionTimeouts = &policy.SessionTimeouts{TCPEstablished: 3600, UDP: 60, ICMP: 90, TCPClosing: 30}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	cur, _ = fake.Dump(ctx)
	if cur.ACLTimeouts != [3]uint32{90, 3600, 30} {
		t.Fatalf("configured: %v", cur.ACLTimeouts)
	}
	if ops, err := r.Resync(ctx); err != nil || len(ops) != 0 {
		t.Fatalf("resync: %v %s", err, plan(ops))
	}

	// VPP without the API: nothing to set, no error.
	old := NewFakeDataplane("eth1", "eth2")
	old.st.NoACLTimeouts = true
	r = New(Options{Ports: fwPorts, Dataplane: func() (Dataplane, error) { return old, nil }})
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if ops, err := r.Resync(ctx); err != nil || strings.Contains(plan(ops), "acl-timeouts") {
		t.Fatalf("old VPP: %v %s", err, plan(ops))
	}
}
