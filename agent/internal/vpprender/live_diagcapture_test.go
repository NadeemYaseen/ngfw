package vpprender

import (
	"bytes"
	"net/netip"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// TestLiveDiagCaptureIdle: a diagnostics capture (DIAG-01) that sees no packet is an empty pcap
// file, and the next capture can start. VPP reports "No packets captured" as an error once it
// has stopped the capture; the API answered 400 (lab, 2026-12-25).
func TestLiveDiagCaptureIdle(t *testing.T) {
	ctx, vpp, _, _ := liveHosts(t, true)
	r := New(Options{Ports: map[string]Port{"eth1": {Host: "veth-a"}, "eth2": {Host: "veth-b"}}, Dataplane: func() (Dataplane, error) { return vpp, nil }})
	cfg := &appconfig.Config{}
	cfg.Network.Interfaces = []appconfig.Interface{
		{Name: "eth1", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.1.1/24"}}},
		{Name: "eth2", IPConfig: appconfig.IPConfig{Addresses: []string{"10.0.2.1/24"}}},
	}
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = r.Apply(ctx, &appconfig.Config{}, nil) })
	// Only packets of an address nobody uses: nothing is captured.
	for i := range 2 {
		data, err := vpp.Capture(ctx, "eth2", netip.MustParseAddr("192.0.2.77"), 100, time.Second)
		if err != nil {
			t.Fatalf("capture %d: %v", i, err)
		}
		if !bytes.Equal(data, emptyPcap()) {
			t.Fatalf("capture %d: % x", i, data)
		}
	}
	if st, err := vpp.cli(ctx, "pcap trace status"); err != nil || !bytes.Contains([]byte(st), []byte("disabled")) {
		t.Fatalf("capture left on: %q %v", st, err)
	}
}
