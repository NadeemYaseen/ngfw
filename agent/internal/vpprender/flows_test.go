package vpprender

import (
	"context"
	"testing"
)

func TestFlowExport(t *testing.T) {
	ctx := context.Background()
	fake := NewFakeDataplane("eth1", "eth2")
	newR := func(fo FlowOptions) *Renderer {
		return New(Options{Ports: fwPorts, Flows: fo, Dataplane: func() (Dataplane, error) { return fake, nil }})
	}
	r := newR(FlowOptions{Enabled: true, Active: 60, Passive: 300})
	if err := r.Apply(ctx, natConfig(), nil); err != nil {
		t.Fatal(err)
	}
	st, _ := fake.Dump(ctx)
	// eth2 is the NAT outside interface: not observed, so every packet is recorded once with
	// inside addresses (ADR-0029 §2).
	if !st.Flows.Enabled || !st.Flows.Observe["eth1"] || !st.Flows.Observe["eth1.20"] || st.Flows.Observe["eth2"] || st.Flows.Active != 60 {
		t.Fatalf("flows: %+v", st.Flows)
	}
	if !r.Observed("eth1") || r.Observed("eth2") {
		t.Fatal("Observed does not follow the applied state")
	}
	// New timers: flowprobe needs every feature removed first; the strict fake refuses otherwise.
	r = newR(FlowOptions{Enabled: true, Active: 30, Passive: 120})
	if err := r.Apply(ctx, natConfig(), nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = fake.Dump(ctx); st.Flows.Active != 30 || len(st.Flows.Observe) != 2 {
		t.Fatalf("retimed: %+v", st.Flows)
	}
	// Without NAT every interface is observed.
	cfg := natConfig()
	cfg.Policy.NATRules = nil
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = fake.Dump(ctx); len(st.Flows.Observe) != 3 {
		t.Fatalf("without NAT: %+v", st.Flows.Observe)
	}
	// Disabling removes features and the export.
	r = newR(FlowOptions{})
	if err := r.Apply(ctx, cfg, nil); err != nil {
		t.Fatal(err)
	}
	if st, _ = fake.Dump(ctx); st.Flows.Enabled || len(st.Flows.Observe) != 0 {
		t.Fatalf("disabled: %+v", st.Flows)
	}
}

// TestIPFIXStreamsDistinct: every IPFIX stream VPP exports to the collector has its own
// observation domain and source port; VPP refuses a second port for one domain (ADR-0039
// addendum). gdpi's stream is fixed in its C source (domain 2, port 4740).
func TestIPFIXStreamsDistinct(t *testing.T) {
	const gdpiDomain, gdpiPort = 2, 4740
	if NATLogDomain == 1 || NATLogDomain == gdpiDomain || NATLogSrcPort == gdpiPort || NATLogSrcPort == ExportPort {
		t.Fatalf("NAT event stream domain %d port %d collides with flowprobe (1) or gdpi (%d/%d)", NATLogDomain, NATLogSrcPort, gdpiDomain, gdpiPort)
	}
}
