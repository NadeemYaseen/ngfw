package ipfix

import (
	"log/slog"
	"net/netip"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/telemetry"
)

// gfwTemplate is gfw's IPv4 deny record (dataplane/plugins/gfw/export.c, ADR-0056).
var gfwTemplate = []tfield{
	{ieSourceIPv4, 4, 0}, {ieDestinationIPv4, 4, 0}, {ieSourcePort, 2, 0}, {ieDestinationPort, 2, 0},
	{ieProtocolIdentifier, 1, 0}, {ieTCPControlBits, 1, 0}, {ieIngressInterface, 4, 0}, {ieEgressInterface, 4, 0},
	{ieFlowDirection, 1, 0}, {ieFlowStartMillis, 8, 0}, {ieOctetDeltaCount, 4, 0}, {iePacketDeltaCount, 4, 0},
	{geVerdict, 1, pen}, {geACLIndex, 4, pen}, {geACLEntry, 4, pen},
}

func gfwRec(src, dst string, sport, dport uint16, rx, tx uint32, dir uint8, acl, entry uint32) []byte {
	return rec(nil).ip(src).ip(dst).u16(sport).u16(dport).u8(6).u8(0x02).u32(rx).u32(tx).u8(dir).
		u64(uint64(t0.UnixMilli())).u32(60).u32(1).u8(2).u32(acl).u32(entry)
}

// TestDenyRecords: gfw records become deny rows with the rule of their ACL entry, the zones of
// the interface where they were denied and the user at the source; an output-ACL deny is not
// mistaken for a duplicate transmit record.
func TestDenyRecords(t *testing.T) {
	sink := &captureSink{}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	c := New(Options{Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry(),
		Resolver: func(i uint32) string { return map[uint32]string{1: "eth1", 2: "wan0"}[i] },
		Observed: func(string) bool { return true },
		Zone:     func(n string) string { return map[string]string{"eth1": "lan", "wan0": "wan"}[n] },
		DenyRule: func(acl, entry uint32) string {
			if acl == 3 && entry == 7 {
				return "rule-9"
			}
			return "default"
		},
		User: func(a netip.Addr, at time.Time) string {
			if a == netip.MustParseAddr("192.168.1.10") && at.Equal(t0) {
				return "alice"
			}
			return ""
		},
	})
	flows, _ := p.Table("flows", telemetry.DefaultPolicy)
	var b msgBuilder
	b.template(300, gfwTemplate)
	b.data(300,
		gfwRec("192.168.1.10", "203.0.113.5", 51000, 23, 1, noInterface, 0, 3, 7), // input ACL of eth1
		gfwRec("203.0.113.9", "192.168.1.10", 40000, 22, 2, 1, 1, 4, 2),           // output ACL of eth1
	)
	c.Handle(b.bytes(uint32(t0.Unix()), 1), "169.254.255.1", "dev-1", flows)
	p.Flush(t.Context(), "flows")
	rows := sink.flows(t)
	if len(rows) != 2 {
		t.Fatalf("rows = %+v", rows)
	}
	r := rows[0]
	if r.Verdict != "deny" || r.RuleID != "rule-9" || r.Direction != "fwd" || r.InIf != "eth1" || r.OutIf != "" ||
		r.InZone != "lan" || r.OutZone != "" || r.ClientUser != "alice" || r.Packets != 1 || r.Bytes != 60 ||
		r.DstPort != 23 || r.TCPFlags != 0x02 || r.FlowStart != r.FlowEnd {
		t.Fatalf("input deny row = %+v", r)
	}
	r = rows[1]
	if r.Verdict != "deny" || r.RuleID != "default" || r.InIf != "wan0" || r.OutIf != "eth1" || r.InZone != "wan" || r.OutZone != "lan" {
		t.Fatalf("output deny row = %+v", r)
	}
}
