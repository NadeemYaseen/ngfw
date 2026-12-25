package ipfix

import (
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/telemetry"
)

// Captured from VPP 26.10 nat44-ed with "nat ipfix logging enable" (lab, 2026-11-26): the NAT
// template set (257 = NAT44 session create/delete, 258 addresses exhausted, 259/260 quotas,
// 261/262 NAT64) and one data set of three closed and three opened sessions 10.1.0.10 ->
// 10.2.0.1 (port-preserving).
var vppNATPackets = []string{
	"000a00386b08b9d3000000030000000100020028010100080143000800e600010008000400e10004000400010007000200e3000200ea0004",
	"000a00246b08b9d3000000030000000100020014010200030143000800e60001011b0004",
	"000a00286b08b9d3000000030000000100020018010300040143000800e6000101d2000401d70004",
	"000a00b06b08b9d40000000300000001010100a0000001a21a15e53e050a01000a0a02000106bebcbebc00000000000001a21a15e53e040a01000a0a02000106e022e02200000000000001a21a15e548050a01000a0a02000106c54cc54c00000000000001a21a15e548040a01000a0a02000106e02ae02a00000000000001a21a15e54f050a01000a0a02000106c554c55400000000000001a21a15e54f040a01000a0a02000106e030e03000000000",
}

func TestDecodeVPPNATEvents(t *testing.T) {
	d := NewDecoder(pen)
	var recs []Record
	for _, h := range vppNATPackets {
		b, _ := hex.DecodeString(h)
		m, err := d.Decode(b)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, m.Records...)
	}
	if len(recs) != 6 {
		t.Fatalf("records = %d", len(recs))
	}
	r := recs[1]
	if r.Kind != KindNAT || r.NATEvent != 4 || r.Proto != 6 || r.Src.String() != "10.1.0.10" || r.SrcPort != 0xe022 ||
		r.NATSrc.String() != "10.2.0.1" || r.NATSrcPort != 0xe022 || r.ObsTime.IsZero() {
		t.Fatalf("record = %+v", r)
	}
	c := New(Options{Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry()})
	row := c.natRow(&r, "vpp", "dev-1")
	if row.Event != "create" || row.SrcAddr != "::ffff:10.1.0.10" || row.NATSrcAddr != "::ffff:10.2.0.1" || row.DstAddr != "::" ||
		row.TS != r.ObsTime.Format("2006-01-02T15:04:05.000Z07:00") {
		t.Fatalf("row = %+v", row)
	}
	if natEventName(recs[0].NATEvent) != "delete" || natEventName(3) != "addresses_exhausted" || natEventName(13) != "quota_exceeded" {
		t.Fatal("event names")
	}
}

func TestNATEventsReachTheirTable(t *testing.T) {
	sink := &captureSink{}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	c := New(Options{Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry()})
	flows, _ := p.Table("flows", telemetry.DefaultPolicy)
	if c.natTable, err = p.Table("nat_events", telemetry.Policy{MaxRows: 100, FlushEvery: time.Second}); err != nil {
		t.Fatal(err)
	}
	for _, h := range vppNATPackets {
		b, _ := hex.DecodeString(h)
		c.Handle(b, "169.254.255.1", "dev-1", flows)
	}
	p.Flush(t.Context(), "nat_events")
	p.Flush(t.Context(), "flows")
	n := 0
	for _, r := range sink.rows {
		table, js, _ := strings.Cut(r, "|")
		if table == "flows" {
			t.Fatalf("NAT event written as a flow: %s", js)
		}
		var row NATRow
		if err := json.Unmarshal([]byte(js), &row); err != nil || row.DeviceID != "dev-1" || row.Exporter != "vpp" {
			t.Fatalf("row %s: %v", js, err)
		}
		n++
	}
	if n != 6 {
		t.Fatalf("nat rows = %d", n)
	}
}

// TestNATDataBeforeItsTemplate: a NAT data set that arrives before the NAT template is held
// across an unrelated template (flowprobe's) and decoded when its own template comes.
func TestNATDataBeforeItsTemplate(t *testing.T) {
	sink := &captureSink{}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	c := New(Options{Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry()})
	flows, _ := p.Table("flows", telemetry.DefaultPolicy)
	c.natTable, _ = p.Table("nat_events", telemetry.Policy{MaxRows: 100, FlushEvery: time.Second})
	feed := func(h string) {
		b, _ := hex.DecodeString(h)
		c.Handle(b, "169.254.255.1", "dev-1", flows)
	}
	feed(vppNATPackets[3]) // data first
	var b msgBuilder
	b.template(256, flowTemplate)
	c.Handle(b.bytes(uint32(t0.Unix()), 1), "169.254.255.1", "dev-1", flows) // an unrelated template
	feed(vppNATPackets[0])                                                   // the NAT template
	p.Flush(t.Context(), "nat_events")
	n := 0
	for _, r := range sink.rows {
		if strings.HasPrefix(r, "nat_events|") {
			n++
		}
	}
	if n != 6 {
		t.Fatalf("nat rows after late template = %d", n)
	}
}

// TestRuleAttribution: the initiator's flow record gets the rule the Rule hook finds; the
// reverse record does not ask (its tuple would match the return direction).
func TestRuleAttribution(t *testing.T) {
	sink := &captureSink{}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	var asked []string
	c := New(Options{Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry(), Resolver: func(i uint32) string { return "eth1" },
		Rule: func(inIf, _ string, proto uint8, src, dst netip.Addr, sport, dport uint16) string {
			asked = append(asked, src.String())
			return "rule-1"
		}})
	flows, _ := p.Table("flows", telemetry.DefaultPolicy)
	var b msgBuilder
	b.template(256, flowTemplate)
	b.data(256, flowRec("192.168.1.10", "1.1.1.1", 51000, 443, 0, 10, 5000))
	b.data(256, flowRec("1.1.1.1", "192.168.1.10", 443, 51000, 0, 10, 9000))
	c.Handle(b.bytes(uint32(t0.Unix()), 1), "169.254.255.1", "dev-1", flows)
	p.Flush(t.Context(), "flows")
	rows := sink.flows(t)
	if len(rows) != 2 || rows[0].RuleID != "rule-1" || rows[1].RuleID != "" || len(asked) != 1 || asked[0] != "192.168.1.10" {
		t.Fatalf("rows %+v asked %v", rows, asked)
	}
}
