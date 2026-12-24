package ipfix

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/gencore/ngfw/agent/internal/telemetry"
)

// ---------------------------------------------------------------------------------------------
// Minimal IPFIX encoder for tests (RFC 7011): templates with optional enterprise fields and data
// sets with fixed- and variable-length values.

type tfield struct {
	id     uint16
	length uint16 // 0xffff = variable
	pen    uint32 // 0 = IANA
}

type msgBuilder struct {
	sets [][]byte
}

func (b *msgBuilder) template(id uint16, fields []tfield) {
	var rec []byte
	rec = binary.BigEndian.AppendUint16(rec, id)
	rec = binary.BigEndian.AppendUint16(rec, uint16(len(fields)))
	for _, f := range fields {
		t := f.id
		if f.pen != 0 {
			t |= 0x8000
		}
		rec = binary.BigEndian.AppendUint16(rec, t)
		rec = binary.BigEndian.AppendUint16(rec, f.length)
		if f.pen != 0 {
			rec = binary.BigEndian.AppendUint32(rec, f.pen)
		}
	}
	b.sets = append(b.sets, set(2, rec))
}

func (b *msgBuilder) data(templateID uint16, records ...[]byte) {
	var body []byte
	for _, r := range records {
		body = append(body, r...)
	}
	b.sets = append(b.sets, set(templateID, body))
}

func set(id uint16, body []byte) []byte {
	var s []byte
	s = binary.BigEndian.AppendUint16(s, id)
	s = binary.BigEndian.AppendUint16(s, uint16(4+len(body)))
	return append(s, body...)
}

func (b *msgBuilder) bytes(exportTime uint32, seq uint32) []byte {
	var body []byte
	for _, s := range b.sets {
		body = append(body, s...)
	}
	var h []byte
	h = binary.BigEndian.AppendUint16(h, 10)
	h = binary.BigEndian.AppendUint16(h, uint16(16+len(body)))
	h = binary.BigEndian.AppendUint32(h, exportTime)
	h = binary.BigEndian.AppendUint32(h, seq)
	h = binary.BigEndian.AppendUint32(h, 7) // observation domain
	return append(h, body...)
}

// record helpers
type rec []byte

func (r rec) u8(v uint8) rec   { return append(r, v) }
func (r rec) u16(v uint16) rec { return binary.BigEndian.AppendUint16(r, v) }
func (r rec) u32(v uint32) rec { return binary.BigEndian.AppendUint32(r, v) }
func (r rec) u64(v uint64) rec { return binary.BigEndian.AppendUint64(r, v) }
func (r rec) ip(s string) rec {
	a := netip.MustParseAddr(s)
	if a.Is4() {
		b := a.As4()
		return append(r, b[:]...)
	}
	b := a.As16()
	return append(r, b[:]...)
}
func (r rec) vstr(s string) rec { return append(append(r, byte(len(s))), s...) }
func (r rec) ntp(t time.Time) rec {
	sec := uint32(t.Unix() + 2208988800)
	frac := uint32((uint64(t.Nanosecond()) << 32) / 1_000_000_000)
	return r.u32(sec).u32(frac)
}

const pen = LabPEN

var (
	flowTemplate = []tfield{
		{ieIngressInterface, 4, 0}, {ieEgressInterface, 4, 0}, {ieFlowDirection, 1, 0},
		{iePacketDeltaCount, 8, 0}, {ieFlowStartNanos, 8, 0}, {ieFlowEndNanos, 8, 0},
		{ieSourceIPv4, 4, 0}, {ieDestinationIPv4, 4, 0}, {ieProtocolIdentifier, 1, 0}, {ieOctetDeltaCount, 8, 0},
		{ieSourcePort, 2, 0}, {ieDestinationPort, 2, 0}, {ieTCPControlBits, 2, 0},
	}
	flow6Template = []tfield{
		{ieIngressInterface, 4, 0}, {ieEgressInterface, 4, 0}, {ieFlowDirection, 1, 0},
		{iePacketDeltaCount, 8, 0}, {ieSourceIPv6, 16, 0}, {ieDestinationIPv6, 16, 0},
		{ieProtocolIdentifier, 1, 0}, {ieOctetDeltaCount, 8, 0}, {ieSourcePort, 2, 0}, {ieDestinationPort, 2, 0},
	}
	contextTemplate = []tfield{
		{geSessionID, 8, pen}, {ieSourceIPv4, 4, 0}, {ieDestinationIPv4, 4, 0}, {ieProtocolIdentifier, 1, 0},
		{ieSourcePort, 2, 0}, {ieDestinationPort, 2, 0}, {geVRF, 4, pen},
		{geRuleID, 0xffff, pen}, {geVerdict, 1, pen}, {geInZone, 0xffff, pen}, {geOutZone, 0xffff, pen},
		{iePostNATSourceIPv4, 4, 0}, {iePostNAPTSourcePort, 2, 0},
	}
	appTemplate = []tfield{
		{geSessionID, 8, pen}, {geAppID, 4, pen}, {geAppName, 0xffff, pen}, {geAppCategory, 0xffff, pen},
		{geAppConfidence, 1, pen}, {geSNI, 0xffff, pen}, {geJA4, 0xffff, pen}, {geDPIRiskBitmap, 8, pen}, {geDPIState, 1, pen},
	}
)

var t0 = time.Date(2026, 11, 16, 9, 0, 0, 0, time.UTC)

func flowRec(src, dst string, sport, dport uint16, dir uint8, pkts, bytes uint64) []byte {
	return rec(nil).u32(1).u32(2).u8(dir).u64(pkts).ntp(t0).ntp(t0.Add(1500 * time.Millisecond)).
		ip(src).ip(dst).u8(6).u64(bytes).u16(sport).u16(dport).u16(0x18)
}

func contextRec(session uint64, src, dst string, sport, dport uint16) []byte {
	return rec(nil).u64(session).ip(src).ip(dst).u8(6).u16(sport).u16(dport).u32(0).
		vstr("6f1c2c1e-0000-4000-8000-000000000001").u8(1).vstr("lan").vstr("wan").ip("203.0.113.5").u16(40000)
}

func appRec(session uint64) []byte {
	return rec(nil).u64(session).u32(0x00070123).vstr("TLS.Cloudflare").vstr("Web").u8(6).
		vstr("one.one.one.one").vstr("t13d1516h2_8daaf6152771_e5627efa2ab1").u64(1<<6 | 1<<24).u8(1)
}

// ---------------------------------------------------------------------------------------------

type captureSink struct {
	mu   sync.Mutex
	rows []string
}

func (s *captureSink) Write(_ context.Context, table string, rows []byte, _ int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range strings.Split(strings.TrimRight(string(rows), "\n"), "\n") {
		s.rows = append(s.rows, table+"|"+l)
	}
	return nil
}
func (s *captureSink) Ping(context.Context) error { return nil }

func (s *captureSink) flows(t *testing.T) []FlowRow {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []FlowRow
	for _, r := range s.rows {
		table, js, _ := strings.Cut(r, "|")
		if table != "flows" {
			continue
		}
		var f FlowRow
		if err := json.Unmarshal([]byte(js), &f); err != nil {
			t.Fatal(err)
		}
		out = append(out, f)
	}
	return out
}

func setup(t *testing.T) (*Collector, *telemetry.Pipeline, *telemetry.Table, *captureSink) {
	t.Helper()
	sink := &captureSink{}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	c := New(Options{Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry(),
		Resolver: func(i uint32) string { return map[uint32]string{1: "eth1", 2: "wan0"}[i] }})
	tbl, err := p.Table("flows", c.opts.Policy)
	if err != nil {
		t.Fatal(err)
	}
	return c, p, tbl, sink
}

func TestDecodeFlowprobeRecord(t *testing.T) {
	var b msgBuilder
	b.template(256, flowTemplate)
	b.data(256, flowRec("192.168.1.10", "1.1.1.1", 51000, 443, 0, 10, 5000))
	d := NewDecoder(pen)
	msg, err := d.Decode(b.bytes(uint32(t0.Unix()), 1))
	if err != nil {
		t.Fatal(err)
	}
	if msg.Templates != 1 || len(msg.Records) != 1 || msg.ObservationDomain != 7 {
		t.Fatalf("msg = %+v", msg)
	}
	r := msg.Records[0]
	if r.Kind != KindFlow || r.IPVersion != 4 || r.Src.String() != "192.168.1.10" || r.DstPort != 443 || r.Packets != 10 || r.Bytes != 5000 || r.TCPFlags != 0x18 {
		t.Fatalf("record = %+v", r)
	}
	if !r.FlowStart.Equal(t0) || r.FlowEnd.Sub(r.FlowStart) != 1500*time.Millisecond {
		t.Fatalf("times = %v %v", r.FlowStart, r.FlowEnd)
	}
	// Data before its template is counted as undecodable, not an error.
	var b2 msgBuilder
	b2.data(300, contextRec(1, "10.0.0.1", "10.0.0.2", 1, 2))
	msg, err = NewDecoder(pen).Decode(b2.bytes(0, 2))
	if err != nil || msg.Undecodable != 1 || len(msg.Records) != 0 {
		t.Fatalf("unknown template: %+v %v", msg, err)
	}
	if _, err := d.Decode([]byte{0, 5, 0, 0}); err == nil {
		t.Fatal("short packet accepted")
	}
	if _, err := d.Decode(append([]byte{0, 99}, make([]byte, 30)...)); err == nil {
		t.Fatal("unknown version accepted")
	}
}

func TestJoinContextAndAppMetadata(t *testing.T) {
	c, p, tbl, sink := setup(t)
	var b msgBuilder
	b.template(256, flowTemplate)
	b.template(300, contextTemplate)
	b.template(301, appTemplate)
	// Context and app metadata first, then both directions of the flow plus an unrelated flow.
	b.data(300, contextRec(42, "192.168.1.10", "1.1.1.1", 51000, 443))
	b.data(301, appRec(42))
	b.data(256,
		flowRec("192.168.1.10", "1.1.1.1", 51000, 443, 0, 10, 5000),
		flowRec("1.1.1.1", "192.168.1.10", 443, 51000, 1, 8, 9000),
		flowRec("192.168.1.11", "8.8.8.8", 5353, 53, 0, 1, 80),
	)
	c.Handle(b.bytes(uint32(t0.Unix()), 1), "127.0.0.1", p.DeviceID(), tbl)
	p.Flush(context.Background(), "flows")
	rows := sink.flows(t)
	if len(rows) != 3 {
		t.Fatalf("rows = %d", len(rows))
	}
	fwd, rev, other := rows[0], rows[1], rows[2]
	if fwd.SessionID != 42 || rev.SessionID != 42 || other.SessionID != 0 {
		t.Fatalf("session ids = %d %d %d", fwd.SessionID, rev.SessionID, other.SessionID)
	}
	if fwd.App != "TLS.Cloudflare" || fwd.SNI != "one.one.one.one" || fwd.AppConfidence != 6 || fwd.AppCategory != "Web" || !strings.HasPrefix(fwd.JA4, "t13d") {
		t.Fatalf("app fields = %+v", fwd)
	}
	if strings.Join(fwd.DPIRisks, ",") != "TLS_SELFSIGNED_CERTIFICATE,TLS_MISSING_SNI" {
		t.Fatalf("risks = %v", fwd.DPIRisks)
	}
	if fwd.InZone != "lan" || fwd.OutZone != "wan" || fwd.Verdict != "allow" || fwd.RuleID == "" {
		t.Fatalf("context = %+v", fwd)
	}
	if fwd.NATSrcAddr != "::ffff:203.0.113.5" || fwd.NATSrcPort != 40000 {
		t.Fatalf("nat = %s %d", fwd.NATSrcAddr, fwd.NATSrcPort)
	}
	if fwd.SrcAddr != "::ffff:192.168.1.10" || fwd.InIf != "eth1" || fwd.OutIf != "wan0" || fwd.Direction != "fwd" || rev.Direction != "rev" {
		t.Fatalf("addressing = %+v", fwd)
	}
	if fwd.Exporter != "vpp" || fwd.DeviceID != "dev-1" || fwd.FlowStart != "2026-11-16T09:00:00.000Z" || fwd.FlowEnd != "2026-11-16T09:00:01.500Z" {
		t.Fatalf("meta = %+v", fwd)
	}
	if other.Verdict != "allow" || other.App != "" || other.DPIRisks == nil {
		t.Fatalf("unjoined row = %+v", other)
	}
	if got := testutil.ToFloat64(c.mJoins.WithLabelValues("hit")); got != 2 {
		t.Fatalf("join hits = %v", got)
	}
	if got := testutil.ToFloat64(c.mRecords.WithLabelValues("context")); got != 1 {
		t.Fatalf("context records = %v", got)
	}
}

func TestAppBeforeContextAndIPv6(t *testing.T) {
	c, p, tbl, sink := setup(t)
	var b msgBuilder
	b.template(301, appTemplate)
	b.template(300, contextTemplate)
	b.template(257, flow6Template)
	b.data(301, appRec(7)) // orphan, attached when the context arrives
	b.data(300, contextRec(7, "192.168.1.20", "9.9.9.9", 1000, 853))
	v6 := rec(nil).u32(1).u32(2).u8(0).u64(3).ip("2001:db8::1").ip("2001:db8::2").u8(17).u64(300).u16(5000).u16(53)
	b.data(257, v6)
	c.Handle(b.bytes(uint32(t0.Unix()), 1), "192.0.2.9", p.DeviceID(), tbl)
	var b2 msgBuilder
	b2.template(256, flowTemplate)
	b2.data(256, flowRec("9.9.9.9", "192.168.1.20", 853, 1000, 1, 2, 200))
	c.Handle(b2.bytes(uint32(t0.Unix()), 2), "192.0.2.9", p.DeviceID(), tbl)
	p.Flush(context.Background(), "flows")
	rows := sink.flows(t)
	if len(rows) != 2 {
		t.Fatalf("rows = %d", len(rows))
	}
	if rows[0].IPVersion != 6 || rows[0].SrcAddr != "2001:db8::1" || rows[0].Proto != 17 || rows[0].Exporter != "192.0.2.9" {
		t.Fatalf("v6 row = %+v", rows[0])
	}
	if rows[1].SessionID != 7 || rows[1].App != "TLS.Cloudflare" {
		t.Fatalf("orphan app not attached: %+v", rows[1])
	}
}

func TestContextTableBoundsAndTTL(t *testing.T) {
	now := t0
	tbl := newContextTable(2, time.Minute, func() time.Time { return now })
	mk := func(id uint64, port uint16) *Record {
		return &Record{SessionID: id, HasSession: true, Proto: 6, Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("10.0.0.2"), SrcPort: port, DstPort: 80}
	}
	if !tbl.putContext(mk(1, 1)) || !tbl.putContext(mk(2, 2)) {
		t.Fatal("put failed")
	}
	if tbl.putContext(mk(3, 3)) {
		t.Fatal("table over its cap")
	}
	if !tbl.putContext(mk(1, 1)) {
		t.Fatal("refresh of an existing key must succeed when full")
	}
	now = now.Add(30 * time.Second)
	_ = tbl.lookup(mk(0, 1)) // refreshes session 1
	now = now.Add(45 * time.Second)
	tbl.sweep()
	if tbl.len() != 1 || tbl.lookup(mk(0, 1)) == nil || tbl.lookup(mk(0, 2)) != nil {
		t.Fatalf("after sweep len=%d", tbl.len())
	}
}

// TestContextTableTupleReuse: a 5-tuple reused by a new connection (a new session id) replaces
// the context, and nothing of the old session stays indexed after the sweep (soak finding: the
// old byID entry kept every reused tuple's context alive).
func TestContextTableTupleReuse(t *testing.T) {
	now := t0
	tbl := newContextTable(100, time.Minute, func() time.Time { return now })
	mk := func(id uint64) *Record {
		return &Record{SessionID: id, HasSession: true, Proto: 6, Src: netip.MustParseAddr("10.0.0.1"), Dst: netip.MustParseAddr("10.0.0.2"), SrcPort: 1000, DstPort: 80}
	}
	for id := uint64(1); id <= 50; id++ {
		tbl.putContext(mk(id))
		tbl.putApp(&Record{SessionID: id, HasApp: true, AppName: "HTTP"})
	}
	if len(tbl.byID) != 1 || tbl.byID[50] == nil || tbl.lookup(mk(0)).sessionID != 50 {
		t.Fatalf("after reuse: %d ids indexed", len(tbl.byID))
	}
	// App metadata of the replaced session must not attach to the new one.
	tbl.putApp(&Record{SessionID: 3, HasApp: true, AppName: "SSH"})
	if a := tbl.lookup(mk(0)).app; a == nil || a.AppName != "HTTP" {
		t.Fatalf("app of the current session: %+v", a)
	}
	now = now.Add(2 * time.Minute)
	tbl.sweep()
	if tbl.len() != 0 || len(tbl.byID) != 0 || len(tbl.orphan) != 0 {
		t.Fatalf("left after sweep: %d keys, %d ids, %d orphans", tbl.len(), len(tbl.byID), len(tbl.orphan))
	}
}

func TestRiskNames(t *testing.T) {
	if RiskNamesFromBitmap(0) != nil || RiskNamesFromBitmap(1) != nil {
		t.Fatal("NO_RISK must yield nothing")
	}
	got := RiskNamesFromBitmap(1<<1 | 1<<63)
	if len(got) != 2 || got[0] != "URL_POSSIBLE_XSS" || got[1] != "RISK_63" {
		t.Fatalf("risks = %v", got)
	}
}

func TestCollectorOverUDP(t *testing.T) {
	sink := &captureSink{}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	// Reserve a free port.
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := l.LocalAddr().String()
	_ = l.Close()
	c := New(Options{Listen: addr, Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry(),
		Policy: telemetry.Policy{MaxRows: 1, FlushEvery: 50 * time.Millisecond, DropNewest: true}})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = c.Run(ctx, p); close(done) }()
	go func() { _ = p.Run(ctx) }()

	var b msgBuilder
	b.template(256, flowTemplate)
	b.data(256, flowRec("192.168.1.10", "1.1.1.1", 51000, 443, 0, 10, 5000))
	pkt := b.bytes(uint32(t0.Unix()), 1)
	deadline := time.Now().Add(5 * time.Second)
	for len(sink.flows(t)) == 0 && time.Now().Before(deadline) {
		if conn, err := net.Dial("udp", addr); err == nil {
			_, _ = conn.Write(pkt)
			_ = conn.Close()
		}
		time.Sleep(50 * time.Millisecond)
	}
	cancel()
	<-done
	rows := sink.flows(t)
	if len(rows) == 0 || rows[0].Exporter != "vpp" || rows[0].Bytes != 5000 {
		t.Fatalf("rows over UDP = %+v", rows)
	}
	if testutil.ToFloat64(c.mPackets) == 0 {
		t.Fatal("packet counter")
	}
}

func FuzzDecode(f *testing.F) {
	var b msgBuilder
	b.template(256, flowTemplate)
	b.template(300, contextTemplate)
	b.data(256, flowRec("192.168.1.10", "1.1.1.1", 51000, 443, 0, 10, 5000))
	b.data(300, contextRec(1, "192.168.1.10", "1.1.1.1", 51000, 443))
	f.Add(b.bytes(1, 1))
	f.Add([]byte{0, 10, 0, 16, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Fuzz(func(t *testing.T, data []byte) {
		d := NewDecoder(pen)
		_, _ = d.Decode(data) // must never panic
	})
}

func TestGeoEnrichment(t *testing.T) {
	c := New(Options{Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry(), Resolver: func(i uint32) string { return "" },
		Geo: func(a netip.Addr) (string, uint32) {
			if a == netip.MustParseAddr("8.8.8.8") {
				return "US", 15169
			}
			return "", 0
		}})
	row := c.row(&Record{Src: netip.MustParseAddr("10.0.0.5"), Dst: netip.MustParseAddr("8.8.8.8"), ExportTime: time.Now()}, "vpp", "dev-1")
	if row.DstCountry != "US" || row.DstASN != 15169 || row.SrcCountry != "" || row.SrcASN != 0 {
		t.Fatalf("enrichment: %+v", row)
	}
}

// TestObservedDedup: with flowprobe on rx and tx of observed interfaces, a packet forwarded
// between two observed interfaces is exported twice; the tx copy is dropped (ADR-0029 §2).
func TestObservedDedup(t *testing.T) {
	_, p, tbl, sink := setup(t)
	names := map[uint32]string{1: "eth1", 2: "wan0", 3: "dmz0"}
	c := New(Options{Logger: slog.New(slog.DiscardHandler), Registerer: prometheus.NewRegistry(),
		Resolver: func(i uint32) string { return names[i] },
		Observed: func(n string) bool { return n == "eth1" || n == "dmz0" }}) // wan0 is the NAT outside
	flow := func(in, out uint32, dir uint8, dport uint16) []byte {
		return rec(nil).u32(in).u32(out).u8(dir).u64(1).ntp(t0).ntp(t0).ip("10.0.1.5").ip("10.20.0.9").u8(6).u64(60).u16(40000).u16(dport).u16(2)
	}
	var b msgBuilder
	b.template(256, flowTemplate)
	b.data(256,
		flow(1, ^uint32(0), 0, 1), // rx on eth1 (no egress yet): kept, out_if empty
		flow(2, 1, 1, 2),          // tx on eth1 of a packet from the unobserved WAN: kept
		flow(1, 3, 1, 3),          // tx on dmz0 of a packet already recorded at eth1 rx: dropped
	)
	c.Handle(b.bytes(uint32(t0.Unix()), 1), "169.254.255.1", p.DeviceID(), tbl)
	p.Flush(context.Background(), "flows")
	rows := sink.flows(t)
	if len(rows) != 2 || rows[0].DstPort != 1 || rows[0].OutIf != "" || rows[1].DstPort != 2 || rows[1].InIf != "wan0" || rows[1].Exporter != "vpp" {
		t.Fatalf("rows: %+v", rows)
	}
}

// TestDataBeforeTemplate: VPP sends templates on a timer, so the first data after a start
// arrives first. The collector holds it and decodes it when the template comes.
func TestDataBeforeTemplate(t *testing.T) {
	c, p, tbl, sink := setup(t)
	var data msgBuilder
	data.data(256, flowRec("10.0.1.5", "1.1.1.1", 40000, 443, 0, 3, 300))
	c.Handle(data.bytes(uint32(t0.Unix()), 1), "169.254.255.1", p.DeviceID(), tbl)
	p.Flush(context.Background(), "flows")
	if n := len(sink.flows(t)); n != 0 {
		t.Fatalf("decoded without a template: %d rows", n)
	}
	var tmpl msgBuilder
	tmpl.template(256, flowTemplate)
	c.Handle(tmpl.bytes(uint32(t0.Unix()), 2), "169.254.255.1", p.DeviceID(), tbl)
	p.Flush(context.Background(), "flows")
	rows := sink.flows(t)
	if len(rows) != 1 || rows[0].DstPort != 443 || rows[0].Exporter != "vpp" {
		t.Fatalf("after the template: %+v", rows)
	}
	// Replayed once only.
	c.Handle(tmpl.bytes(uint32(t0.Unix()), 3), "169.254.255.1", p.DeviceID(), tbl)
	p.Flush(context.Background(), "flows")
	if n := len(sink.flows(t)); n != 1 {
		t.Fatalf("replayed twice: %d rows", n)
	}
}

// TestInitiatorDirection: flowprobe's flowDirection says where a record was observed, not who
// opened the connection. For a connection from the Internet to a published LAN server, the LAN
// server's reply is observed first on the inside interface; the collector still labels the
// Internet client's direction "fwd" because its first packet starts earlier (ADR-0029 §7).
func TestInitiatorDirection(t *testing.T) {
	c, p, tbl, sink := setup(t)
	// The user of the client address is stamped on both directions (ADR-0055).
	c.opts.User = func(a netip.Addr, when time.Time) string {
		if a.Unmap() == netip.MustParseAddr("198.51.100.10") && !when.Before(t0) {
			return "alice"
		}
		return ""
	}
	at := func(src, dst string, sport, dport uint16, start time.Time) []byte {
		return rec(nil).u32(1).u32(2).u8(0).u64(4).ntp(start).ntp(start.Add(time.Millisecond)).
			ip(src).ip(dst).u8(6).u64(240).u16(sport).u16(dport).u16(0x12)
	}
	var b msgBuilder
	b.template(256, flowTemplate)
	b.data(256,
		at("192.168.10.10", "198.51.100.10", 80, 48860, t0.Add(2*time.Millisecond)), // server reply, listed first
		at("198.51.100.10", "192.168.10.10", 48860, 80, t0),                         // client SYN, starts earlier
	)
	c.Handle(b.bytes(uint32(t0.Unix()), 1), "169.254.255.1", p.DeviceID(), tbl)
	// A later export of the same connection keeps the orientation.
	var b2 msgBuilder
	b2.data(256, at("192.168.10.10", "198.51.100.10", 80, 48860, t0.Add(time.Second)))
	c.Handle(b2.bytes(uint32(t0.Unix()), 2), "169.254.255.1", p.DeviceID(), tbl)
	p.Flush(context.Background(), "flows")
	rows := sink.flows(t)
	got := []string{}
	for _, r := range rows {
		got = append(got, r.Direction+" "+strings.TrimPrefix(r.SrcAddr, "::ffff:")+" "+r.ClientUser)
	}
	if strings.Join(got, ",") != "fwd 198.51.100.10 alice,rev 192.168.10.10 alice,rev 192.168.10.10 alice" {
		t.Fatalf("directions: %v", got)
	}
}

// gdpiTemplate is the record gdpi exports (dataplane/plugins/gdpi/export.c): the initiator's
// 5-tuple, a session id and the app fields, fixed-size NUL-padded strings.
var gdpiTemplate = []tfield{
	{ieSourceIPv4, 4, 0}, {ieDestinationIPv4, 4, 0}, {ieSourcePort, 2, 0}, {ieDestinationPort, 2, 0},
	{ieProtocolIdentifier, 1, 0}, {geSessionID, 8, pen}, {geAppID, 4, pen}, {geAppName, 32, pen},
	{geAppCategory, 24, pen}, {geAppConfidence, 1, pen}, {geSNI, 64, pen}, {geJA4, 36, pen}, {geDPIRiskBitmap, 8, pen},
	{geDPIState, 1, pen},
}

func padded(s string, n int) []byte { return append([]byte(s), make([]byte, n-len(s))...) }

func gdpiRec(session uint64, src, dst string, sport, dport uint16, app, cat, sni string) []byte {
	return gdpiRecState(session, src, dst, sport, dport, app, cat, sni, 1)
}

func gdpiRecState(session uint64, src, dst string, sport, dport uint16, app, cat, sni string, state uint8) []byte {
	r := rec(nil).ip(src).ip(dst).u16(sport).u16(dport).u8(6).u64(session).u32(0x00910124)
	r = append(r, padded(app, 32)...)
	r = append(r, padded(cat, 24)...)
	r = r.u8(100)
	r = append(r, padded(sni, 64)...)
	ja4 := ""
	if strings.HasPrefix(app, "TLS.") {
		ja4 = "t13d1516h2_8daaf6152771_02713d6af862"
	}
	r = append(r, padded(ja4, 36)...)
	return r.u64(0).u8(state)
}

func TestGdpiContextRecordCarriesApp(t *testing.T) {
	c, p, tbl, sink := setup(t)
	c.opts.WebCategories = func(host string) []string {
		if host == "www.youtube.com" {
			return []string{"audio-video"}
		}
		return nil
	}
	var b msgBuilder
	b.template(256, flowTemplate)
	b.template(256+1, gdpiTemplate)
	b.data(257, gdpiRec(1<<56|7, "10.0.1.2", "10.0.2.2", 58256, 443, "TLS.YouTube", "Media", "www.youtube.com"))
	b.data(256,
		flowRec("10.0.1.2", "10.0.2.2", 58256, 443, 0, 10, 2308),
		flowRec("10.0.2.2", "10.0.1.2", 443, 58256, 1, 8, 8811),
	)
	c.Handle(b.bytes(uint32(t0.Unix()), 1), "127.0.0.1", p.DeviceID(), tbl)
	p.Flush(context.Background(), "flows")
	rows := sink.flows(t)
	if len(rows) != 2 {
		t.Fatalf("rows = %d", len(rows))
	}
	for _, r := range rows {
		if r.App != "TLS.YouTube" || r.AppCategory != "Media" || r.SNI != "www.youtube.com" || r.AppConfidence != 100 ||
			r.JA4 != "t13d1516h2_8daaf6152771_02713d6af862" {
			t.Fatalf("app fields = %+v", r)
		}
		if strings.Join(r.WebCategories, ",") != "audio-video" { // the site's URL categories (TEL-14)
			t.Fatalf("web categories = %v", r.WebCategories)
		}
		if r.SessionID != 1<<56|7 || r.Verdict != "allow" {
			t.Fatalf("context = %+v", r)
		}
	}
	if got := testutil.ToFloat64(c.mRecords.WithLabelValues("context")); got != 1 {
		t.Fatalf("context records = %v", got)
	}
}

// A flow application control blocked (DPI state 3, ADR-0034) is recorded as denied.
func TestGdpiBlockedFlowIsDenied(t *testing.T) {
	c, p, tbl, sink := setup(t)
	var b msgBuilder
	b.template(256, flowTemplate)
	b.template(256+1, gdpiTemplate)
	b.data(257, gdpiRecState(1<<56|8, "10.0.1.2", "10.0.2.2", 58257, 443, "TLS.YouTube", "Media", "www.youtube.com", DPIStateBlocked))
	b.data(256, flowRec("10.0.1.2", "10.0.2.2", 58257, 443, 0, 4, 900))
	c.Handle(b.bytes(uint32(t0.Unix()), 1), "127.0.0.1", p.DeviceID(), tbl)
	p.Flush(context.Background(), "flows")
	rows := sink.flows(t)
	if len(rows) != 1 || rows[0].Verdict != "deny" || rows[0].App != "TLS.YouTube" {
		t.Fatalf("rows = %+v", rows)
	}
}

// gdpiEndTemplate is gdpi's end-of-flow record (ADR-0101): the classification fields, then the
// flow's times, why it ended, the TCP FIN/RST bits and each direction's totals.
var gdpiEndTemplate = append(append([]tfield{}, gdpiTemplate...),
	tfield{ieFlowStartMillis, 8, 0}, tfield{ieFlowEndMillis, 8, 0}, tfield{ieFlowEndReason, 1, 0}, tfield{ieTCPControlBits, 1, 0},
	tfield{ieInitiatorOctets, 8, 0}, tfield{ieResponderOctets, 8, 0}, tfield{ieInitiatorPackets, 8, 0}, tfield{ieResponderPackets, 8, 0})

func gdpiEndRec(session uint64, sport uint16, state, reason, tcp uint8) []byte {
	r := rec(gdpiRecState(session, "10.0.1.2", "10.0.2.2", sport, 443, "TLS.YouTube", "Media", "www.youtube.com", state))
	return r.u64(uint64(t0.UnixMilli())).u64(uint64(t0.Add(90 * time.Second).UnixMilli())).u8(reason).u8(tcp).
		u64(2308).u64(88110).u64(10).u64(80)
}

func TestGdpiEndRecord(t *testing.T) {
	c, p, tbl, sink := setup(t)
	var err error
	if c.endTable, err = p.Table("session_ends", c.opts.Policy); err != nil {
		t.Fatal(err)
	}
	var b msgBuilder
	b.template(256, flowTemplate)
	b.template(258, gdpiEndTemplate)
	b.data(258,
		gdpiEndRec(1<<56|9, 58260, 1, endDetected, tcpFIN),
		gdpiEndRec(1<<56|10, 58261, 2, endDetected, tcpFIN|tcpRST),
		gdpiEndRec(1<<56|11, 58262, 1, endIdle, 0),
		gdpiEndRec(1<<56|12, 58263, DPIStateBlocked, endIdle, 0),
	)
	// flowprobe's last record of the first flow, after its end: still joined.
	b.data(256, flowRec("10.0.2.2", "10.0.1.2", 443, 58260, 1, 8, 8811))
	c.Handle(b.bytes(uint32(t0.Unix()), 1), "127.0.0.1", p.DeviceID(), tbl)
	p.Flush(context.Background(), "flows")
	p.Flush(context.Background(), "session_ends")
	if rows := sink.flows(t); len(rows) != 1 || rows[0].App != "TLS.YouTube" || rows[0].SessionID != 1<<56|9 {
		t.Fatalf("flow after end = %+v", rows)
	}
	var ends []SessionEndRow
	for _, r := range sink.rows {
		if table, js, _ := strings.Cut(r, "|"); table == "session_ends" {
			var e SessionEndRow
			if err := json.Unmarshal([]byte(js), &e); err != nil {
				t.Fatal(err)
			}
			ends = append(ends, e)
		}
	}
	if len(ends) != 4 {
		t.Fatalf("ends = %+v", ends)
	}
	e := ends[0]
	if e.Reason != "fin" || e.SessionID != 1<<56|9 || e.SrcAddr != "::ffff:10.0.1.2" || e.SrcPort != 58260 || e.DstPort != 443 ||
		e.App != "TLS.YouTube" || e.SNI != "www.youtube.com" || e.BytesFwd != 2308 || e.BytesRev != 88110 || e.PktsFwd != 10 || e.PktsRev != 80 ||
		e.StartTS != "2026-11-16T09:00:00.000Z" || e.TS != "2026-11-16T09:01:30.000Z" || e.DPIRisks == nil {
		t.Fatalf("end = %+v", e)
	}
	for i, want := range []string{"fin", "rst", "idle", "policy"} {
		if ends[i].Reason != want {
			t.Fatalf("end %d reason = %q, want %q", i, ends[i].Reason, want)
		}
	}
	if got := testutil.ToFloat64(c.mRecords.WithLabelValues("end")); got != 4 {
		t.Fatalf("end records = %v", got)
	}
}
