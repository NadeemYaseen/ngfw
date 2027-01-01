package ipfix

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/netns"
	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/ipfixseq"
)

// FlowRow mirrors gencore.flows (central/migrations/clickhouse/001_schema.sql).
type FlowRow struct {
	TS            string   `json:"ts"`
	FlowStart     string   `json:"flow_start"`
	FlowEnd       string   `json:"flow_end"`
	DeviceID      string   `json:"device_id"`
	SessionID     uint64   `json:"session_id"`
	VRF           uint32   `json:"vrf"`
	InIf          string   `json:"in_if"`
	OutIf         string   `json:"out_if"`
	InZone        string   `json:"in_zone"`
	OutZone       string   `json:"out_zone"`
	Direction     string   `json:"direction"`
	IPVersion     uint8    `json:"ip_version"`
	Proto         uint8    `json:"proto"`
	SrcAddr       string   `json:"src_addr"`
	DstAddr       string   `json:"dst_addr"`
	SrcPort       uint16   `json:"src_port"`
	DstPort       uint16   `json:"dst_port"`
	NATSrcAddr    string   `json:"nat_src_addr"`
	NATDstAddr    string   `json:"nat_dst_addr"`
	NATSrcPort    uint16   `json:"nat_src_port"`
	NATDstPort    uint16   `json:"nat_dst_port"`
	TCPFlags      uint8    `json:"tcp_flags"`
	Packets       uint64   `json:"packets"`
	Bytes         uint64   `json:"bytes"`
	TOS           uint8    `json:"tos"`
	RuleID        string   `json:"rule_id"`
	Verdict       string   `json:"verdict"`
	App           string   `json:"app"`
	AppCategory   string   `json:"app_category"`
	AppConfidence uint8    `json:"app_confidence"`
	SNI           string   `json:"sni"`
	WebCategories []string `json:"web_categories"`
	JA4           string   `json:"ja4"`
	DPIRisks      []string `json:"dpi_risks"`
	SrcCountry    string   `json:"src_country"`
	DstCountry    string   `json:"dst_country"`
	SrcASN        uint32   `json:"src_asn"`
	DstASN        uint32   `json:"dst_asn"`
	ClientUser    string   `json:"client_user"`
	Exporter      string   `json:"exporter"`
}

// NATRow mirrors gencore.nat_events (central/migrations/clickhouse/004_nat_events.sql): one NAT
// event as logged per RFC 8158 (session create/delete, address or port exhaustion, quota).
type NATRow struct {
	TS         string `json:"ts"`
	DeviceID   string `json:"device_id"`
	Event      string `json:"event"`
	IPVersion  uint8  `json:"ip_version"`
	Proto      uint8  `json:"proto"`
	VRF        uint32 `json:"vrf"`
	SrcAddr    string `json:"src_addr"`
	SrcPort    uint16 `json:"src_port"`
	NATSrcAddr string `json:"nat_src_addr"`
	NATSrcPort uint16 `json:"nat_src_port"`
	DstAddr    string `json:"dst_addr"`
	DstPort    uint16 `json:"dst_port"`
	NATDstAddr string `json:"nat_dst_addr"`
	NATDstPort uint16 `json:"nat_dst_port"`
	PoolID     uint32 `json:"pool_id"`
	Limit      uint32 `json:"limit"`
	Exporter   string `json:"exporter"`
	// User was logged in at the inside address at that time (ADR-0183 §5).
	User string `json:"user"`
}

// SessionEndRow mirrors gencore.session_ends (migration 008, ADR-0101): a flow the data plane
// ended, with why and each direction's totals. Src is the initiator.
type SessionEndRow struct {
	TS            string   `json:"ts"`
	DeviceID      string   `json:"device_id"`
	SessionID     uint64   `json:"session_id"`
	StartTS       string   `json:"start_ts"`
	Reason        string   `json:"reason"`
	IPVersion     uint8    `json:"ip_version"`
	Proto         uint8    `json:"proto"`
	SrcAddr       string   `json:"src_addr"`
	SrcPort       uint16   `json:"src_port"`
	DstAddr       string   `json:"dst_addr"`
	DstPort       uint16   `json:"dst_port"`
	App           string   `json:"app"`
	AppCategory   string   `json:"app_category"`
	AppConfidence uint8    `json:"app_confidence"`
	SNI           string   `json:"sni"`
	DPIRisks      []string `json:"dpi_risks"`
	BytesFwd      uint64   `json:"bytes_fwd"`
	BytesRev      uint64   `json:"bytes_rev"`
	PktsFwd       uint64   `json:"pkts_fwd"`
	PktsRev       uint64   `json:"pkts_rev"`
	Exporter      string   `json:"exporter"`
}

// IPFIX flowEndReason values gdpi sends (ADR-0101).
const (
	endIdle     = 1
	endDetected = 3
	tcpFIN      = 0x01
	tcpRST      = 0x04
)

// endReason names why a flow ended, in sessions.close_reason terms: application control blocked
// it (policy), TCP closed it (fin, rst), or the data plane expired it idle (idle; the
// correlation engine's own guess is "timeout").
func endReason(r *Record) string {
	switch {
	case r.DPIState == DPIStateBlocked:
		return "policy"
	case r.EndReason == endDetected && r.TCPFlags&tcpRST != 0:
		return "rst"
	case r.EndReason == endDetected:
		return "fin"
	}
	return "idle"
}

func (c *Collector) endRow(r *Record, exporter, deviceID string) SessionEndRow {
	end, start := r.FlowEnd, r.FlowStart
	if end.IsZero() {
		end = r.ExportTime
	}
	if start.IsZero() {
		start = end
	}
	risks := RiskNamesFromBitmap(r.RiskBitmap)
	if risks == nil {
		risks = []string{}
	}
	return SessionEndRow{
		TS: stamp(end), DeviceID: deviceID, SessionID: r.SessionID, StartTS: stamp(start), Reason: endReason(r),
		IPVersion: r.IPVersion, Proto: r.Proto, SrcAddr: ip6(r.Src), SrcPort: r.SrcPort, DstAddr: ip6(r.Dst), DstPort: r.DstPort,
		App: r.AppName, AppCategory: r.AppCategory, AppConfidence: r.AppConfidence, SNI: r.SNI, DPIRisks: risks,
		BytesFwd: r.InitOctets, BytesRev: r.RespOctets, PktsFwd: r.InitPackets, PktsRev: r.RespPackets, Exporter: exporter,
	}
}

// natEventNames maps IANA natEvent values (RFC 8158 §4.1) to the nat_events.event enum.
func natEventName(v uint8) string {
	switch v {
	case 1, 4, 6, 8, 10, 14:
		return "create"
	case 2, 5, 7, 9, 11, 15:
		return "delete"
	case 3:
		return "addresses_exhausted"
	case 12:
		return "ports_exhausted"
	case 13:
		return "quota_exceeded"
	default:
		return "other"
	}
}

// InterfaceResolver maps VPP sw_if_index values to names; nil renders "if<n>".
type InterfaceResolver func(index uint32) string

// Options configures the collector.
type Options struct {
	// Listen is the UDP address (default 127.0.0.1:4739; the production path binds the
	// link-local tap address inside the data-plane namespace, 06-ipfix-design.md §3).
	Listen string
	// PEN is the enterprise number of the Gencore IEs (LabPEN until IANA assigns one).
	PEN uint32
	// ReadBuffer sets SO_RCVBUF (default 16 MiB; needs net.core.rmem_max).
	ReadBuffer int
	// ContextTTL evicts session context not refreshed for this long (default 6 min = passive
	// timer + 60 s on the Enterprise tier).
	ContextTTL time.Duration
	// MaxContexts caps the join table; beyond it new contexts are dropped and counted.
	MaxContexts int
	Resolver    InterfaceResolver
	Logger      *slog.Logger
	Registerer  prometheus.Registerer
	Now         func() time.Time
	// Policy for the flows table.
	Policy telemetry.Policy
	// Geo enriches public addresses with country and ASN (TEL-08); nil disables it.
	Geo func(netip.Addr) (country string, asn uint32)
	// WebCategories returns the URL categories of a site name (TEL-14, ADR-0089); nil leaves
	// web_categories empty.
	WebCategories func(host string) []string
	// Netns binds Listen inside this network namespace (e.g. /run/netns/dataplane); empty = the
	// agent's own namespace.
	Netns string
	// Observed reports whether flowprobe observes an interface (by resolved name). A transmit
	// record whose ingress interface is observed duplicates that interface's receive record and
	// is dropped (ADR-0029 §2). Nil keeps every record.
	Observed func(ifName string) bool
	// Zone maps a resolved interface name to its policy zone for in_zone/out_zone; nil leaves
	// them to the session context (Gencore IEs) or the correlation engine.
	Zone func(ifName string) string
	// Rule attributes a new connection to the policy rule it matched: at the input of its
	// ingress interface, or by its zone pair while gfw v2 enforces, from the egress interface's
	// zone (vpprender.Renderer.MatchRule); nil leaves rule_id to the session context.
	Rule func(inIf, outIf string, proto uint8, src, dst netip.Addr, sport, dport uint16) string
	// DenyRule maps the ACL entry of a gfw deny record to its policy rule id, or default,
	// intra:<zone> (vpprender.Renderer.DeniedRule, ADR-0056); nil leaves rule_id empty.
	DenyRule func(aclIndex, entry uint32) string
	// User returns who was logged in at a client address at a time (ADR-0055); nil: no users.
	User func(addr netip.Addr, at time.Time) string
	// Lost follows the exporters' sequence numbers (ADR-0183 §7); nil: losses go unnoticed.
	Lost *ipfixseq.Detector
	// OnNAT is called for every NAT event (syslog/SIEM forwarding, ADR-0039); nil disables it.
	OnNAT func(NATRow)
}

// Collector is a telemetry.Source that turns IPFIX export into gencore.flows rows.
type Collector struct {
	opts Options
	log  *slog.Logger
	dec  *Decoder
	ctxs *contextTable

	// pending holds packets that arrived before their template (VPP sends templates on a timer,
	// so the first flows after a start precede them). They are decoded again when a template
	// arrives. Only packets with nothing decodable are kept, so no record is counted twice.
	pendMu  sync.Mutex
	pending []pendingPacket
	// orient remembers which side of each recent connection was seen first (its initiator).
	orient *orientTable

	// natTable receives NAT events (nil until Run, or when the caller feeds Handle directly).
	natTable *telemetry.Table
	// endTable receives the data plane's session ends (ADR-0101; nil like natTable).
	endTable *telemetry.Table
	// dhcpTable and dnsTable receive gdpi's DHCP messages and DNS answers (ADR-0129).
	dhcpTable, dnsTable *telemetry.Table

	lastFlow, lastNAT atomic.Int64 // unix ms
	nats              atomic.Uint64

	mPackets  prometheus.Counter
	mRecords  *prometheus.CounterVec
	mErrors   *prometheus.CounterVec
	mContexts prometheus.Gauge
	mJoins    *prometheus.CounterVec
}

// New creates a collector.
func New(opts Options) *Collector {
	if opts.Listen == "" {
		opts.Listen = "127.0.0.1:4739"
	}
	if opts.PEN == 0 {
		opts.PEN = LabPEN
	}
	if opts.ReadBuffer <= 0 {
		opts.ReadBuffer = 16 << 20
	}
	if opts.ContextTTL <= 0 {
		opts.ContextTTL = 6 * time.Minute
	}
	if opts.MaxContexts <= 0 {
		opts.MaxContexts = 1_000_000
	}
	if opts.Resolver == nil {
		opts.Resolver = func(i uint32) string { return fmt.Sprintf("if%d", i) }
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Policy.MaxRows == 0 {
		opts.Policy = telemetry.Policy{MaxRows: 10000, MaxBytes: 4 << 20, FlushEvery: 2 * time.Second, DropNewest: true}
	}
	c := &Collector{opts: opts, log: opts.Logger.With("component", "ipfix"), dec: NewDecoder(opts.PEN)}
	c.ctxs = newContextTable(opts.MaxContexts, opts.ContextTTL, opts.Now)
	c.orient = newOrientTable(opts.MaxContexts, opts.ContextTTL, opts.Now)
	c.mPackets = prometheus.NewCounter(prometheus.CounterOpts{Name: "gencore_ipfix_packets_total", Help: "IPFIX/NetFlow packets received."})
	c.mRecords = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_ipfix_records_total", Help: "Decoded data records by kind."}, []string{"kind"})
	c.mErrors = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_ipfix_errors_total", Help: "Receive/decode problems by reason (decode, undecodable_set, context_table_full, push)."}, []string{"reason"})
	c.mContexts = prometheus.NewGauge(prometheus.GaugeOpts{Name: "gencore_ipfix_session_contexts", Help: "Session contexts held for the flow join."})
	c.mJoins = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_ipfix_joins_total", Help: "Flow records joined with session context (hit) or written without (miss)."}, []string{"result"})
	if opts.Registerer != nil {
		opts.Registerer.MustRegister(c.mPackets, c.mRecords, c.mErrors, c.mContexts, c.mJoins)
	}
	return c
}

type pendingPacket struct {
	data     []byte
	exporter string
	at       time.Time
}

const (
	maxPending = 64
	pendingTTL = time.Minute
)

// Name implements telemetry.Source.
func (c *Collector) Name() string { return "ipfix" }

// UseTables registers the tables other than flows (NAT events, session ends, DHCP messages and
// DNS answers) on p. Run calls it; callers that feed Handle themselves call it first.
func (c *Collector) UseTables(p *telemetry.Pipeline) error {
	var err error
	// NAT events are evidence (who used a public address and port, when), so they are never
	// the first to be dropped under pressure: oldest-first like the other tables, separate cap.
	if c.natTable, err = p.Table("nat_events", telemetry.Policy{MaxRows: 10000, MaxBytes: 4 << 20, FlushEvery: 2 * time.Second}); err != nil {
		return err
	}
	if c.endTable, err = p.Table("session_ends", c.opts.Policy); err != nil {
		return err
	}
	if c.dhcpTable, err = p.Table("dhcp_events", c.opts.Policy); err != nil {
		return err
	}
	c.dnsTable, err = p.Table("dns_answers", c.opts.Policy)
	return err
}

// Run implements telemetry.Source: it binds the UDP socket and feeds the flows table until ctx ends.
func (c *Collector) Run(ctx context.Context, p *telemetry.Pipeline) error {
	table, err := p.Table("flows", c.opts.Policy)
	if err != nil {
		return err
	}
	if err := c.UseTables(p); err != nil {
		return err
	}
	var conn *net.UDPConn
	if c.opts.Netns != "" {
		conn, err = netns.ListenUDP(c.opts.Netns, c.opts.Listen)
	} else {
		var addr *net.UDPAddr
		if addr, err = net.ResolveUDPAddr("udp", c.opts.Listen); err == nil {
			conn, err = net.ListenUDP("udp", addr)
		}
	}
	if err != nil {
		return fmt.Errorf("ipfix: bind %s (netns %q): %w", c.opts.Listen, c.opts.Netns, err)
	}
	defer conn.Close()
	if err := conn.SetReadBuffer(c.opts.ReadBuffer); err != nil {
		c.log.Warn("cannot set receive buffer; raise net.core.rmem_max", "want", c.opts.ReadBuffer, "err", err)
	}
	c.log.Info("ipfix collector listening", "addr", conn.LocalAddr().String(), "netns", c.opts.Netns, "pen", c.opts.PEN)
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	sweep := time.NewTicker(30 * time.Second)
	defer sweep.Stop()
	buf := make([]byte, 65535)
	for {
		select {
		case <-sweep.C:
			c.ctxs.sweep()
			c.orient.sweep()
			c.mContexts.Set(float64(c.ctxs.len()))
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(time.Second))
		n, from, err := conn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return fmt.Errorf("ipfix: read: %w", err)
		}
		c.Handle(buf[:n], from.IP.String(), p.DeviceID(), table)
	}
}

// Handle decodes one packet and pushes the resulting flow rows (exported for tests and for
// in-process feeds).
func (c *Collector) Handle(packet []byte, exporter, deviceID string, table *telemetry.Table) {
	c.mPackets.Inc()
	if exporter == "127.0.0.1" || exporter == "::1" || exporter == "169.254.255.1" {
		exporter = "vpp"
	}
	msg, err := c.dec.Decode(packet)
	if err != nil {
		c.mErrors.WithLabelValues("decode").Inc()
		c.log.Debug("ipfix decode failed", "exporter", exporter, "err", err)
		return
	}
	if msg.Undecodable > 0 && msg.Templates == 0 && len(msg.Records) == 0 {
		c.hold(packet, exporter)
		return
	}
	if msg.Undecodable > 0 {
		c.mErrors.WithLabelValues("undecodable_set").Add(float64(msg.Undecodable))
	}
	defer func() {
		if msg.Templates > 0 {
			c.replay(deviceID, table)
		}
	}()
	if c.opts.Lost != nil {
		nat := slices.ContainsFunc(msg.Records, func(r Record) bool { return r.Kind == KindNAT })
		c.opts.Lost.Message(exporter, msg.ObservationDomain, msg.Sequence, len(msg.Records), nat, c.opts.Now())
	}
	c.activity(msg)
	c.emit(msg, exporter, deviceID, table)
	c.mContexts.Set(float64(c.ctxs.len()))
}

// activity notes when flows and NAT events last came.
func (c *Collector) activity(msg *Message) {
	now := c.opts.Now().UnixMilli()
	for _, r := range msg.Records {
		switch r.Kind {
		case KindNAT:
			c.lastNAT.Store(now)
			c.nats.Add(1)
		case KindFlow:
			c.lastFlow.Store(now)
		}
	}
}

// Activity is when the last flow record and NAT event came (zero: none since the start), and
// how many NAT events there were.
func (c *Collector) Activity() (flow, nat time.Time, nats uint64) {
	at := func(v int64) time.Time {
		if v == 0 {
			return time.Time{}
		}
		return time.UnixMilli(v)
	}
	return at(c.lastFlow.Load()), at(c.lastNAT.Load()), c.nats.Load()
}

// noInterface is flowprobe's "no interface" (a receive record has no egress interface yet).
const noInterface = ^uint32(0)

func (c *Collector) ifName(idx uint32) string {
	if idx == noInterface {
		return ""
	}
	return c.opts.Resolver(idx)
}

// emit turns decoded records into context-table entries and flow rows.
func (c *Collector) emit(msg *Message, exporter, deviceID string, table *telemetry.Table) {
	var flows []*Record
	for i := range msg.Records {
		r := &msg.Records[i]
		c.mRecords.WithLabelValues(r.Kind.String()).Inc()
		switch r.Kind {
		case KindContext:
			if !c.ctxs.putContext(r) {
				c.mErrors.WithLabelValues("context_table_full").Inc()
			}
		case KindApp:
			c.ctxs.putApp(r)
		case KindEnd:
			// The context still serves flowprobe's last records of the flow (and names the
			// application of a flow that ended before its classification record).
			if !c.ctxs.putContext(r) {
				c.mErrors.WithLabelValues("context_table_full").Inc()
			}
			if c.endTable != nil {
				if err := c.endTable.Push(c.endRow(r, exporter, deviceID)); err != nil {
					c.mErrors.WithLabelValues("push").Inc()
				}
			}
		case KindDHCP:
			if c.dhcpTable != nil {
				if err := c.dhcpTable.Push(c.dhcpRow(r, exporter, deviceID)); err != nil {
					c.mErrors.WithLabelValues("push").Inc()
				}
			}
		case KindDNS:
			if c.dnsTable != nil {
				if err := c.dnsTable.Push(c.dnsRow(r, exporter, deviceID)); err != nil {
					c.mErrors.WithLabelValues("push").Inc()
				}
			}
		case KindNAT:
			row := c.natRow(r, exporter, deviceID)
			if c.natTable != nil {
				if err := c.natTable.Push(row); err != nil {
					c.mErrors.WithLabelValues("push").Inc()
				}
			}
			if c.opts.OnNAT != nil {
				c.opts.OnNAT(row)
			}
		case KindDeny:
			if err := table.Push(c.denyRow(r, exporter, deviceID)); err != nil {
				c.mErrors.WithLabelValues("push").Inc()
			}
		case KindFlow:
			if r.Direction == 1 && c.opts.Observed != nil && c.opts.Observed(c.ifName(r.InIf)) {
				c.mRecords.WithLabelValues("flow_duplicate").Inc()
				continue
			}
			flows = append(flows, r)
		}
	}
	// The initiator's first packet starts the connection, so orient by flow start (ADR-0029 §7).
	slices.SortStableFunc(flows, func(a, b *Record) int { return a.FlowStart.Compare(b.FlowStart) })
	for _, r := range flows {
		row := c.row(r, exporter, deviceID)
		row.Direction = c.orient.direction(r)
		if row.RuleID == "" && row.Direction == "fwd" && c.opts.Rule != nil {
			row.RuleID = c.opts.Rule(row.InIf, row.OutIf, r.Proto, r.Src, r.Dst, r.SrcPort, r.DstPort)
		}
		if row.ClientUser == "" && c.opts.User != nil {
			// The client is the initiator: the source of fwd records, the destination of rev.
			client := r.Src
			if row.Direction == "rev" {
				client = r.Dst
			}
			row.ClientUser = c.opts.User(client, r.FlowStart)
		}
		if c.opts.Zone != nil {
			if row.InZone == "" {
				row.InZone = c.opts.Zone(row.InIf)
			}
			if row.OutZone == "" {
				row.OutZone = c.opts.Zone(row.OutIf)
			}
		}
		if err := table.Push(row); err != nil {
			c.mErrors.WithLabelValues("push").Inc()
		}
	}
}

// hold keeps a packet that arrived before its template.
func (c *Collector) hold(packet []byte, exporter string) {
	c.pendMu.Lock()
	defer c.pendMu.Unlock()
	if len(c.pending) >= maxPending {
		c.pending = c.pending[1:]
		c.mErrors.WithLabelValues("undecodable_set").Inc()
	}
	c.pending = append(c.pending, pendingPacket{data: append([]byte(nil), packet...), exporter: exporter, at: c.opts.Now()})
}

// replay decodes held packets again after a template arrived.
func (c *Collector) replay(deviceID string, table *telemetry.Table) {
	c.pendMu.Lock()
	held := c.pending
	c.pending = nil
	c.pendMu.Unlock()
	for _, p := range held {
		if c.opts.Now().Sub(p.at) > pendingTTL {
			c.mErrors.WithLabelValues("undecodable_set").Inc()
			continue
		}
		msg, err := c.dec.Decode(p.data)
		if err != nil {
			c.mErrors.WithLabelValues("undecodable_set").Inc()
			continue
		}
		if len(msg.Records) == 0 {
			// Its template has still not arrived: the template that triggered the replay belongs
			// to another stream (flowprobe and NAT events have separate templates). Keep it until
			// its own template comes or it expires.
			c.pendMu.Lock()
			if len(c.pending) < maxPending {
				c.pending = append(c.pending, p)
			} else {
				c.mErrors.WithLabelValues("undecodable_set").Inc()
			}
			c.pendMu.Unlock()
			continue
		}
		c.emit(msg, p.exporter, deviceID, table)
	}
}

// denyRow is the connection-log row of a denied attempt (ADR-0056): the packet's source is the
// client, the interface where it was denied gives the zones, and the ACL entry the rule.
func (c *Collector) denyRow(r *Record, exporter, deviceID string) FlowRow {
	row := c.baseRow(r, exporter, deviceID)
	row.Direction, row.Verdict = "fwd", "deny"
	row.FlowEnd = row.FlowStart
	if c.opts.DenyRule != nil {
		row.RuleID = c.opts.DenyRule(r.ACLIndex, r.ACLEntry)
	}
	if c.opts.User != nil {
		row.ClientUser = c.opts.User(r.Src, r.FlowStart)
	}
	if c.opts.Zone != nil {
		row.InZone = c.opts.Zone(row.InIf)
		if row.OutIf != "" {
			row.OutZone = c.opts.Zone(row.OutIf)
		}
	}
	return row
}

func (c *Collector) row(r *Record, exporter, deviceID string) FlowRow {
	row := c.baseRow(r, exporter, deviceID)
	row = c.join(r, row)
	if row.SNI != "" && c.opts.WebCategories != nil {
		row.WebCategories = c.opts.WebCategories(row.SNI)
	}
	if row.WebCategories == nil {
		row.WebCategories = []string{}
	}
	return row
}

// baseRow maps the record's own fields.
func (c *Collector) baseRow(r *Record, exporter, deviceID string) FlowRow {
	row := FlowRow{
		TS: stamp(r.ExportTime), FlowStart: stamp(r.FlowStart), FlowEnd: stamp(r.FlowEnd), DeviceID: deviceID,
		VRF: r.VRF, InIf: c.ifName(r.InIf), OutIf: c.ifName(r.OutIf),
		IPVersion: r.IPVersion, Proto: r.Proto, SrcAddr: ip6(r.Src), DstAddr: ip6(r.Dst), SrcPort: r.SrcPort, DstPort: r.DstPort,
		NATSrcAddr: ip6(r.NATSrc), NATDstAddr: ip6(r.NATDst), NATSrcPort: r.NATSrcPort, NATDstPort: r.NATDstPort,
		TCPFlags: r.TCPFlags, Packets: r.Packets, Bytes: r.Bytes, TOS: r.TOS, Verdict: "allow", DPIRisks: []string{}, Exporter: exporter,
	}
	if c.opts.Geo != nil {
		row.SrcCountry, row.SrcASN = c.opts.Geo(r.Src)
		row.DstCountry, row.DstASN = c.opts.Geo(r.Dst)
	}
	if r.FlowStart.IsZero() {
		row.FlowStart = row.TS
	}
	if r.FlowEnd.IsZero() {
		row.FlowEnd = row.TS
	}
	return row
}

// join adds the session context and application of the record's connection, and the inline
// Gencore fields.
func (c *Collector) join(r *Record, row FlowRow) FlowRow {
	if ctx := c.ctxs.lookup(r); ctx != nil {
		c.mJoins.WithLabelValues("hit").Inc()
		row.SessionID = ctx.sessionID
		row.RuleID = ctx.ruleID
		if v, ok := verdictNames[ctx.verdict]; ok {
			row.Verdict = v
		}
		row.InZone, row.OutZone = ctx.inZone, ctx.outZone
		if !r.HasVRF {
			row.VRF = ctx.vrf
		}
		if ctx.natSrc.IsValid() && !r.NATSrc.IsValid() {
			row.NATSrcAddr, row.NATDstAddr, row.NATSrcPort, row.NATDstPort = ip6(ctx.natSrc), ip6(ctx.natDst), ctx.natSrcPort, ctx.natDstPort
		}
		if ctx.app != nil {
			a := ctx.app
			row.App, row.AppCategory, row.AppConfidence, row.SNI, row.JA4 = a.AppName, a.AppCategory, a.AppConfidence, a.SNI, a.JA4
			if risks := RiskNamesFromBitmap(a.RiskBitmap); risks != nil {
				row.DPIRisks = risks
			}
			if a.DPIState == DPIStateBlocked { // application control dropped it (ADR-0034)
				row.Verdict = "deny"
			}
		}
	} else {
		c.mJoins.WithLabelValues("miss").Inc()
	}
	// Inline Gencore fields on the flow record itself win over joined context (gfw v2 exports).
	if r.HasSession {
		row.SessionID = r.SessionID
	}
	if r.RuleID != "" {
		row.RuleID = r.RuleID
	}
	if v, ok := verdictNames[r.Verdict]; ok {
		row.Verdict = v
	}
	if r.InZone != "" {
		row.InZone = r.InZone
	}
	if r.OutZone != "" {
		row.OutZone = r.OutZone
	}
	if r.HasApp {
		row.App, row.AppCategory, row.AppConfidence, row.SNI, row.JA4 = r.AppName, r.AppCategory, r.AppConfidence, r.SNI, r.JA4
		if risks := RiskNamesFromBitmap(r.RiskBitmap); risks != nil {
			row.DPIRisks = risks
		}
	}
	return row
}

func (c *Collector) natRow(r *Record, exporter, deviceID string) NATRow {
	at := r.ObsTime
	if at.IsZero() {
		at = r.ExportTime
	}
	user := ""
	if c.opts.User != nil && r.Src.IsValid() {
		user = c.opts.User(r.Src, at)
	}
	return NATRow{
		User: user,
		TS:   stamp(at), DeviceID: deviceID, Event: natEventName(r.NATEvent), IPVersion: r.IPVersion, Proto: r.Proto, VRF: r.VRF,
		SrcAddr: ip6(r.Src), SrcPort: r.SrcPort, NATSrcAddr: ip6(r.NATSrc), NATSrcPort: r.NATSrcPort,
		DstAddr: ip6(r.Dst), DstPort: r.DstPort, NATDstAddr: ip6(r.NATDst), NATDstPort: r.NATDstPort,
		PoolID: r.NATPoolID, Limit: r.NATQuota, Exporter: exporter,
	}
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z07:00")
}

// ip6 renders an address in the IPv6 column form (IPv4 mapped as ::ffff:a.b.c.d); invalid → ::.
func ip6(a netip.Addr) string {
	if !a.IsValid() {
		return "::"
	}
	if a.Is4() {
		return netip.AddrFrom16(a.As16()).String()
	}
	return a.String()
}

// ---------------------------------------------------------------------------------------------
// Session-context join table

type tupleKey struct {
	vrf    uint32
	proto  uint8
	a, b   netip.Addr
	ap, bp uint16
}

// key builds a direction-independent 5-tuple key so both directions of a flow join the same
// context (contexts are exported from the initiator's point of view).
func key(r *Record) tupleKey {
	k := tupleKey{vrf: r.VRF, proto: r.Proto}
	if r.Src.Less(r.Dst) || (r.Src == r.Dst && r.SrcPort <= r.DstPort) {
		k.a, k.ap, k.b, k.bp = r.Src, r.SrcPort, r.Dst, r.DstPort
	} else {
		k.a, k.ap, k.b, k.bp = r.Dst, r.DstPort, r.Src, r.SrcPort
	}
	return k
}

type sessionContext struct {
	sessionID  uint64
	ruleID     string
	verdict    uint8
	inZone     string
	outZone    string
	vrf        uint32
	natSrc     netip.Addr
	natDst     netip.Addr
	natSrcPort uint16
	natDstPort uint16
	app        *Record
	seen       time.Time
}

type contextTable struct {
	mu     sync.Mutex
	byKey  map[tupleKey]*sessionContext
	byID   map[uint64]*sessionContext
	orphan map[uint64]*Record // app metadata that arrived before its context
	max    int
	ttl    time.Duration
	now    func() time.Time
}

func newContextTable(max int, ttl time.Duration, now func() time.Time) *contextTable {
	return &contextTable{byKey: map[tupleKey]*sessionContext{}, byID: map[uint64]*sessionContext{}, orphan: map[uint64]*Record{}, max: max, ttl: ttl, now: now}
}

func (t *contextTable) putContext(r *Record) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := key(r)
	sc, ok := t.byKey[k]
	if !ok {
		if len(t.byKey) >= t.max {
			return false
		}
		sc = &sessionContext{}
		t.byKey[k] = sc
	} else if sc.sessionID != r.SessionID {
		// The tuple is reused by a new connection: unindex the old session (or it stays in
		// byID, keeping this context alive, for good) and drop its application.
		if t.byID[sc.sessionID] == sc {
			delete(t.byID, sc.sessionID)
		}
		sc.app = nil
	}
	if old, ok := t.byID[r.SessionID]; ok && old != sc {
		delete(t.byID, r.SessionID)
	}
	sc.sessionID, sc.ruleID, sc.verdict, sc.inZone, sc.outZone, sc.vrf = r.SessionID, r.RuleID, r.Verdict, r.InZone, r.OutZone, r.VRF
	sc.natSrc, sc.natDst, sc.natSrcPort, sc.natDstPort = r.NATSrc, r.NATDst, r.NATSrcPort, r.NATDstPort
	sc.seen = t.now()
	t.byID[r.SessionID] = sc
	// A context record can carry the application metadata itself: gdpi exports one record per
	// classified flow with the 5-tuple, a session id and the app fields (DPI-05, stage 1).
	if r.HasApp {
		cp := *r
		sc.app = &cp
		delete(t.orphan, r.SessionID)
		return true
	}
	if app, ok := t.orphan[r.SessionID]; ok {
		sc.app = app
		delete(t.orphan, r.SessionID)
	}
	return true
}

func (t *contextTable) putApp(r *Record) {
	t.mu.Lock()
	defer t.mu.Unlock()
	cp := *r
	if sc, ok := t.byID[r.SessionID]; ok {
		sc.app = &cp
		sc.seen = t.now()
		return
	}
	if len(t.orphan) < t.max/10+1 {
		t.orphan[r.SessionID] = &cp
	}
}

func (t *contextTable) lookup(r *Record) *sessionContext {
	t.mu.Lock()
	defer t.mu.Unlock()
	sc, ok := t.byKey[key(r)]
	if !ok {
		return nil
	}
	sc.seen = t.now()
	cp := *sc
	return &cp
}

func (t *contextTable) sweep() {
	t.mu.Lock()
	defer t.mu.Unlock()
	cutoff := t.now().Add(-t.ttl)
	for k, sc := range t.byKey {
		if sc.seen.Before(cutoff) {
			delete(t.byKey, k)
			if t.byID[sc.sessionID] == sc {
				delete(t.byID, sc.sessionID)
			}
		}
	}
	if len(t.orphan) > 0 {
		t.orphan = map[uint64]*Record{} // orphans are only useful briefly
	}
}

func (t *contextTable) len() int { t.mu.Lock(); defer t.mu.Unlock(); return len(t.byKey) }

// orientTable labels flow records by connection direction (ADR-0029 §7). flowprobe's
// flowDirection only says where a record was observed (ingress or egress). The initiator is the
// side whose packets appear first, so the first-seen tuple of a connection is "fwd" and its
// reverse "rev", until the entry expires.
type orientTable struct {
	mu  sync.Mutex
	m   map[tupleKey]orientEntry
	max int
	ttl time.Duration
	now func() time.Time
	// hi is the most entries m has held since it was made: Go maps never give memory back, so
	// sweep copies m into a new map once it holds far fewer (lab, 2026-12-24: after port scans
	// the table kept 138 MB with few live flows, and the IPS ruleset no longer fit in memory).
	hi int
}

type orientEntry struct {
	src  netip.Addr
	port uint16
	seen time.Time
}

func newOrientTable(max int, ttl time.Duration, now func() time.Time) *orientTable {
	return &orientTable{m: map[tupleKey]orientEntry{}, max: max, ttl: ttl, now: now}
}

func (t *orientTable) direction(r *Record) string {
	k := key(r)
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[k]
	if !ok {
		if len(t.m) >= t.max {
			return "fwd" // full: fall back to the observation direction's default
		}
		e = orientEntry{src: r.Src, port: r.SrcPort}
	}
	e.seen = t.now()
	t.m[k] = e
	t.hi = max(t.hi, len(t.m))
	if r.Src == e.src && r.SrcPort == e.port {
		return "fwd"
	}
	return "rev"
}

func (t *orientTable) sweep() {
	t.mu.Lock()
	defer t.mu.Unlock()
	cutoff := t.now().Add(-t.ttl)
	for k, e := range t.m {
		if e.seen.Before(cutoff) {
			delete(t.m, k)
		}
	}
	if t.hi >= orientCompactMin && len(t.m) < t.hi/4 {
		m := make(map[tupleKey]orientEntry, len(t.m))
		for k, e := range t.m {
			m[k] = e
		}
		t.m, t.hi = m, len(m)
	}
}

// orientCompactMin is the size below which the orientation table is never rebuilt.
const orientCompactMin = 4096
