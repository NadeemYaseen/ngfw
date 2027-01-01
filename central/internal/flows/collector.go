// Package flows collects NetFlow v5/v9, IPFIX and sFlow from registered third-party routers and
// switches into ClickHouse (TEL-09, ADR-0125).
package flows

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"sync"
	"time"

	"github.com/netsampler/goflow2/v2/decoders/netflow"
	"github.com/netsampler/goflow2/v2/decoders/netflowlegacy"
	"github.com/netsampler/goflow2/v2/decoders/sflow"
	flowpb "github.com/netsampler/goflow2/v2/pb"
	"github.com/netsampler/goflow2/v2/producer"
	protoproducer "github.com/netsampler/goflow2/v2/producer/proto"

	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
)

// Table is the ClickHouse table of third-party flows.
const Table = "ext_flows"

const (
	batchRows     = 5000
	queueRows     = 50000
	maxUnknown    = 50
	reloadEvery   = 30 * time.Second
	flushEvery    = time.Second
	maxPacketSize = 65535
)

// Store is what the collector needs from PostgreSQL.
type Store interface {
	FlowSources(ctx context.Context) ([]store.FlowSource, error)
	RecordFlowSourcesSeen(ctx context.Context, seen map[string]store.FlowSourceSeen) error
}

// Writer inserts JSONEachRow rows into a ClickHouse table.
type Writer interface {
	Insert(ctx context.Context, table string, rows []byte) error
}

// Config sets the listen addresses; an empty address disables that listener.
type Config struct {
	NetFlowAddr string // NetFlow v5/v9 and IPFIX (UDP)
	SFlowAddr   string // sFlow v5 (UDP)
	Store       Store
	Writer      Writer
	// NAT takes the NAT events of messages (ADR-0183); nil: they are not kept. It must not block.
	NAT func(NATMessage)
	Log *slog.Logger
	Now func() time.Time
}

// source is a registered source as the collector uses it.
type source struct {
	id       string
	tenant   string
	enabled  bool
	sampling uint64 // override; 0: as exported
	names    map[uint32]string
}

// Unknown is an exporter address whose packets were dropped because no source lists it.
type Unknown struct {
	Address   string    `json:"address"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Packets   uint64    `json:"packets"`
	Kind      string    `json:"kind" jsonschema:"enum=netflow,enum=sflow"`
}

// Collector receives, decodes, normalises and stores flows.
type Collector struct {
	cfg  Config
	prod producer.ProducerInterface

	mu        sync.Mutex
	sources   map[netip.Addr]*source
	templates map[netip.Addr]netflow.NetFlowTemplateSystem
	unknown   map[netip.Addr]*Unknown
	seen      map[string]*store.FlowSourceSeen
	tenants   map[string]string // source id → tenant id

	queue chan []byte

	stats Stats
}

// Stats count what the collector received, stored and dropped since start.
type Stats struct {
	Packets uint64            `json:"packets"`
	Records uint64            `json:"records" jsonschema:"description=Flow records queued for storage"`
	Dropped map[string]uint64 `json:"dropped" jsonschema:"description=Packets or records dropped by reason: unknown_exporter\\, source_disabled\\, malformed\\, queue_full\\, store_error"`
}

func (c *Collector) count(f func(*Stats)) {
	c.mu.Lock()
	f(&c.stats)
	c.mu.Unlock()
}

func (c *Collector) drop(reason string, n uint64) {
	c.count(func(s *Stats) { s.Dropped[reason] += n })
}

// Stats returns the counters.
func (c *Collector) Stats() Stats {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.stats
	s.Dropped = make(map[string]uint64, len(c.stats.Dropped))
	for k, v := range c.stats.Dropped {
		s.Dropped[k] = v
	}
	return s
}

// New builds a collector.
func New(cfg Config) (*Collector, error) {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	pc, err := (&protoproducer.ProducerConfig{}).Compile()
	if err != nil {
		return nil, err
	}
	prod, err := protoproducer.CreateProtoProducer(pc, protoproducer.CreateSamplingSystem)
	if err != nil {
		return nil, err
	}
	c := &Collector{
		cfg: cfg, prod: prod,
		sources:   map[netip.Addr]*source{},
		templates: map[netip.Addr]netflow.NetFlowTemplateSystem{},
		unknown:   map[netip.Addr]*Unknown{},
		seen:      map[string]*store.FlowSourceSeen{},
		queue:     make(chan []byte, queueRows),
		stats:     Stats{Dropped: map[string]uint64{}},
	}
	return c, nil
}

// Reload reads every tenant's sources from the store; call it after a source changes. The
// collector listens for the whole installation (exporter addresses are unique across
// tenants), so it loads in the all-tenant scope whatever ctx carries (ADR-0136 §10).
func (c *Collector) Reload(ctx context.Context) error {
	list, err := c.cfg.Store.FlowSources(tenancy.AllTenants(ctx))
	if err != nil {
		return err
	}
	next := map[netip.Addr]*source{}
	tenants := map[string]string{}
	for _, f := range list {
		s := &source{id: f.ID, tenant: f.TenantID, enabled: f.Enabled, sampling: uint64(max(f.SamplingRate, 0)), names: map[uint32]string{}}
		for k, v := range f.SNMPInterfaces {
			if i, err := strconv.ParseUint(k, 10, 32); err == nil && v.Name != "" {
				s.names[uint32(i)] = v.Name
			}
		}
		for k, v := range f.Interfaces { // manual names win
			if i, err := strconv.ParseUint(k, 10, 32); err == nil && v != "" {
				s.names[uint32(i)] = v
			}
		}
		for _, a := range f.Addresses {
			if addr, err := netip.ParseAddr(a); err == nil {
				next[addr.Unmap()] = s
			}
		}
		tenants[f.ID] = f.TenantID
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sources, c.tenants = next, tenants
	for a := range c.templates { // templates of removed sources
		if _, ok := next[a]; !ok {
			delete(c.templates, a)
		}
	}
	for a := range c.unknown { // addresses just registered
		if _, ok := next[a]; ok {
			delete(c.unknown, a)
		}
	}
	return nil
}

// Unknown lists the exporters whose packets were dropped, most recent first.
func (c *Collector) Unknown() []Unknown {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]Unknown, 0, len(c.unknown))
	for _, u := range c.unknown {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

func (c *Collector) noteUnknown(a netip.Addr, kind string, now time.Time) {
	u := c.unknown[a]
	if u == nil {
		if len(c.unknown) >= maxUnknown { // forget the stalest
			var old netip.Addr
			for k, v := range c.unknown {
				if !old.IsValid() || v.LastSeen.Before(c.unknown[old].LastSeen) {
					old = k
				}
			}
			delete(c.unknown, old)
		}
		u = &Unknown{Address: a.String(), FirstSeen: now, Kind: kind}
		c.unknown[a] = u
	}
	u.LastSeen = now
	u.Packets++
}

// Row is one stored flow (gencore.ext_flows).
type Row struct {
	TS           string `json:"ts"`
	FlowStart    string `json:"flow_start"`
	FlowEnd      string `json:"flow_end"`
	SourceID     string `json:"source_id"`
	Exporter     string `json:"exporter"`
	FlowType     string `json:"flow_type"`
	SamplingRate uint64 `json:"sampling_rate"`
	InIf         uint32 `json:"in_if"`
	OutIf        uint32 `json:"out_if"`
	InIfName     string `json:"in_if_name"`
	OutIfName    string `json:"out_if_name"`
	IPVersion    uint8  `json:"ip_version"`
	Proto        uint32 `json:"proto"`
	Src          string `json:"src_addr"`
	Dst          string `json:"dst_addr"`
	SrcPort      uint32 `json:"src_port"`
	DstPort      uint32 `json:"dst_port"`
	TCPFlags     uint32 `json:"tcp_flags"`
	TOS          uint32 `json:"tos"`
	VLAN         uint32 `json:"vlan"`
	SrcAS        uint32 `json:"src_as"`
	DstAS        uint32 `json:"dst_as"`
	NextHop      string `json:"next_hop"`
	Packets      uint64 `json:"packets"`
	Bytes        uint64 `json:"bytes"`
}

var flowTypes = map[flowpb.FlowMessage_FlowType]string{
	flowpb.FlowMessage_SFLOW_5: "sflow5", flowpb.FlowMessage_NETFLOW_V5: "netflow5",
	flowpb.FlowMessage_NETFLOW_V9: "netflow9", flowpb.FlowMessage_IPFIX: "ipfix",
}

// Handle decodes one packet from an exporter and returns its rows. kind is "netflow" (v5, v9
// and IPFIX) or "sflow". Packets from unregistered or disabled sources return nothing.
func (c *Collector) Handle(pkt []byte, from netip.AddrPort, kind string) []Row {
	now := c.cfg.Now().UTC()
	addr := from.Addr().Unmap()
	c.mu.Lock()
	c.stats.Packets++
	src := c.sources[addr]
	if src == nil {
		c.noteUnknown(addr, kind, now)
		c.stats.Dropped["unknown_exporter"]++
		c.mu.Unlock()
		return nil
	}
	if !src.enabled {
		c.stats.Dropped["source_disabled"]++
		c.mu.Unlock()
		return nil
	}
	ts := c.templates[addr]
	if ts == nil && kind == "netflow" {
		ts = netflow.CreateTemplateSystem()
		c.templates[addr] = ts
	}
	c.mu.Unlock()

	msg, err := decode(pkt, kind, ts)
	if err != nil {
		c.drop("malformed", 1)
		c.cfg.Log.Debug("third-party flow packet not decoded", "exporter", addr, "err", err)
		return nil
	}
	if c.cfg.NAT != nil {
		if m, ok := natMessage(msg, now); ok && m.Records > 0 {
			m.Source = src.id
			c.cfg.NAT(m)
			if m.only() {
				c.noteSeen(src.id, now, 1, map[bool]string{true: "ipfix", false: "netflow9"}[pkt[1] == 10])
				return nil
			}
		}
	}
	args := &producer.ProduceArgs{Src: netip.AddrPortFrom(addr, from.Port()), SamplerAddress: addr, TimeReceived: now}
	msgs, err := c.prod.Produce(msg, args)
	defer c.prod.Commit(msgs)
	if err != nil && !errors.Is(err, netflow.ErrorTemplateNotFound) {
		c.drop("malformed", 1)
		return nil
	}
	rows := make([]Row, 0, len(msgs))
	var types []string
	var rate uint64
	for _, m := range msgs {
		fm, ok := m.(*protoproducer.ProtoProducerMessage)
		if !ok {
			continue
		}
		r := c.row(&fm.FlowMessage, src, addr, now)
		rate = r.SamplingRate
		if !slices.Contains(types, r.FlowType) {
			types = append(types, r.FlowType)
		}
		rows = append(rows, r)
	}
	if len(rows) > 0 {
		c.noteSeen(src.id, now, rate, types...)
	}
	return rows
}

func (c *Collector) noteSeen(id string, now time.Time, rate uint64, types ...string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.seen[id]
	if s == nil {
		s = &store.FlowSourceSeen{}
		c.seen[id] = s
	}
	s.At, s.Sampling = now, int(min(rate, 1<<31-1))
	for _, t := range types {
		if !slices.Contains(s.FlowTypes, t) {
			s.FlowTypes = append(s.FlowTypes, t)
		}
	}
}

func decode(pkt []byte, kind string, ts netflow.NetFlowTemplateSystem) (any, error) {
	buf := bytes.NewBuffer(pkt)
	if kind == "sflow" {
		var p sflow.Packet
		return &p, sflow.DecodeMessageVersion(buf, &p)
	}
	if len(pkt) < 2 {
		return nil, errors.New("short packet")
	}
	switch v := uint16(pkt[0])<<8 | uint16(pkt[1]); v {
	case 5:
		var p netflowlegacy.PacketNetFlowV5
		return &p, netflowlegacy.DecodeMessageVersion(buf, &p)
	case 9:
		var p netflow.NFv9Packet
		buf.Next(2)
		return &p, netflow.DecodeMessageNetFlow(buf, ts, &p)
	case 10:
		var p netflow.IPFIXPacket
		buf.Next(2)
		return &p, netflow.DecodeMessageIPFIX(buf, ts, &p)
	default:
		return nil, errors.New("unknown NetFlow version " + strconv.Itoa(int(v)))
	}
}

func (c *Collector) row(m *flowpb.FlowMessage, src *source, exporter netip.Addr, now time.Time) Row {
	rate := src.sampling
	if rate == 0 {
		rate = m.SamplingRate
	}
	rate = max(rate, 1)
	r := Row{
		TS: stamp(now), SourceID: src.id, Exporter: ip6(exporter), FlowType: flowTypes[m.Type], SamplingRate: rate,
		InIf: m.InIf, OutIf: m.OutIf, InIfName: src.names[m.InIf], OutIfName: src.names[m.OutIf],
		Proto: m.Proto, SrcPort: m.SrcPort, DstPort: m.DstPort, TCPFlags: m.TcpFlags, TOS: m.IpTos,
		VLAN: max(m.VlanId, m.SrcVlan), SrcAS: m.SrcAs, DstAS: m.DstAs,
		Packets: m.Packets * rate, Bytes: m.Bytes * rate,
	}
	if r.FlowType == "" {
		r.FlowType = "unknown"
	}
	var src4 bool
	src4, r.Src = addrOf(m.SrcAddr)
	_, r.Dst = addrOf(m.DstAddr)
	_, r.NextHop = addrOf(m.NextHop)
	switch {
	case m.Etype == 0x86dd:
		r.IPVersion = 6
	case m.Etype == 0x0800 || src4:
		r.IPVersion = 4
	}
	r.FlowStart, r.FlowEnd = r.TS, r.TS
	if m.TimeFlowStartNs != 0 {
		r.FlowStart = stamp(time.Unix(0, int64(m.TimeFlowStartNs)))
	}
	if m.TimeFlowEndNs != 0 {
		r.FlowEnd = stamp(time.Unix(0, int64(m.TimeFlowEndNs)))
	}
	return r
}

// addrOf returns whether b is an IPv4 address, and b as ClickHouse IPv6 text ("::" when empty).
func addrOf(b []byte) (bool, string) {
	a, ok := netip.AddrFromSlice(b)
	if !ok {
		return false, "::"
	}
	return a.Unmap().Is4(), ip6(a)
}

func ip6(a netip.Addr) string {
	if a.Unmap().Is4() {
		return "::ffff:" + a.Unmap().String()
	}
	return a.String()
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000") }

// enqueue queues rows for the writer, dropping them when ClickHouse falls behind.
func (c *Collector) enqueue(rows []Row) {
	for _, r := range rows {
		b, err := json.Marshal(r)
		if err != nil {
			continue
		}
		select {
		case c.queue <- b:
			c.count(func(s *Stats) { s.Records++ })
		default:
			c.drop("queue_full", 1)
		}
	}
}

// Run listens until ctx ends.
func (c *Collector) Run(ctx context.Context) error {
	if err := c.Reload(ctx); err != nil {
		c.cfg.Log.Warn("flow sources not loaded", "err", err)
	}
	var conns []*net.UDPConn
	for _, l := range []struct{ addr, kind string }{{c.cfg.NetFlowAddr, "netflow"}, {c.cfg.SFlowAddr, "sflow"}} {
		if l.addr == "" {
			continue
		}
		ua, err := net.ResolveUDPAddr("udp", l.addr)
		if err != nil {
			return err
		}
		conn, err := net.ListenUDP("udp", ua)
		if err != nil {
			return err
		}
		_ = conn.SetReadBuffer(8 << 20)
		conns = append(conns, conn)
		c.cfg.Log.Info("third-party flow collector listening", "kind", l.kind, "addr", conn.LocalAddr().String())
		go c.read(conn, l.kind)
	}
	defer func() {
		for _, conn := range conns {
			_ = conn.Close()
		}
	}()
	flush := time.NewTicker(flushEvery)
	defer flush.Stop()
	reload := time.NewTicker(reloadEvery)
	defer reload.Stop()
	var batch bytes.Buffer
	n := 0
	write := func() {
		if n == 0 {
			return
		}
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		if err := c.cfg.Writer.Insert(wctx, Table, batch.Bytes()); err != nil {
			c.drop("store_error", uint64(n))
			c.cfg.Log.Warn("third-party flows not stored", "rows", n, "err", err)
		}
		cancel()
		batch.Reset()
		n = 0
	}
	for {
		select {
		case <-ctx.Done():
			write()
			c.recordSeen(context.WithoutCancel(ctx))
			return nil
		case b := <-c.queue:
			batch.Write(b)
			batch.WriteByte('\n')
			if n++; n >= batchRows {
				write()
			}
		case <-flush.C:
			write()
		case <-reload.C:
			if err := c.Reload(ctx); err != nil {
				c.cfg.Log.Warn("flow sources not reloaded", "err", err)
			}
			c.recordSeen(ctx)
		}
	}
}

func (c *Collector) read(conn *net.UDPConn, kind string) {
	buf := make([]byte, maxPacketSize)
	for {
		n, from, err := conn.ReadFromUDPAddrPort(buf)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		c.enqueue(c.Handle(buf[:n], from, kind))
	}
}

func (c *Collector) recordSeen(ctx context.Context) {
	c.mu.Lock()
	byTenant := map[string]map[string]store.FlowSourceSeen{}
	for id, s := range c.seen {
		t := c.tenants[id]
		if byTenant[t] == nil {
			byTenant[t] = map[string]store.FlowSourceSeen{}
		}
		byTenant[t][id] = *s
	}
	c.seen = map[string]*store.FlowSourceSeen{}
	c.mu.Unlock()
	// Each tenant's sources are written in that tenant's scope.
	for t, seen := range byTenant {
		if err := c.cfg.Store.RecordFlowSourcesSeen(tenancy.Tenant(ctx, t), seen); err != nil {
			c.cfg.Log.Warn("flow sources' last-seen not recorded", "tenant", t, "err", err)
		}
	}
}
