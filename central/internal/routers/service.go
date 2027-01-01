// Package routers collects what IPDR needs from routers of other makers (ADR-0183 §10): their
// translations from syslog, IPFIX and NetFlow v9, and their users' logins from RADIUS accounting
// and the MikroTik API. The records go into the same tables as the appliances', with the router's
// id as device_id, so that lookups treat all alike.
package routers

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/gencore/ngfw/central/internal/flows"
	"github.com/gencore/ngfw/central/internal/store"
	"github.com/gencore/ngfw/central/internal/tenancy"
	"github.com/gencore/ngfw/pkg/ipdr"
	"github.com/gencore/ngfw/pkg/ipfixseq"
	"github.com/gencore/ngfw/pkg/logins"
	"github.com/gencore/ngfw/pkg/natsyslog"
)

// Store is what the service needs from PostgreSQL.
type Store interface {
	Routers(ctx context.Context) ([]store.Router, error)
	RecordRouters(ctx context.Context, seen map[string]store.RouterSeen) error
	PinRouter(ctx context.Context, id, pin string) error
	RouterCollectorAlive(ctx context.Context, now time.Time) (time.Time, error)
	TryLeader(ctx context.Context, key int64) (release func(), ok bool, err error)
}

// Secrets a router may have.
const (
	SecretRADIUS = "radius"
	SecretAPI    = "api"
)

// Config says where to listen ("" does not) and what to use.
type Config struct {
	SyslogAddr string // UDP and TCP
	RADIUSAddr string // UDP
	// NetFlow tells that flows.Collector delivers NAT events (to FlowNAT).
	NetFlow bool
	Store   Store
	Writer  Writer
	Query   ipdr.Querier
	// Open opens a sealed secret of a router.
	Open func(id, kind, sealed string) (string, error)
	Log  *slog.Logger
	Now  func() time.Time
}

// Listen is what is listened on.
type Listen struct {
	Syslog  string `json:"syslog,omitempty" jsonschema:"description=NAT logs over UDP and TCP"`
	RADIUS  string `json:"radius,omitempty" jsonschema:"description=RADIUS accounting (UDP)"`
	NetFlow bool   `json:"netflow" jsonschema:"description=IPFIX and NetFlow v9 are accepted"`
}

// Unknown is an address that sent something but is not registered for it.
type Unknown struct {
	Address  string    `json:"address"`
	Kind     string    `json:"kind" jsonschema:"enum=syslog,enum=radius"`
	Reason   string    `json:"reason"`
	LastSeen time.Time `json:"last_seen"`
	Packets  uint64    `json:"packets"`
}

const (
	maxUnknown   = 50
	reloadEvery  = 30 * time.Second
	reportEvery  = 15 * time.Second
	pollEvery    = time.Minute
	silence      = 30 * time.Minute
	silenceAfter = 1000           // records before silence means something
	leaderKey    = 0x726f75746572 // "router"
)

// router is a registered router as the collector uses it.
type router struct {
	id, tenant, name string
	enabled          bool
	set              store.RouterSettings
	secret           []byte // RADIUS
	addrs            []string
}

type seenRouter struct {
	store.RouterSeen
	tenant string
}

// flowState follows one router's translations for gaps.
type flowState struct {
	last  time.Time
	count uint64
}

// Service is the collector.
type Service struct {
	cfg     Config
	log     *slog.Logger
	buf     *buffer
	blocks  *blocks
	maps    *mappings
	lost    *ipfixseq.Detector
	Tracker *logins.Tracker // logins from RADIUS

	mu      sync.Mutex
	byAddr  map[netip.Addr]*router
	byID    map[string]*router
	unknown map[string]*Unknown
	seen    map[string]*seenRouter
	flow    map[string]*flowState
	polled  *logins.Tracker // logins from API polls, while this replica leads
	kick    chan string
}

// New creates the service.
func New(cfg Config) *Service {
	if cfg.Log == nil {
		cfg.Log = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	s := &Service{cfg: cfg, log: cfg.Log, lost: ipfixseq.New(), byAddr: map[netip.Addr]*router{}, byID: map[string]*router{}, unknown: map[string]*Unknown{},
		seen: map[string]*seenRouter{}, flow: map[string]*flowState{}, kick: make(chan string, 16)}
	s.buf = newBuffer(cfg.Writer, cfg.Log)
	s.buf.lost = func(from, to time.Time, rows int) {
		for id := range s.routers() {
			s.gap(id, ipdr.GapLost, from, to, 0, fmt.Sprintf("Central could not store %d records of its routers", rows))
		}
	}
	s.blocks = &blocks{open: map[blockKey]*block{}, push: func(r ipdr.BlockRow) { s.buf.push("nat_blocks", r) }, find: s.findBlocks}
	s.maps = &mappings{open: map[[2]string][]ipdr.Mapping{}, push: func(r ipdr.MappingRow) { s.buf.push("nat_mappings", r) }}
	s.Tracker = s.newTracker()
	return s
}

func (s *Service) newTracker() *logins.Tracker {
	return logins.New(logins.Options{Now: s.cfg.Now, Max: 2_000_000, Push: func(r ipdr.LoginRow) { s.buf.push("logins", r) }})
}

func (s *Service) gap(device, kind string, from, to time.Time, lost uint64, detail string) {
	s.buf.push("ipdr_gaps", ipdr.GapRow{DeviceID: device, Kind: kind, StartTS: ipdr.Stamp(from), EndTS: ipdr.Stamp(to), Lost: lost, Detail: detail})
}

// routers are the registered ones by id.
func (s *Service) routers() map[string]*router {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.byID // replaced, never changed
}

// Reload reads the routers of every tenant; call it after one changes.
func (s *Service) Reload(ctx context.Context) error {
	list, err := s.cfg.Store.Routers(tenancy.AllTenants(ctx))
	if err != nil {
		return err
	}
	byAddr, byID := map[netip.Addr]*router{}, map[string]*router{}
	for _, x := range list {
		r := &router{id: x.ID, tenant: x.TenantID, name: x.Name, enabled: x.Enabled, set: x.Settings, addrs: x.Addresses}
		if r.set.RADIUS && r.set.RADIUSSealed != "" {
			v, err := s.cfg.Open(r.id, SecretRADIUS, r.set.RADIUSSealed)
			if err != nil {
				s.log.Warn("the RADIUS secret of a router cannot be opened", "router", r.name, "err", err)
			}
			r.secret = []byte(v)
		}
		byID[r.id] = r
		for _, a := range x.Addresses {
			if ip, err := netip.ParseAddr(a); err == nil {
				byAddr[ip.Unmap()] = r
			}
		}
	}
	s.mu.Lock()
	s.byAddr, s.byID = byAddr, byID
	s.mu.Unlock()
	return nil
}

// Kick polls a router's API now.
func (s *Service) Kick(id string) {
	select {
	case s.kick <- id:
	default:
	}
}

// Listening tells what is listened on.
func (s *Service) Listening() Listen {
	return Listen{Syslog: s.cfg.SyslogAddr, RADIUS: s.cfg.RADIUSAddr, NetFlow: s.cfg.NetFlow}
}

// Unknown lists senders that were refused, most recent first.
func (s *Service) Unknown() []Unknown {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Unknown, 0, len(s.unknown))
	for _, u := range s.unknown {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSeen.After(out[j].LastSeen) })
	return out
}

// from finds the sender of a packet; a stranger is noted and nil returned.
func (s *Service) from(a netip.Addr, kind string, use func(*router) bool) *router {
	a = a.Unmap()
	s.mu.Lock()
	defer s.mu.Unlock()
	r := s.byAddr[a]
	why := ""
	switch {
	case r == nil:
		why = "no router has this address"
	case !r.enabled:
		why = "the router is switched off"
	case !use(r):
		why = "the router is not set to send this"
	default:
		return r
	}
	k := kind + " " + a.String()
	u := s.unknown[k]
	if u == nil {
		if len(s.unknown) >= maxUnknown {
			old := ""
			for x, v := range s.unknown {
				if old == "" || v.LastSeen.Before(s.unknown[old].LastSeen) {
					old = x
				}
			}
			delete(s.unknown, old)
		}
		u = &Unknown{Address: a.String(), Kind: kind}
		s.unknown[k] = u
	}
	u.Reason, u.LastSeen = why, s.cfg.Now().UTC()
	u.Packets++
	return nil
}

// note changes what will be reported of a router.
func (s *Service) note(r *router, f func(*store.RouterSeen)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := s.seen[r.id]
	if v == nil {
		v = &seenRouter{tenant: r.tenant}
		s.seen[r.id] = v
	}
	f(&v.RouterSeen)
}

// natSeen notes n translation records and the silence before them.
func (s *Service) natSeen(r *router, n int, at time.Time) {
	s.mu.Lock()
	f := s.flow[r.id]
	if f == nil {
		f = &flowState{last: at}
		s.flow[r.id] = f
	}
	quiet := time.Time{}
	if f.count >= silenceAfter && at.Sub(f.last) > silence {
		quiet = f.last
	}
	f.last = at
	f.count += uint64(n) // #nosec G115 -- a count
	s.mu.Unlock()
	if !quiet.IsZero() {
		s.gap(r.id, ipdr.GapNotCollecting, quiet, at, 0, "no record of a translation came from the router")
	}
	s.note(r, func(v *store.RouterSeen) { v.LastNAT = at; v.Records += int64(n) })
}

// natRow mirrors gencore.nat_events.
type natRow struct {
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
	User       string `json:"user"`
}

// userAt is who was logged in at an inside address of a router.
func (s *Service) userAt(device string, a netip.Addr, at time.Time) string {
	if u := s.Tracker.UserAt(device, a, at); u != "" {
		return u
	}
	s.mu.Lock()
	p := s.polled
	s.mu.Unlock()
	if p == nil {
		return ""
	}
	return p.UserAt(device, a, at)
}

func version(a netip.Addr) uint8 {
	if a.Is4() {
		return 4
	}
	return 6
}

// Line takes one log message from a router.
func (s *Service) line(r *router, line string, at time.Time) {
	e := natsyslog.Parse(r.set.Syslog, line)
	switch e.Kind {
	case natsyslog.Ignored:
		s.note(r, func(v *store.RouterSeen) { v.Ignored++ })
		return
	case natsyslog.Unreadable:
		s.note(r, func(v *store.RouterSeen) { v.Unreadable++; v.LastUnread = clip(line, 1000) })
		return
	case natsyslog.Start, natsyslog.End:
		user := e.User
		if user == "" {
			user = s.userAt(r.id, e.Inside, at)
		}
		row := natRow{TS: ipdr.Stamp(at), DeviceID: r.id, Event: "create", IPVersion: version(e.Inside), Proto: e.Proto, SrcAddr: ipdr.IP6(e.Inside), SrcPort: e.InsidePort,
			NATSrcAddr: ipdr.IP6(e.Public), NATSrcPort: e.PublicPort, DstAddr: ipdr.IP6(e.Dst), DstPort: e.DstPort, NATDstAddr: "::", Exporter: "syslog", User: user}
		if e.Kind == natsyslog.End {
			row.Event = "delete"
		}
		if e.StartOnly {
			row.Exporter = ipdr.StartOnly
		}
		s.buf.push("nat_events", row)
	case natsyslog.BlockStart, natsyslog.BlockLasts, natsyslog.BlockEnd:
		s.blocks.event(r.id, e, s.userAt(r.id, e.Inside, at), at)
	case natsyslog.Mapping:
		s.maps.event(r.id, e.Map, at)
	}
	s.natSeen(r, 1, at)
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "")
	if len(s) > n {
		s = strings.ToValidUTF8(s[:n], "")
	}
	return s
}

// FlowNAT takes the NAT events of a flow message; it is flows.Config.NAT.
func (s *Service) FlowNAT(m flows.NATMessage) {
	r := s.routers()[m.Source]
	if r == nil {
		return
	}
	s.lost.Message(r.id, m.Domain, m.Sequence, m.Records, len(m.Events) > 0, m.At)
	n := 0
	for _, e := range m.Events {
		var kind string
		switch {
		case e.Event == 16 || e.Event == 17: // a block of ports given out or returned
			if !e.Src.IsValid() || !e.NATSrc.IsValid() || e.PortLast < e.PortFirst || e.PortLast == 0 {
				continue
			}
			x := natsyslog.Event{Kind: natsyslog.BlockStart, Inside: e.Src, Public: e.NATSrc, First: e.PortFirst, Last: e.PortLast}
			if e.Event == 17 {
				x.Kind = natsyslog.BlockEnd
			}
			s.blocks.event(r.id, x, s.userAt(r.id, e.Src, e.At), e.At)
			n++
			continue
		case e.Begins():
			kind = "create"
		case e.Ends():
			kind = "delete"
		case e.Event == 3:
			kind = "addresses_exhausted"
		case e.Event == 12:
			kind = "ports_exhausted"
		case e.Event == 13:
			kind = "quota_exceeded"
		default:
			continue
		}
		if (kind == "create" || kind == "delete") && (!e.Src.IsValid() || !e.NATSrc.IsValid() || e.Src == e.NATSrc && e.SrcPort == e.NATSrcPort) {
			continue // the destination was translated
		}
		s.buf.push("nat_events", natRow{TS: ipdr.Stamp(e.At), DeviceID: r.id, Event: kind, IPVersion: version(e.Src), Proto: e.Proto, VRF: e.VRF, SrcAddr: ipdr.IP6(e.Src), SrcPort: e.SrcPort,
			NATSrcAddr: ipdr.IP6(e.NATSrc), NATSrcPort: e.NATSrcPort, DstAddr: ipdr.IP6(e.Dst), DstPort: e.DstPort, NATDstAddr: ipdr.IP6(e.NATDst), NATDstPort: e.NATDstPort,
			PoolID: e.Pool, Limit: e.Limit, Exporter: "ipfix", User: s.userAt(r.id, e.Src, e.At)})
		n++
	}
	if n > 0 {
		s.natSeen(r, n, m.At)
	}
}

// natDevice is the router whose translations concern r's users.
func natDevice(r *router) string {
	if r.set.NATRouter != "" {
		return r.set.NATRouter
	}
	return r.id
}

// Run collects until ctx ends.
func (s *Service) Run(ctx context.Context) error {
	if err := s.Reload(ctx); err != nil {
		s.log.Warn("routers not loaded", "err", err)
	}
	stop, drops, err := s.listen(ctx)
	if err != nil {
		return err
	}
	defer stop()
	var wg sync.WaitGroup
	wg.Go(func() { s.buf.run(ctx) })
	wg.Go(func() { s.poll(ctx) })
	wg.Go(func() { s.restore(ctx) })
	reload, report, settle := time.NewTicker(reloadEvery), time.NewTicker(reportEvery), time.NewTicker(reorder)
	defer reload.Stop()
	defer report.Stop()
	defer settle.Stop()
	s.alive(ctx, true)
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			s.report(context.WithoutCancel(ctx))
			return nil
		case <-reload.C:
			if err := s.Reload(ctx); err != nil {
				s.log.Warn("routers not reloaded", "err", err)
			}
			s.alive(ctx, false)
			s.Tracker.Maintain()
		case <-settle.C:
			if err := s.blocks.settle(ctx, s.cfg.Now()); err != nil {
				s.log.Warn("ends of port blocks wait", "err", err)
			}
		case <-report.C:
			for _, l := range s.lost.Take(s.cfg.Now()) {
				what := "messages"
				if l.Records {
					what = "records"
				}
				s.gap(l.Exporter, ipdr.GapLost, l.Start, l.End, l.Lost, fmt.Sprintf("%d IPFIX or NetFlow %s of the router did not arrive", l.Lost, what))
			}
			if drops != nil {
				s.noteDrops(drops)
			}
			s.report(ctx)
		}
	}
}

// alive notes that a collector runs; after a pause, the pause is a gap of every router that sent
// records before it.
func (s *Service) alive(ctx context.Context, first bool) {
	now := s.cfg.Now()
	last, err := s.cfg.Store.RouterCollectorAlive(ctx, now)
	if err != nil || !first || last.IsZero() || now.Sub(last) < 3*time.Minute {
		return
	}
	list, err := s.cfg.Store.Routers(tenancy.AllTenants(ctx))
	if err != nil {
		return
	}
	for _, r := range list {
		if r.Enabled && r.Status.LastNAT != nil && last.Sub(*r.Status.LastNAT) < 7*24*time.Hour {
			s.gap(r.ID, ipdr.GapNotCollecting, last, now, 0, "Central was not running")
		}
	}
}

func (s *Service) report(ctx context.Context) {
	s.mu.Lock()
	byTenant := map[string]map[string]store.RouterSeen{}
	for id, v := range s.seen {
		if byTenant[v.tenant] == nil {
			byTenant[v.tenant] = map[string]store.RouterSeen{}
		}
		byTenant[v.tenant][id] = v.RouterSeen
	}
	s.seen = map[string]*seenRouter{}
	s.mu.Unlock()
	for t, m := range byTenant {
		if err := s.cfg.Store.RecordRouters(tenancy.Tenant(ctx, t), m); err != nil {
			s.log.Warn("router status not recorded", "tenant", t, "err", err)
		}
	}
}

// restore continues the logins, blocks and mappings that were open before.
func (s *Service) restore(ctx context.Context) {
	try := func(what string, f func() error) bool {
		for n := 0; ; n++ {
			err := f()
			if err == nil {
				return true
			}
			if n%30 == 0 {
				s.log.Warn("waiting for the database to continue "+what, "err", err)
			}
			select {
			case <-ctx.Done():
				return false
			case <-time.After(10 * time.Second):
			}
		}
	}
	ids := func() []string {
		var out []string
		for id := range s.routers() {
			out = append(out, id)
		}
		return out
	}
	if !try("the login history", func() error {
		rows, err := s.openLogins(ctx, ids(), "radius")
		if err == nil {
			s.Tracker.Restore(rows)
		}
		return err
	}) {
		return
	}
	for part := range 16 {
		if !try("port blocks", func() error {
			var rows []openBlock
			err := s.cfg.Query.Query(ctx, openBlocksSQL, map[string]string{"ids": ipdr.ArrayParam(ids()), "part": fmt.Sprint(part)}, &rows)
			if err == nil {
				s.blocks.restore(rows)
			}
			return err
		}) {
			return
		}
	}
	try("deterministic NAT mappings", func() error {
		now := s.cfg.Now()
		ms, err := (&ipdr.Engine{Q: s.cfg.Query}).Mappings(ctx, ipdr.Scope{Devices: ids()}, now, now)
		if err == nil {
			s.maps.restore(ms)
		}
		return err
	})
}

func (s *Service) openLogins(ctx context.Context, ids []string, sources ...string) ([]logins.OpenRow, error) {
	var rows, out []logins.OpenRow
	if err := s.cfg.Query.Query(ctx, logins.OpenSQL, map[string]string{"ids": ipdr.ArrayParam(ids)}, &rows); err != nil {
		return nil, err
	}
	for _, r := range rows {
		for _, x := range sources {
			if r.Source == x {
				out = append(out, r)
			}
		}
	}
	return out, nil
}

func (s *Service) findBlocks(ctx context.Context, devices, publics []string) ([]openBlock, error) {
	var rows []openBlock
	err := s.cfg.Query.Query(ctx, findBlocksSQL, map[string]string{"ids": ipdr.ArrayParam(devices), "publics": ipdr.ArrayParam(publics)}, &rows)
	return rows, err
}

// Attention lists what needs care among the routers of the context's tenant.
func Attention(ctx context.Context, st interface {
	Routers(ctx context.Context) ([]store.Router, error)
}, now time.Time) []ipdr.Attention {
	list, err := st.Routers(ctx)
	if err != nil {
		return nil
	}
	var out []ipdr.Attention
	warn := func(format string, v ...any) {
		out = append(out, ipdr.Attention{Level: "warning", Text: fmt.Sprintf(format, v...), Link: "routers"})
	}
	for _, r := range list {
		if !r.Enabled {
			continue
		}
		x := r.Status
		if x.LastNAT != nil && x.Records >= silenceAfter && now.Sub(*x.LastNAT) > silence {
			warn("Router %s has sent no record of a translation since %s UTC.", r.Name, x.LastNAT.UTC().Format("2006-01-02 15:04"))
		}
		if r.Settings.API != nil && x.PollError != "" {
			warn("The users of router %s cannot be read: %s", r.Name, x.PollError)
		}
		if x.UnreadableAt != nil && now.Sub(*x.UnreadableAt) < 24*time.Hour {
			warn("Router %s sent messages about translations that could not be read (%d in total).", r.Name, x.Unreadable)
		}
	}
	return out
}
