package identity

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Neighbor is an entry of the data plane's ARP or ND table.
type Neighbor struct {
	Interface string // the configured interface name ("" when the agent does not own it)
	Addr      netip.Addr
	MAC       string
}

// NeighborOptions configures the neighbor source (TEL-05): clients known only to the data
// plane's ARP and ND tables, such as hosts with a static address and IPv6 clients that took
// their address by SLAAC, which no DHCP lease names.
type NeighborOptions struct {
	// Neighbors reads the table (vpprender.GoVPP.Neighbors).
	Neighbors func(ctx context.Context) ([]Neighbor, error)
	// Leased reports addresses that a DHCP lease names: the lease source's rows carry more (the
	// host name), and a neighbor row would replace them. Optional.
	Leased func(netip.Addr) bool
	// Config is the running configuration, for zones and VLANs; called on every poll.
	Config func() *appconfig.Config
	// Interval between polls (default 60 s); Refresh re-emits present neighbors (default 5 min);
	// rows are valid for Valid after they are emitted (default 15 min).
	Interval, Refresh, Valid time.Duration
	Logger                   *slog.Logger
	Registerer               prometheus.Registerer
	Now                      func() time.Time
}

// Neighbors is the neighbor source.
type Neighbors struct {
	opts  NeighborOptions
	log   *slog.Logger
	seen  map[netip.Addr]neighborSeen
	polls *prometheus.CounterVec
	count prometheus.Gauge
}

type neighborSeen struct {
	mac  string
	sent time.Time
}

// NewNeighbors creates the source.
func NewNeighbors(opts NeighborOptions) *Neighbors {
	if opts.Interval <= 0 {
		opts.Interval = time.Minute
	}
	if opts.Refresh <= 0 {
		opts.Refresh = 5 * time.Minute
	}
	if opts.Valid <= 0 {
		opts.Valid = 15 * time.Minute
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	n := &Neighbors{opts: opts, log: opts.Logger.With("component", "identity.neighbors"), seen: map[netip.Addr]neighborSeen{}}
	n.polls = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_identity_neighbor_polls_total", Help: "Data-plane neighbor table polls by result (ok, error)."}, []string{"result"})
	n.count = prometheus.NewGauge(prometheus.GaugeOpts{Name: "gencore_identity_neighbors", Help: "Clients known from the data plane's ARP and ND tables in the last poll."})
	if opts.Registerer != nil {
		opts.Registerer.MustRegister(n.polls, n.count)
	}
	return n
}

// Name implements telemetry.Source.
func (n *Neighbors) Name() string { return "identity.neighbors" }

// Run implements telemetry.Source.
func (n *Neighbors) Run(ctx context.Context, p *telemetry.Pipeline) error {
	t, err := p.Table("client_identity", telemetry.Policy{MaxRows: 5000, FlushEvery: 5 * time.Second, DropNewest: false})
	if err != nil {
		return err
	}
	tick := time.NewTicker(n.opts.Interval)
	defer tick.Stop()
	for {
		if err := n.Poll(ctx, t, p.DeviceID()); err != nil && ctx.Err() == nil {
			n.log.Debug("neighbor poll failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// Poll reads the table once and pushes rows for new, changed and due neighbors (exported for
// tests).
func (n *Neighbors) Poll(ctx context.Context, t *telemetry.Table, device string) error {
	ns, err := n.opts.Neighbors(ctx)
	if err != nil {
		n.polls.WithLabelValues("error").Inc()
		return err
	}
	n.polls.WithLabelValues("ok").Inc()
	var cfg *appconfig.Config
	if n.opts.Config != nil {
		cfg = n.opts.Config()
	}
	where := clientInterfaces(cfg)
	now := n.opts.Now().UTC()
	current := map[netip.Addr]bool{}
	for _, x := range ns {
		a := x.Addr.Unmap()
		loc, ok := where[x.Interface]
		if !ok || !a.IsGlobalUnicast() {
			continue // not a client interface, or link-local, multicast: not what flows use
		}
		mac, err := net.ParseMAC(x.MAC)
		if err != nil || mac.String() == "00:00:00:00:00:00" {
			continue // incomplete entry
		}
		if n.opts.Leased != nil && n.opts.Leased(a) {
			continue
		}
		current[a] = true
		prev, had := n.seen[a]
		if had && prev.mac == mac.String() && now.Sub(prev.sent) < n.opts.Refresh {
			continue
		}
		n.seen[a] = neighborSeen{mac: mac.String(), sent: now}
		src := "arp"
		if a.Is6() {
			src = "nd"
		}
		_ = t.Push(Row{DeviceID: device, IP: netip.AddrFrom16(a.As16()).String(), UpdatedAt: stamp(now), MAC: mac.String(),
			UserSource: src, VLAN: loc.VLAN, Zone: loc.Zone, ValidUntil: stamp(now.Add(n.opts.Valid))})
	}
	for a := range n.seen {
		if !current[a] {
			delete(n.seen, a) // gone: its row ages out through valid_until
		}
	}
	n.count.Set(float64(len(current)))
	return nil
}

// clientInterfaces are the zoned interfaces whose neighbors are clients: not those of a zone
// that source NAT leads out of (the ISP's router lives there), as Suricata's HOME_NET.
func clientInterfaces(cfg *appconfig.Config) map[string]Subnet {
	out := map[string]Subnet{}
	if cfg == nil || cfg.Policy == nil {
		return out
	}
	outside := map[string]bool{}
	for _, r := range cfg.Policy.NATRules {
		if r.Enabled && r.Type == policy.NATSource && r.Match.ToZone != "" && r.Match.ToZone != policy.AnyZone {
			outside[r.Match.ToZone] = true
		}
	}
	vlanOf := map[string]uint16{}
	for _, v := range cfg.Network.VLANs {
		vlanOf[v.Name] = uint16(v.ID)
	}
	for _, z := range cfg.Policy.Zones {
		if outside[z.Name] {
			continue
		}
		for _, i := range z.Interfaces {
			out[i] = Subnet{Interface: i, Zone: z.Name, VLAN: vlanOf[i]}
		}
	}
	return out
}

// leaseSet is the addresses and MACs of the latest lease poll, shared with the neighbor source
// and the L2 guard.
type leaseSet struct {
	mu sync.RWMutex
	m  map[netip.Addr]string
}

func (s *leaseSet) set(m map[netip.Addr]string) {
	s.mu.Lock()
	s.m = m
	s.mu.Unlock()
}

func (s *leaseSet) mac(a netip.Addr) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	m, ok := s.m[a]
	return m, ok
}
