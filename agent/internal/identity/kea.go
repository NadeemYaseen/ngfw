// Package identity turns client identity sources into gencore.client_identity rows (TEL-05). The
// first source is the Kea DHCPv4 server: its leases bind IP addresses to MAC addresses and host
// names. Later sources (VPP ARP/ND, RADIUS accounting, LDAP, captive portal) add users.
package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/prometheus/client_golang/prometheus"

	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/appconfig"
)

// Row mirrors gencore.client_identity.
type Row struct {
	DeviceID        string `json:"device_id"`
	IP              string `json:"ip"`
	UpdatedAt       string `json:"updated_at"`
	MAC             string `json:"mac"`
	Hostname        string `json:"hostname"`
	User            string `json:"user"`
	UserSource      string `json:"user_source"`
	VLAN            uint16 `json:"vlan"`
	Zone            string `json:"zone"`
	DHCPFingerprint string `json:"dhcp_fingerprint"`
	DeviceType      string `json:"device_type"`
	Vendor          string `json:"vendor"`
	ValidUntil      string `json:"valid_until"`
}

// Subnet describes where a Kea subnet id lives (rendered ids are 1-based subnet positions).
type Subnet struct {
	Interface string
	Zone      string
	VLAN      uint16
}

// KeaOptions configures the lease source.
type KeaOptions struct {
	// Socket is Kea's control socket (default /run/kea/kea4-ctrl-socket, or
	// /run/kea/kea6-ctrl-socket with V6, as rendered).
	Socket string
	// V6 reads the DHCPv6 server's leases (lease6-get-all, ADR-0078); Subnets then maps the ids
	// of network.dhcp.server6 (SubnetsFromConfig6). Only Leases supports it.
	V6 bool
	// Interval between polls (default 30 s).
	Interval time.Duration
	// Refresh re-emits every lease this often so the latest row stays current (default 1 h).
	Refresh time.Duration
	// Subnets maps Kea subnet ids to interface/zone; called on every poll (config may change).
	Subnets func() map[int]Subnet
	Logger  *slog.Logger
	// Registerer receives the source metrics; nil disables them.
	Registerer prometheus.Registerer
	Now        func() time.Time
	Dial       func(ctx context.Context, socket string) (net.Conn, error)
}

// KeaLeases polls Kea and emits identity rows for new or changed leases.
type KeaLeases struct {
	opts  KeaOptions
	log   *slog.Logger
	seen  map[string]string // ip → change fingerprint
	last  time.Time         // last full refresh
	polls *prometheus.CounterVec
	count prometheus.Gauge
	// leased are the active leases' addresses of the latest poll (Leased).
	leased leaseSet
}

// Leased reports whether the latest poll saw an active lease for a: the neighbor source leaves
// such addresses to this one (TEL-05).
func (k *KeaLeases) Leased(a netip.Addr) bool { _, ok := k.leased.mac(a.Unmap()); return ok }

// LeaseMAC returns the MAC address of the latest poll's active lease for a: the L2 guard compares
// it with the data plane's neighbor table (FW-14, ADR-0103).
func (k *KeaLeases) LeaseMAC(a netip.Addr) (string, bool) { return k.leased.mac(a.Unmap()) }

// NewKeaLeases creates the source.
func NewKeaLeases(opts KeaOptions) *KeaLeases {
	if opts.Socket == "" {
		opts.Socket = "/run/kea/kea4-ctrl-socket"
		if opts.V6 {
			opts.Socket = "/run/kea/kea6-ctrl-socket"
		}
	}
	if opts.Interval <= 0 {
		opts.Interval = 30 * time.Second
	}
	if opts.Refresh <= 0 {
		opts.Refresh = time.Hour
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Dial == nil {
		opts.Dial = func(ctx context.Context, socket string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", socket)
		}
	}
	k := &KeaLeases{opts: opts, log: opts.Logger.With("component", "identity.kea"), seen: map[string]string{}}
	k.polls = prometheus.NewCounterVec(prometheus.CounterOpts{Name: "gencore_identity_kea_polls_total", Help: "Kea lease polls by result (ok, error)."}, []string{"result"})
	k.count = prometheus.NewGauge(prometheus.GaugeOpts{Name: "gencore_identity_kea_leases", Help: "Active DHCPv4 leases seen in the last poll."})
	if opts.Registerer != nil {
		opts.Registerer.MustRegister(k.polls, k.count)
	}
	return k
}

// Name implements telemetry.Source.
func (k *KeaLeases) Name() string { return "identity.kea" }

// Run implements telemetry.Source.
func (k *KeaLeases) Run(ctx context.Context, p *telemetry.Pipeline) error {
	t, err := p.Table("client_identity", telemetry.Policy{MaxRows: 5000, FlushEvery: 5 * time.Second, DropNewest: false})
	if err != nil {
		return err
	}
	tick := time.NewTicker(k.opts.Interval)
	defer tick.Stop()
	for {
		if err := k.Poll(ctx, t, p.DeviceID()); err != nil && ctx.Err() == nil {
			k.log.Debug("kea lease poll failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
	}
}

// lease is one entry of lease4-get-all or lease6-get-all.
type lease struct {
	IP       string `json:"ip-address"`
	HW       string `json:"hw-address"`
	DUID     string `json:"duid"` // v6
	Type     string `json:"type"` // v6: IA_NA, IA_TA or IA_PD
	Hostname string `json:"hostname"`
	ValidLft int64  `json:"valid-lft"`
	CLTT     int64  `json:"cltt"`
	SubnetID int    `json:"subnet-id"`
	State    int    `json:"state"` // 0 default, 1 declined, 2 expired-reclaimed
}

type keaResponse struct {
	Result    int    `json:"result"`
	Text      string `json:"text"`
	Arguments struct {
		Leases []lease `json:"leases"`
	} `json:"arguments"`
}

// fetch sends lease4-get-all over the control socket and decodes the reply. Kea answers with a
// single object; through the control agent it is an array of one object, which is accepted too.
func (k *KeaLeases) fetch(ctx context.Context) ([]lease, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := k.opts.Dial(ctx, k.opts.Socket)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", k.opts.Socket, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	cmd := `{"command":"lease4-get-all"}`
	if k.opts.V6 {
		cmd = `{"command":"lease6-get-all"}`
	}
	if _, err := conn.Write([]byte(cmd)); err != nil {
		return nil, fmt.Errorf("send: %w", err)
	}
	dec := json.NewDecoder(conn)
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("read: %w", err)
	}
	raw = bytes.TrimSpace(raw)
	var resp keaResponse
	if len(raw) > 0 && raw[0] == '[' {
		var arr []keaResponse
		if err := json.Unmarshal(raw, &arr); err != nil || len(arr) == 0 {
			return nil, errors.New("unexpected response array")
		}
		resp = arr[0]
	} else if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, fmt.Errorf("decode: %w", err)
	}
	switch resp.Result {
	case 0:
		return resp.Arguments.Leases, nil
	case 3: // "empty": no leases
		return nil, nil
	default:
		return nil, fmt.Errorf("kea result %d: %s", resp.Result, resp.Text)
	}
}

// Poll fetches leases once and pushes rows for changes (exported for tests).
func (k *KeaLeases) Poll(ctx context.Context, t *telemetry.Table, device string) error {
	leases, err := k.fetch(ctx)
	if err != nil {
		k.polls.WithLabelValues("error").Inc()
		return err
	}
	k.polls.WithLabelValues("ok").Inc()
	now := k.opts.Now().UTC()
	refresh := now.Sub(k.last) >= k.opts.Refresh
	if refresh {
		k.last = now
	}
	var subnets map[int]Subnet
	if k.opts.Subnets != nil {
		subnets = k.opts.Subnets()
	}
	active := 0
	current := map[string]bool{}
	addrs := map[netip.Addr]string{}
	for _, l := range leases {
		if l.State != 0 {
			continue
		}
		a, err := netip.ParseAddr(l.IP)
		if err != nil {
			continue
		}
		mac, err := net.ParseMAC(l.HW)
		if err != nil {
			continue
		}
		active++
		addrs[a.Unmap()] = mac.String()
		ip := a.String()
		current[ip] = true
		until := time.Unix(l.CLTT+l.ValidLft, 0).UTC()
		host := strings.TrimSuffix(clip(l.Hostname, 253), ".")
		fp := mac.String() + "|" + host + "|" + until.Format(time.RFC3339)
		if !refresh && k.seen[ip] == fp {
			continue
		}
		k.seen[ip] = fp
		sn := subnets[l.SubnetID]
		_ = t.Push(Row{
			DeviceID: device, IP: netip.AddrFrom16(a.As16()).String(), UpdatedAt: stamp(now), MAC: mac.String(), Hostname: host,
			UserSource: "dhcp", VLAN: sn.VLAN, Zone: sn.Zone, ValidUntil: stamp(until),
		})
	}
	for ip := range k.seen {
		if !current[ip] {
			delete(k.seen, ip) // released/expired: the row ages out through valid_until
		}
	}
	k.leased.set(addrs)
	k.count.Set(float64(active))
	return nil
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z07:00") }

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// SubnetsFromConfig maps the Kea subnet ids the renderer assigns (1-based position in
// network.dhcp.server.subnets) to interface, VLAN id and policy zone.
func SubnetsFromConfig(cfg *appconfig.Config) map[int]Subnet {
	out := map[int]Subnet{}
	if cfg == nil || cfg.Network.DHCP.Server == nil {
		return out
	}
	zoneOf := map[string]string{}
	if cfg.Policy != nil {
		for _, z := range cfg.Policy.Zones {
			for _, i := range z.Interfaces {
				zoneOf[i] = z.Name
			}
		}
	}
	vlanOf := map[string]uint16{}
	for _, v := range cfg.Network.VLANs {
		vlanOf[v.Name] = uint16(v.ID)
	}
	for i, s := range cfg.Network.DHCP.Server.Subnets {
		out[i+1] = Subnet{Interface: s.Interface, Zone: zoneOf[s.Interface], VLAN: vlanOf[s.Interface]}
	}
	return out
}

// SubnetsFromConfig6 is SubnetsFromConfig for network.dhcp.server6.
func SubnetsFromConfig6(cfg *appconfig.Config) map[int]Subnet {
	out := map[int]Subnet{}
	if cfg == nil || cfg.Network.DHCP.Server6 == nil {
		return out
	}
	zoneOf := map[string]string{}
	if cfg.Policy != nil {
		for _, z := range cfg.Policy.Zones {
			for _, i := range z.Interfaces {
				zoneOf[i] = z.Name
			}
		}
	}
	vlanOf := map[string]uint16{}
	for _, v := range cfg.Network.VLANs {
		vlanOf[v.Name] = uint16(v.ID)
	}
	for i, s := range cfg.Network.DHCP.Server6.Subnets {
		out[i+1] = Subnet{Interface: s.Interface, Zone: zoneOf[s.Interface], VLAN: vlanOf[s.Interface]}
	}
	return out
}

// Lease is one active DHCP lease (v4 or v6), for Network › DHCP.
type Lease struct {
	IP string `json:"ip"`
	// MAC is empty for a DHCPv6 lease whose client's hardware address Kea could not learn.
	MAC string `json:"mac"`
	// DUID identifies a DHCPv6 client (reservations use it).
	DUID      string    `json:"duid,omitempty"`
	Hostname  string    `json:"hostname,omitempty"`
	Interface string    `json:"interface,omitempty"`
	Zone      string    `json:"zone,omitempty"`
	Expires   time.Time `json:"expires"`
}

// Leases returns the active leases, sorted by address. Kea not running is an error the caller
// shows as "the DHCP server is not running".
func (k *KeaLeases) Leases(ctx context.Context) ([]Lease, error) {
	leases, err := k.fetch(ctx)
	if err != nil {
		return nil, err
	}
	var subnets map[int]Subnet
	if k.opts.Subnets != nil {
		subnets = k.opts.Subnets()
	}
	out := []Lease{}
	for _, l := range leases {
		if l.State != 0 {
			continue
		}
		a, err := netip.ParseAddr(l.IP)
		if err != nil {
			continue
		}
		var hw, duid string
		if k.opts.V6 {
			if (l.Type != "" && l.Type != "IA_NA") || !a.Is6() {
				continue
			}
			if d, ok := appconfig.NormDUID(l.DUID); ok {
				duid = d
			}
			if mac, err := net.ParseMAC(l.HW); err == nil && len(mac) == 6 {
				hw = mac.String()
			}
		} else {
			mac, err := net.ParseMAC(l.HW)
			if err != nil {
				continue
			}
			hw = mac.String()
		}
		sn := subnets[l.SubnetID]
		out = append(out, Lease{IP: a.String(), MAC: hw, DUID: duid, Hostname: strings.TrimSuffix(clip(l.Hostname, 253), "."),
			Interface: sn.Interface, Zone: sn.Zone, Expires: time.Unix(l.CLTT+l.ValidLft, 0).UTC()})
	}
	sort.Slice(out, func(i, j int) bool {
		a, _ := netip.ParseAddr(out[i].IP)
		b, _ := netip.ParseAddr(out[j].IP)
		return a.Less(b)
	})
	return out, nil
}
