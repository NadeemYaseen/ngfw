package render

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Kea6 renders the DHCPv6 server (network.dhcp.server6, DP-06, ADR-0078): Kea's kea-dhcp6 in
// the data-plane namespace, where VPP punts the clients' multicast Solicits through linux-cp.
// Router advertisements tell clients to ask it (M and O flags, vpprender.compileRA).
type Kea6 struct {
	// ConfigPath defaults to /etc/kea/kea-dhcp6.conf.
	ConfigPath string
	// HookDir holds Kea hook libraries (default /usr/lib/x86_64-linux-gnu/kea/hooks); lease_cmds
	// lets the agent list the leases.
	HookDir string
	// LeaseFile defaults to /var/lib/kea/kea-leases6.csv (Debian's AppArmor profile allows it).
	LeaseFile string
	// Netns is the network namespace the server runs in (the data plane's); "" = the agent's.
	Netns string
	// ControlSocket defaults to /run/kea/kea6-ctrl-socket.
	ControlSocket string
}

func (k Kea6) Owns() []Owned { return []Owned{{Path: k.path(), Group: "_kea"}} }

func (k Kea6) path() string {
	if k.ConfigPath != "" {
		return k.ConfigPath
	}
	return "/etc/kea/kea-dhcp6.conf"
}

// Name implements Engine.
func (Kea6) Name() string { return "kea6" }

// Unit implements Engine.
func (Kea6) Unit() string { return "kea-dhcp6-server.service" }

// Section implements Engine.
func (Kea6) Section() string { return "/network/dhcp/server6" }

type kea6Pool struct {
	Pool string `json:"pool"`
}

type kea6Reservation struct {
	DUID        string   `json:"duid"`
	IPAddresses []string `json:"ip-addresses"`
	Hostname    string   `json:"hostname,omitempty"`
}

type kea6Subnet struct {
	ID                int               `json:"id"`
	Subnet            string            `json:"subnet"`
	Interface         string            `json:"interface"`
	Pools             []kea6Pool        `json:"pools"`
	OptionData        []keaOption       `json:"option-data"`
	ValidLifetime     int64             `json:"valid-lifetime"`
	PreferredLifetime int64             `json:"preferred-lifetime"`
	RenewTimer        int64             `json:"renew-timer"`
	RebindTimer       int64             `json:"rebind-timer"`
	Reservations      []kea6Reservation `json:"reservations"`
}

// Render implements Engine.
func (k Kea6) Render(c *Context) (*Output, error) {
	srv := c.Config.Network.DHCP.Server6
	if srv == nil || len(srv.Subnets) == 0 {
		return &Output{Enabled: false}, nil
	}
	leaseFile := k.LeaseFile
	if leaseFile == "" {
		leaseFile = "/var/lib/kea/kea-leases6.csv"
	}
	hookDir := k.HookDir
	if hookDir == "" {
		hookDir = "/usr/lib/x86_64-linux-gnu/kea/hooks"
	}
	ctrl := k.ControlSocket
	if ctrl == "" {
		ctrl = ctlsock.Kea6
	}
	resolverOn := map[string]bool{}
	if r := c.Config.Network.DNS.Resolver; r != nil {
		for _, i := range r.ListenInterfaces {
			resolverOn[i] = true
		}
	}
	var ifaces []string
	subnets := []kea6Subnet{}
	for i, s := range srv.Subnets {
		path := fmt.Sprintf("subnet %d", i)
		prefix, err := tokPrefix(s.Subnet)
		if err != nil || !prefix.Addr().Is6() {
			return nil, fmt.Errorf("%s: subnet %q must be an IPv6 prefix", path, s.Subnet)
		}
		if _, err := tokName("interface", s.Interface); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if !slices.Contains(ifaces, s.Interface) {
			ifaces = append(ifaces, s.Interface)
		}
		ks := kea6Subnet{ID: i + 1, Subnet: prefix.String(), Interface: s.Interface, Pools: []kea6Pool{}, OptionData: []keaOption{},
			Reservations: []kea6Reservation{}}
		for _, pool := range s.Pools {
			lo, hi, ok := strings.Cut(pool, "-")
			a, err1 := netip.ParseAddr(strings.TrimSpace(lo))
			b, err2 := netip.ParseAddr(strings.TrimSpace(hi))
			if !ok || err1 != nil || err2 != nil || !prefix.Contains(a) || !prefix.Contains(b) || b.Less(a) {
				return nil, fmt.Errorf("%s: pool %q must be start-end inside %s", path, pool, prefix)
			}
			ks.Pools = append(ks.Pools, kea6Pool{Pool: a.String() + " - " + b.String()})
		}
		dns := s.DNS
		if len(dns) == 0 && resolverOn[s.Interface] {
			// In an HA pair the resolver answers on the virtual address too (ADR-0122).
			if a, ok := c.Config.HAVirtualAddr(s.Interface, prefix); ok {
				dns = []string{a.String()}
			} else if a, ok := c.Net.AddressIn(s.Interface, prefix); ok {
				dns = []string{a.String()}
			}
		}
		if len(dns) > 0 {
			var list []string
			for _, d := range dns {
				a, err := tokAddr(d)
				if err != nil || !a.Is6() {
					return nil, fmt.Errorf("%s: DNS server %q must be IPv6", path, d)
				}
				list = append(list, a.String())
			}
			ks.OptionData = append(ks.OptionData, keaOption{Name: "dns-servers", Data: strings.Join(list, ", ")})
		}
		if len(s.SearchDomains) > 0 {
			var list []string
			for _, d := range s.SearchDomains {
				n, err := tokDNSName(d)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", path, err)
				}
				list = append(list, strings.TrimSuffix(n, "."))
			}
			ks.OptionData = append(ks.OptionData, keaOption{Name: "domain-search", Data: strings.Join(list, ", ")})
		}
		lease := s.LeaseTime.Std()
		if lease <= 0 {
			lease = 12 * time.Hour
		}
		secs := int64(lease / time.Second)
		ks.ValidLifetime, ks.PreferredLifetime = secs, secs*5/8
		ks.RenewTimer, ks.RebindTimer = secs*5/16, secs/2 // T1 and T2: half and 4/5 of preferred
		for _, r := range s.Reservations {
			duid, ok := appconfig.NormDUID(r.DUID)
			if !ok {
				return nil, fmt.Errorf("%s: reservation DUID %q is not valid", path, r.DUID)
			}
			a, err := tokAddr(r.Address)
			if err != nil || !a.Is6() || !prefix.Contains(a) {
				return nil, fmt.Errorf("%s: reservation address %q must be inside %s", path, r.Address, prefix)
			}
			res := kea6Reservation{DUID: duid, IPAddresses: []string{a.String()}}
			if r.Hostname != "" {
				h, err := tokHostname(r.Hostname)
				if err != nil {
					return nil, fmt.Errorf("%s: %w", path, err)
				}
				res.Hostname = h
			}
			ks.Reservations = append(ks.Reservations, res)
		}
		subnets = append(subnets, ks)
	}
	hooks, err := keaHooks(c, hookDir, KeaHAPort6)
	if err != nil {
		return nil, err
	}
	doc := map[string]any{
		"Dhcp6": map[string]any{
			// A linux-cp device's link-local address is tentative for a second or two after it
			// appears (duplicate address detection); Kea cannot bind it then and, by default,
			// never tries again. Retry every 5 s for an hour.
			"interfaces-config": map[string]any{"interfaces": ifaces, "service-sockets-max-retries": 720, "service-sockets-retry-wait-time": 5000},
			"control-socket":    map[string]any{"socket-type": "unix", "socket-name": ctrl},
			"lease-database":    map[string]any{"type": "memfile", "persist": true, "name": leaseFile, "lfc-interval": 3600},
			"subnet6":           subnets,
			"hooks-libraries":   hooks,
			"loggers": []map[string]any{{
				"name": "kea-dhcp6", "severity": "INFO",
				"output-options": []map[string]any{{"output": "syslog"}},
			}},
		},
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return &Output{Enabled: true, Files: []File{{Path: k.path(), Content: append(b, '\n'), Mode: 0o640, Group: "_kea"}}}, nil
}

// Validate implements Engine (kea-dhcp6 -t), in the server's namespace: Kea checks that the
// subnets' interfaces exist (netnsCheck).
func (k Kea6) Validate(ctx context.Context, run Runner, root string, out *Output) error {
	if k.Netns != "" {
		return netnsCheck(ctx, run, k.Netns, keaInterfaces(out, "Dhcp6"), "kea-dhcp6", "-t", filepath.Join(root, k.path()))
	}
	return runValidator(ctx, run, "kea-dhcp6", "-t", filepath.Join(root, k.path()))
}

// Exposures implements Exposer: DHCPv6 (UDP 547) on the served interfaces.
func (Kea6) Exposures(c *Context) []Exposure {
	srv := c.Config.Network.DHCP.Server6
	if srv == nil {
		return nil
	}
	var ifaces []string
	for _, s := range srv.Subnets {
		if s.Interface != "" && !slices.Contains(ifaces, s.Interface) {
			ifaces = append(ifaces, s.Interface)
		}
	}
	if len(ifaces) == 0 {
		return nil
	}
	return append([]Exposure{{Service: "dhcpv6", Proto: ProtoUDP, Ports: []uint16{547}, Interfaces: ifaces}}, keaHAExposure(c, "dhcpv6", KeaHAPort6)...)
}
