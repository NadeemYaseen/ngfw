package render

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/gencore/ngfw/agent/internal/ctlsock"
	"net"
	"net/netip"
	"path/filepath"
	"strings"
	"time"
)

// Kea renders the DHCPv4 server (ENG-02). DHCP relay is a data-plane feature (VPP DHCP proxy)
// and is rendered by the VPP renderer, not here.
type Kea struct {
	// ConfigPath defaults to /etc/kea/kea-dhcp4.conf.
	ConfigPath string
	// HookDir holds Kea hook libraries (default /usr/lib/x86_64-linux-gnu/kea/hooks).
	HookDir string
	// LeaseFile defaults to /var/lib/kea/kea-leases4.csv. Kea runs as _kea under Debian's
	// AppArmor profile, which allows only its own lease, socket and log paths (lab, 2026-11-27).
	LeaseFile string
	// Netns is the network namespace the server runs in (the data plane's); "" = the agent's.
	Netns string
	// ControlSocket defaults to /run/kea/kea4-ctrl-socket (lease events for TEL-05).
	ControlSocket string
}

func (k Kea) Owns() []Owned { return []Owned{{Path: k.path(), Group: "_kea"}} }

func (k Kea) path() string {
	if k.ConfigPath != "" {
		return k.ConfigPath
	}
	return "/etc/kea/kea-dhcp4.conf"
}

// Name implements Engine.
func (Kea) Name() string { return "kea" }

// Unit implements Engine.
func (Kea) Unit() string { return "kea-dhcp4-server.service" }

// Section implements Engine.
func (Kea) Section() string { return "/network/dhcp/server" }

type keaOption struct {
	Name string `json:"name"`
	Data string `json:"data"`
}

type keaPool struct {
	Pool string `json:"pool"`
}

type keaReservation struct {
	HWAddress string `json:"hw-address"`
	IPAddress string `json:"ip-address"`
	Hostname  string `json:"hostname,omitempty"`
}

type keaSubnet struct {
	ID            int              `json:"id"`
	Subnet        string           `json:"subnet"`
	Interface     string           `json:"interface"`
	Pools         []keaPool        `json:"pools"`
	OptionData    []keaOption      `json:"option-data"`
	ValidLifetime int64            `json:"valid-lifetime"`
	RenewTimer    int64            `json:"renew-timer"`
	RebindTimer   int64            `json:"rebind-timer"`
	Reservations  []keaReservation `json:"reservations"`
}

// Render implements Engine.
func (k Kea) Render(c *Context) (*Output, error) {
	srv := c.Config.Network.DHCP.Server
	if srv == nil || len(srv.Subnets) == 0 {
		return &Output{Enabled: false}, nil
	}
	hookDir := k.HookDir
	if hookDir == "" {
		hookDir = "/usr/lib/x86_64-linux-gnu/kea/hooks"
	}
	leaseFile := k.LeaseFile
	if leaseFile == "" {
		leaseFile = "/var/lib/kea/kea-leases4.csv"
	}
	ctrl := k.ControlSocket
	if ctrl == "" {
		ctrl = ctlsock.Kea4
	}
	resolverOn := map[string]bool{}
	if r := c.Config.Network.DNS.Resolver; r != nil {
		for _, i := range r.ListenInterfaces {
			resolverOn[i] = true
		}
	}
	var ifaces []string
	seenIf := map[string]bool{}
	var subnets []keaSubnet
	for i, s := range srv.Subnets {
		path := fmt.Sprintf("subnet %d", i)
		prefix, err := tokPrefix(s.Subnet)
		if err != nil || !prefix.Addr().Is4() {
			return nil, fmt.Errorf("%s: subnet %q must be an IPv4 CIDR", path, s.Subnet)
		}
		if _, err := tokName("interface", s.Interface); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		ifAddr, hasAddr := c.Net.AddressIn(s.Interface, prefix)
		if !seenIf[s.Interface] {
			seenIf[s.Interface] = true
			ifaces = append(ifaces, s.Interface)
		}
		ks := keaSubnet{ID: i + 1, Subnet: prefix.String(), Interface: s.Interface, Pools: []keaPool{}, OptionData: []keaOption{}, Reservations: []keaReservation{}}
		for _, pool := range s.Pools {
			lo, hi, ok := strings.Cut(pool, "-")
			a, err1 := netip.ParseAddr(strings.TrimSpace(lo))
			b, err2 := netip.ParseAddr(strings.TrimSpace(hi))
			if !ok || err1 != nil || err2 != nil || !prefix.Contains(a) || !prefix.Contains(b) || b.Less(a) {
				return nil, fmt.Errorf("%s: pool %q must be start-end inside %s", path, pool, prefix)
			}
			ks.Pools = append(ks.Pools, keaPool{Pool: a.String() + " - " + b.String()})
		}
		// In an HA pair clients use the virtual address, which moves with the active node.
		if vip, ok := c.Config.HAVirtualAddr(s.Interface, prefix); ok {
			ifAddr, hasAddr = vip, true
		}
		gw := s.Gateway
		if gw == "" && hasAddr {
			gw = ifAddr.String()
		}
		if gw != "" {
			a, err := tokAddr(gw)
			if err != nil || !a.Is4() {
				return nil, fmt.Errorf("%s: gateway %q must be IPv4", path, gw)
			}
			ks.OptionData = append(ks.OptionData, keaOption{Name: "routers", Data: a.String()})
		}
		dns := s.DNS
		if len(dns) == 0 && resolverOn[s.Interface] && hasAddr {
			dns = []string{ifAddr.String()}
		}
		if len(dns) > 0 {
			var list []string
			for _, d := range dns {
				a, err := tokAddr(d)
				if err != nil || !a.Is4() {
					return nil, fmt.Errorf("%s: DNS server %q must be IPv4", path, d)
				}
				list = append(list, a.String())
			}
			ks.OptionData = append(ks.OptionData, keaOption{Name: "domain-name-servers", Data: strings.Join(list, ", ")})
		}
		if s.Domain != "" {
			d, err := tokDNSName(s.Domain)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			ks.OptionData = append(ks.OptionData, keaOption{Name: "domain-name", Data: strings.TrimSuffix(d, ".")})
		}
		lease := s.LeaseTime.Std()
		if lease <= 0 {
			lease = 12 * time.Hour
		}
		secs := int64(lease / time.Second)
		ks.ValidLifetime, ks.RenewTimer, ks.RebindTimer = secs, secs/2, secs*7/8
		for _, r := range s.Reservations {
			mac, err := net.ParseMAC(r.MAC)
			if err != nil || len(mac) != 6 {
				return nil, fmt.Errorf("%s: reservation MAC %q is not valid", path, r.MAC)
			}
			a, err := tokAddr(r.Address)
			if err != nil || !prefix.Contains(a) {
				return nil, fmt.Errorf("%s: reservation address %q must be inside %s", path, r.Address, prefix)
			}
			res := keaReservation{HWAddress: mac.String(), IPAddress: a.String()}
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
	hooks, err := keaHooks(c, hookDir, KeaHAPort4)
	if err != nil {
		return nil, err
	}
	doc := map[string]any{
		"Dhcp4": map[string]any{
			"interfaces-config": map[string]any{"interfaces": ifaces, "dhcp-socket-type": "raw"},
			"control-socket":    map[string]any{"socket-type": "unix", "socket-name": ctrl},
			"lease-database":    map[string]any{"type": "memfile", "persist": true, "name": leaseFile, "lfc-interval": 3600},
			"subnet4":           subnets,
			"hooks-libraries":   hooks,
			"loggers": []map[string]any{{
				"name": "kea-dhcp4", "severity": "INFO",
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

// Validate implements Engine (kea-dhcp4 -t). Kea checks that the subnets' interfaces exist, so
// the check runs in the namespace the server runs in (Netns), or one with interfaces of those
// names when the agent may not enter it (netnsCheck).
func (k Kea) Validate(ctx context.Context, run Runner, root string, out *Output) error {
	if k.Netns != "" {
		return netnsCheck(ctx, run, k.Netns, keaInterfaces(out, "Dhcp4"), "kea-dhcp4", "-t", filepath.Join(root, k.path()))
	}
	return runValidator(ctx, run, "kea-dhcp4", "-t", filepath.Join(root, k.path()))
}
