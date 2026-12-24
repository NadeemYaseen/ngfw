package render

import (
	"net/netip"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// NetInfo indexes interface addresses of the configuration (interfaces, VLANs, bonds, bridges,
// WireGuard interfaces).
type NetInfo struct {
	addrs map[string][]netip.Prefix
	vrf   map[string]string
}

// NewNetInfo builds the index.
func NewNetInfo(cfg *appconfig.Config) *NetInfo {
	n := &NetInfo{addrs: map[string][]netip.Prefix{}, vrf: map[string]string{}}
	add := func(name string, ip appconfig.IPConfig) {
		n.vrf[name] = ip.VRF
		for _, a := range ip.Addresses {
			if p, err := netip.ParsePrefix(a); err == nil {
				n.addrs[name] = append(n.addrs[name], p)
			}
		}
	}
	if cfg == nil {
		return n
	}
	for _, i := range cfg.Network.Interfaces {
		add(i.Name, i.IPConfig)
	}
	for _, v := range cfg.Network.VLANs {
		add(v.Name, v.IPConfig)
	}
	for _, b := range cfg.Network.Bonds {
		add(b.Name, b.IPConfig)
	}
	for _, b := range cfg.Network.Bridges {
		add(b.Name, b.IPConfig)
	}
	// WireGuard interfaces have a device in the data-plane namespace (DP-15, ADR-0075).
	for _, w := range cfg.VPN.WireGuard {
		add(w.Name, appconfig.IPConfig{Addresses: w.Addresses})
	}
	// The IPsec remote-access interface holds its pool's first address (DP-15, ADR-0077).
	if ra := cfg.VPN.IPsecRemoteAccess; ra != nil && !ra.Disabled {
		if p, err := netip.ParsePrefix(ra.Pool); err == nil && p.Addr().Is4() && p.Bits() <= 30 {
			p = p.Masked()
			add(ra.Interface, appconfig.IPConfig{Addresses: []string{netip.PrefixFrom(p.Addr().Next(), p.Bits()).String()}})
		}
	}
	// OpenVPN's tun holds the server address in its pool (DP-20, ADR-0113 §3).
	if o := cfg.VPN.OpenVPN; o != nil && !o.Disabled {
		if a, ok := o.ServerAddress(); ok {
			add(o.Interface, appconfig.IPConfig{Addresses: []string{a.String()}})
		}
	}
	// The PPPoE server's anchor holds the server address (DP-17, ADR-0092). Not the notice
	// address: the agent's notice DNS owns port 53 there (ADR-0093 §4).
	if s := cfg.Network.PPPoEServer; s != nil && !s.Disabled {
		if a, err := netip.ParseAddr(s.Address); err == nil && a.Is4() {
			add(s.Name, appconfig.IPConfig{Addresses: []string{netip.PrefixFrom(a, 32).String()}})
		}
	}
	return n
}

// Addresses returns the configured prefixes of an interface (address + length).
func (n *NetInfo) Addresses(iface string) []netip.Prefix { return n.addrs[iface] }

// AddressIn returns the interface address that lies inside subnet.
func (n *NetInfo) AddressIn(iface string, subnet netip.Prefix) (netip.Addr, bool) {
	for _, p := range n.addrs[iface] {
		if subnet.Contains(p.Addr()) {
			return p.Addr(), true
		}
	}
	return netip.Addr{}, false
}

// Exists reports whether an L3-capable interface of that name is configured.
func (n *NetInfo) Exists(iface string) bool {
	_, ok := n.vrf[iface]
	return ok
}
