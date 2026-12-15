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
