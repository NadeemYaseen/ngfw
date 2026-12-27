package render

import (
	"net/netip"
	"slices"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// Exposure is one way a service in the data-plane namespace can be reached (ADR-0068 §2):
// packets of Proto to one of Ports, arriving on one of Interfaces (all when empty) from one of
// Sources (any when empty). The namespace filter accepts exactly the declared exposures.
type Exposure struct {
	// Service names the owner, for the rule's comment ("dns", "bgp").
	Service string
	Proto   Proto
	Ports   []uint16
	// Interfaces are interface names in the data-plane namespace (the linux-cp names, which are
	// the configuration's interface names).
	Interfaces []string
	Sources    []netip.Prefix
}

// Proto is a transport protocol of an exposure.
type Proto string

const (
	ProtoTCP    Proto = "tcp"
	ProtoUDP    Proto = "udp"
	ProtoTCPUDP Proto = "tcp+udp"
	// ProtoOSPF is IP protocol 89 (no ports).
	ProtoOSPF Proto = "ospf"
)

// Exposer is implemented by engines whose service listens in the data-plane namespace. An engine
// that does not declare an exposure is not reachable there (ADR-0068, SEC-08).
type Exposer interface {
	Exposures(c *Context) []Exposure
}

// Exposures implements Exposer: DNS on the resolver's listen interfaces. Unbound also refuses
// clients outside those networks itself (access-control).
func (Unbound) Exposures(c *Context) []Exposure {
	r := c.Config.Network.DNS.Resolver
	if r == nil || len(r.ListenInterfaces) == 0 {
		return nil
	}
	return []Exposure{{Service: "dns", Proto: ProtoTCPUDP, Ports: []uint16{53}, Interfaces: slices.Clone(r.ListenInterfaces)}}
}

// Exposures implements Exposer: DHCP on the interfaces of the served subnets. Kea receives
// broadcasts on raw sockets, which the filter does not see; this admits unicast renewals.
func (Kea) Exposures(c *Context) []Exposure {
	srv := c.Config.Network.DHCP.Server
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
	return append([]Exposure{{Service: "dhcp", Proto: ProtoUDP, Ports: []uint16{67}, Interfaces: ifaces}}, keaHAExposure(c, "dhcp", KeaHAPort4)...)
}

// Exposures implements Exposer: BGP and BFD from the configured neighbors only, OSPF on its
// area interfaces, and BFD for OSPF on the interfaces of the areas with BFD (OSPF's neighbors
// are learned, so the interface is the bound; RFC 5881 single hop, which bfdd checks by TTL).
func (FRR) Exposures(c *Context) []Exposure {
	var out []Exposure
	rt := c.Config.Network.Routing
	if g := rt.BGP; g != nil {
		var peers, bfd []netip.Prefix
		for _, n := range g.Neighbors {
			a, err := netip.ParseAddr(n.Address)
			if err != nil {
				continue // the FRR renderer refuses it
			}
			p := netip.PrefixFrom(a, a.BitLen())
			peers = append(peers, p)
			if n.BFD {
				bfd = append(bfd, p)
			}
		}
		if len(peers) > 0 {
			out = append(out, Exposure{Service: "bgp", Proto: ProtoTCP, Ports: []uint16{179}, Sources: peers})
		}
		if len(bfd) > 0 {
			// Single-hop control 3784, echo 3785, multihop 4784 (RFC 5881, 5883).
			out = append(out, Exposure{Service: "bfd", Proto: ProtoUDP, Ports: []uint16{3784, 3785, 4784}, Sources: bfd})
		}
	}
	if o := rt.OSPF; o != nil {
		var ifaces, bfd []string
		for _, a := range o.Areas {
			for _, i := range a.Interfaces {
				if slices.Contains(a.Passive, i) {
					continue
				}
				if !slices.Contains(ifaces, i) {
					ifaces = append(ifaces, i)
				}
				if a.BFD && !slices.Contains(bfd, i) {
					bfd = append(bfd, i)
				}
			}
		}
		if len(ifaces) > 0 {
			out = append(out, Exposure{Service: "ospf", Proto: ProtoOSPF, Interfaces: ifaces})
		}
		if len(bfd) > 0 {
			// Single-hop control 3784 and echo 3785 (RFC 5881).
			out = append(out, Exposure{Service: "ospf-bfd", Proto: ProtoUDP, Ports: []uint16{3784, 3785}, Interfaces: bfd})
		}
	}
	return out
}

// agentExposures are the agent's own listeners in the namespace: RADIUS accounting from its
// clients (ADR-0050), the IPFIX collector on the internal link from VPP (ADR-0029) and the
// PPPoE notice page on the server's anchor (ADR-0093 §4). The notice sessions' ACL already
// lets them reach only the notice address; the anchor carries no other traffic to these ports
// unless the resolver listens there too.
func agentExposures(cfg *appconfig.Config, ipfixIf string) []Exposure {
	out := []Exposure{{Service: "ipfix", Proto: ProtoUDP, Ports: []uint16{4739}, Interfaces: []string{ipfixIf}}}
	if s := cfg.Network.PPPoEServer; s != nil && !s.Disabled && s.NoticeAddress != "" {
		out = append(out,
			Exposure{Service: "pppoe-notice-dns", Proto: ProtoTCPUDP, Ports: []uint16{53}, Interfaces: []string{s.Name}},
			Exposure{Service: "pppoe-notice-http", Proto: ProtoTCP, Ports: []uint16{80}, Interfaces: []string{s.Name}})
	}
	if cfg.Identity != nil && cfg.Identity.RADIUSAccounting != nil {
		ra := cfg.Identity.RADIUSAccounting
		port := ra.Port
		if port == 0 {
			port = 1813
		}
		var src []netip.Prefix
		for _, c := range ra.Clients {
			if p, err := netip.ParsePrefix(c.Address); err == nil {
				src = append(src, p.Masked())
			} else if a, err := netip.ParseAddr(c.Address); err == nil {
				src = append(src, netip.PrefixFrom(a, a.BitLen()))
			}
		}
		if len(src) > 0 {
			out = append(out, Exposure{Service: "radius-accounting", Proto: ProtoUDP, Ports: []uint16{uint16(port)}, Sources: src})
		}
	}
	return out
}
