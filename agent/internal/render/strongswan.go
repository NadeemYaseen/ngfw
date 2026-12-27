package render

import (
	"context"
	"net/netip"
	"slices"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// StrongSwan runs charon, the IKE daemon, while the configuration has an IPsec connection or the
// remote-access server (ADR-0077). Its settings are installed with the product
// (/etc/strongswan.d/zz-gencore.conf); the connections, secrets and pools are loaded over VICI by
// the agent's IPsec service, so the engine renders no file: it starts and stops the unit.
type StrongSwan struct{}

// Name implements Engine.
func (StrongSwan) Name() string { return "strongswan" }

// Unit implements Engine.
// Owns implements Engine: charon is configured over VICI, no file is written.
func (StrongSwan) Owns() []Owned { return nil }

func (StrongSwan) Unit() string { return "strongswan.service" }

// Section implements Engine.
func (StrongSwan) Section() string { return "/vpn" }

// Optional implements OptionalEngine: a development host without strongSwan still commits;
// the IPsec service then reports it as not running.
func (StrongSwan) Optional() bool { return true }

// Render implements Engine.
func (StrongSwan) Render(c *Context) (*Output, error) {
	return &Output{Enabled: IPsecWanted(c.Config)}, nil
}

// Validate implements Engine: nothing is rendered.
func (StrongSwan) Validate(context.Context, Runner, string, *Output) error { return nil }

// Exposures implements Exposer: IKE (UDP 500, and 4500 for NAT traversal) on every interface.
// With site-to-site connections to IP addresses only, from those peers; with remote access or a
// peer known by name or %any, from anywhere (charon authenticates). ESP never reaches the
// namespace: VPP decrypts it.
func (StrongSwan) Exposures(c *Context) []Exposure {
	if !IPsecWanted(c.Config) {
		return nil
	}
	var peers []netip.Prefix
	anySource := false
	if ra := c.Config.VPN.IPsecRemoteAccess; ra != nil && !ra.Disabled {
		anySource = true
	}
	for _, x := range c.Config.VPN.IPsec {
		if x.Disabled {
			continue
		}
		a, err := netip.ParseAddr(x.RemoteAddr)
		if err != nil {
			anySource = true // a host name or %any
			continue
		}
		peers = append(peers, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
	}
	if anySource {
		peers = nil
	}
	slices.SortFunc(peers, func(a, b netip.Prefix) int { return a.Addr().Compare(b.Addr()) })
	return []Exposure{{Service: "ike", Proto: ProtoUDP, Ports: []uint16{500, 4500}, Sources: slices.Compact(peers)}}
}

// IPsecWanted says whether the configuration has an enabled IPsec connection or remote access.
func IPsecWanted(c *appconfig.Config) bool {
	if ra := c.VPN.IPsecRemoteAccess; ra != nil && !ra.Disabled {
		return true
	}
	return slices.ContainsFunc(c.VPN.IPsec, func(x appconfig.IPsecConnection) bool { return !x.Disabled })
}
