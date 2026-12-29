package vpprender

import (
	"fmt"
	"net/netip"
	"slices"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Filtering bridges (DP-05, ADR-0176). Traffic switched between two members of a bridge in zone
// Z never reaches the BVI, so the zone ACLs do not see it. With filtering on, each member gets an
// input and an output ACL, bound on its L2 path, that judge the traffic of the bridge's segment
// as traffic between two interfaces of one zone is judged: the zone's own rules (from Z, or any,
// to Z, or any), then its intra-zone action. Traffic to or from outside the segment is routed
// through the BVI, whose ACLs judge it, and passes the member ACLs.
//
// The segment is what lies on the bridge's link: its connected subnets, IPv6 link-local
// addresses, broadcast and multicast. A bridge with no address of its own routes nothing, so
// its segment is everything. Both members' ACLs permit with reflect, so each holds the session
// of a connection it let through and the replies pass (ADR-0027 §1).

var (
	broadcast4 = netip.MustParsePrefix("255.255.255.255/32")
	mcast4     = netip.MustParsePrefix("224.0.0.0/4")
	mcast6     = netip.MustParsePrefix("ff00::/8")
)

// checkFilteringBridge refuses what a filtering bridge cannot judge and reports whether the
// bridge's members get ACLs.
func (c *fwCompiler) checkFilteringBridge(path string, b appconfig.Bridge) bool {
	bvi, ok := c.st.Interfaces[b.Name]
	if !ok {
		return false // refused by the bridge compiler
	}
	zone := c.zoneOf[b.Name]
	switch {
	case zone == "":
		c.probs = append(c.probs, problem(path+"/filtering", "dataplane.bridge_filter_zone",
			"bridge %s: a filtering bridge must be in a zone; its rules are the zone's own", b.Name))
		return false
	case bvi.DHCP || bvi.V6Auto:
		c.probs = append(c.probs, problem(path+"/filtering", "dataplane.bridge_filter_dhcp",
			"bridge %s: a filtering bridge needs static addresses: its subnets tell traffic between members from routed traffic", b.Name))
		return false
	}
	for k := range c.pol.Rules {
		r := &c.pol.Rules[k]
		if !r.Enabled || !inZones(r.From, zone) || !inZones(r.To, zone) {
			continue
		}
		if len(r.Apps) > 0 || r.IPSProfile != "" {
			c.probs = append(c.probs, warning(fmt.Sprintf("/policy/rules/%d", k), "dataplane.bridge_filter_l3",
				"rule %s: between members of bridge %s it matches by addresses and services only; applications and IPS inspection need routed traffic", r.ID, b.Name))
		}
	}
	return true
}

// segment is the bridge's segment: what lies on its link.
func (c *fwCompiler) segment(bridge string) []netip.Prefix {
	bvi := c.st.Interfaces[bridge]
	// A delegated IPv6 prefix (ADR-0079) counts like a configured address.
	addrs := append(slices.Clone(bvi.Addresses), c.st.V6Dynamic[bridge]...)
	if len(addrs) == 0 && bvi.V6From == "" {
		return []netip.Prefix{all4, all6}
	}
	seg := []netip.Prefix{broadcast4, mcast4, mcast6, linkLocal6}
	for _, a := range addrs {
		seg = append(seg, a.Masked())
	}
	return normalise(seg)
}

// memberPieces compiles a filtering bridge member's input and output ACL as pieces.
func (c *fwCompiler) memberPieces(i Interface) (in, out []aclPiece) {
	zone, table := c.zoneOf[i.Bridge], c.st.Interfaces[i.Bridge].Table
	seg := c.segment(i.Bridge)
	any := []netip.Prefix{all4, all6}
	in = append(in, aclPiece{origin: OriginPreamble, rules: c.preamble(table, true)})
	out = append(out, aclPiece{origin: OriginPreamble, rules: c.preamble(table, false)})
	for k := range c.pol.Rules {
		r := &c.pol.Rules[k]
		if !r.Enabled || !inZones(r.From, zone) || !inZones(r.To, zone) {
			continue
		}
		var app *policy.Rule
		if len(r.Apps) > 0 {
			app = r
		}
		act, svcs := actionOf(r.Action), c.services(r.Services)
		src, dst := c.addresses(r.Src), c.addresses(r.Dst)
		if len(r.Users) > 0 {
			src = intersect(src, c.userPrefixes(r.Users))
			if len(src) == 0 {
				continue
			}
		}
		// Input: from the member's host into the segment; output: from the segment to it.
		in = append(in, aclPiece{origin: r.ID, rules: emit(nil, act, src, intersect(dst, seg), svcs), app: app})
		out = append(out, aclPiece{origin: r.ID, rules: emit(nil, act, intersect(src, seg), dst, svcs), app: app})
	}
	intra := actionOf(c.zones[zone].IntraZoneAction)
	if c.zones[zone].IntraZoneAction == "" {
		intra = ACLReflect
	}
	in = append(in, aclPiece{origin: OriginIntra + zone, rules: emit(nil, intra, any, seg, anyService)})
	out = append(out, aclPiece{origin: OriginIntra + zone, rules: emit(nil, intra, seg, any, anyService)})
	// The rest is routed through the BVI, which judges it.
	in = append(in, aclPiece{origin: OriginRouted, rules: emit(nil, ACLPermit, any, any, anyService)})
	out = append(out, aclPiece{origin: OriginRouted, rules: emit(nil, ACLPermit, any, any, anyService)})
	return in, out
}

// memberACLs compiles a filtering bridge member's ACLs.
func (c *fwCompiler) memberACLs(i Interface) (in, out []ACLRule, inOrigin, outOrigin []string) {
	pin, pout := c.memberPieces(i)
	in, inOrigin = flatten(pin)
	out, outOrigin = flatten(pout)
	return in, out, inOrigin, outOrigin
}

// OriginRouted marks a filtering bridge member's entries for traffic routed through the bridge's
// BVI, which its ACLs judge (ADR-0176).
const OriginRouted = "routed"
