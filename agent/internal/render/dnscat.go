package render

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Web categories the DNS resolver enforces (DPI-09, ADR-0094): the subset of the policy's deny
// rules that holds for a client whatever else it does, so the resolver never blocks more than
// the data plane.

// DNSCategoryRule is one deny rule the resolver enforces.
type DNSCategoryRule struct {
	// Tag is the rule's Unbound tag.
	Tag string
	// Clients are the networks it applies to, inside the networks the resolver serves.
	Clients    []netip.Prefix
	Categories []string
}

// RPZFeedPlan lists the resolver's RPZ feeds that apply to some zones only (ENG-04), by the
// feed's index in resolver.rpz: a tag per feed and the served networks of its zones.
func RPZFeedPlan(cfg *appconfig.Config, n *NetInfo) map[int]DNSCategoryRule {
	r := cfg.Network.DNS.Resolver
	if r == nil {
		return nil
	}
	served := resolverNetworks(cfg, n)
	zoneNets := map[string][]netip.Prefix{}
	pol := cfg.Policy
	if pol != nil {
		for _, z := range pol.Zones {
			for _, i := range z.Interfaces {
				zoneNets[z.Name] = append(zoneNets[z.Name], ifaceNetworks(cfg, n, i)...)
			}
		}
	}
	out := map[int]DNSCategoryRule{}
	for k, f := range r.RPZ {
		if len(f.Zones) == 0 {
			continue
		}
		clients, _ := ruleClients(pol, zoneNets, served, policy.Rule{From: f.Zones})
		out[k] = DNSCategoryRule{Tag: fmt.Sprintf("gc_f%d", k), Clients: clients}
	}
	return out
}

// CategoryZone is the RPZ zone of a web category.
func CategoryZone(category string) string { return category + ".cat.gencore." }

// CategoryZoneFile is the zone file of a web category in an RPZ directory.
func CategoryZoneFile(dir, category string) string {
	return strings.TrimSuffix(dir, "/") + "/" + CategoryZone(category) + "zone"
}

// DNSCategories returns the categories the resolver blocks for some client, sorted.
func DNSCategories(cfg *appconfig.Config) []string {
	var out []string
	for _, r := range DNSCategoryPlan(cfg, NewNetInfo(cfg)) {
		out = append(out, r.Categories...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// resolverNetworks are the client networks the resolver admits: its listen interfaces'
// networks, and the PPPoE server's pools when it listens on the server's interface.
func resolverNetworks(cfg *appconfig.Config, n *NetInfo) []netip.Prefix {
	r := cfg.Network.DNS.Resolver
	if r == nil {
		return nil
	}
	var out []netip.Prefix
	for _, iface := range r.ListenInterfaces {
		out = append(out, ifaceNetworks(cfg, n, iface)...)
	}
	return compactPrefixes(out)
}

// ifaceNetworks are the client networks behind an interface: its connected networks, and the
// pools of the PPPoE server whose sessions it names.
func ifaceNetworks(cfg *appconfig.Config, n *NetInfo, iface string) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range n.Addresses(iface) {
		out = append(out, p.Masked())
	}
	if s := cfg.Network.PPPoEServer; s != nil && s.Name == iface && !s.Disabled {
		for _, pr := range s.Profiles {
			if p, err := netip.ParsePrefix(pr.Pool); err == nil {
				out = append(out, p.Masked())
			}
		}
	}
	return out
}

// ruleClients are the networks a rule's sources cover within base; ok is false when a source
// object cannot be expressed as networks (FQDN, range, MAC, geo, feed).
func ruleClients(pol *policy.Policy, zoneNets map[string][]netip.Prefix, base []netip.Prefix, r policy.Rule) ([]netip.Prefix, bool) {
	var from []netip.Prefix
	for _, z := range r.From {
		if z == "any" {
			from = base
			break
		}
		from = append(from, zoneNets[z]...)
	}
	clients := intersectPrefixes(from, base)
	if len(r.Src) == 0 {
		return clients, true
	}
	var src []netip.Prefix
	for _, name := range r.Src {
		p, ok := objectPrefixes(pol, name, 0)
		if !ok {
			return nil, false
		}
		src = append(src, p...)
	}
	return intersectPrefixes(clients, src), true
}

// objectPrefixes expands a prefix or group address object.
func objectPrefixes(pol *policy.Policy, name string, depth int) ([]netip.Prefix, bool) {
	if depth > 8 {
		return nil, false
	}
	for _, o := range pol.AddressObjects {
		if o.Name != name {
			continue
		}
		var out []netip.Prefix
		switch o.Type {
		case policy.AddressPrefix:
			for _, v := range o.Values {
				if p, err := netip.ParsePrefix(v); err == nil {
					out = append(out, p.Masked())
				} else if a, err := netip.ParseAddr(v); err == nil {
					out = append(out, netip.PrefixFrom(a, a.BitLen()))
				} else {
					return nil, false
				}
			}
		case policy.AddressGroup:
			for _, m := range o.Members {
				p, ok := objectPrefixes(pol, m, depth+1)
				if !ok {
					return nil, false
				}
				out = append(out, p...)
			}
		default:
			return nil, false
		}
		return out, true
	}
	return nil, false
}

// DNSCategoryPlan decides which deny rules the resolver enforces, for which clients and
// categories (ADR-0094 §1).
func DNSCategoryPlan(cfg *appconfig.Config, n *NetInfo) []DNSCategoryRule {
	if cfg == nil || cfg.Policy == nil || cfg.Network.DNS.Resolver == nil {
		return nil
	}
	pol := cfg.Policy
	served := resolverNetworks(cfg, n)
	if len(served) == 0 {
		return nil
	}
	zoneNets := map[string][]netip.Prefix{}
	for _, z := range pol.Zones {
		for _, i := range z.Interfaces {
			zoneNets[z.Name] = append(zoneNets[z.Name], ifaceNetworks(cfg, n, i)...)
		}
	}
	objects := map[string]policy.AppObject{}
	for _, a := range pol.AppObjects {
		objects[a.Name] = a
	}
	// An earlier allow rule: its clients (a superset when its sources are not expressible), its
	// destination zones, and the categories it may let through (nil: every site).
	type allow struct {
		clients []netip.Prefix
		to      []string
		cats    []string
	}
	var allows []allow
	var out []DNSCategoryRule
	for _, r := range pol.Rules {
		if !r.Enabled {
			continue
		}
		if r.Action == policy.ActionAllow {
			clients, ok := ruleClients(pol, zoneNets, served, r)
			if !ok {
				clients, _ = ruleClients(pol, zoneNets, served, policy.Rule{From: r.From})
			}
			a := allow{clients: clients, to: r.To}
			switch {
			case len(r.Apps) == 0:
				// Every site.
			case anyDPI(objects, r.Apps):
				// A flow to a site of any category may be classified as a DPI application or
				// category: such an allow can let every category through.
			default:
				a.cats = []string{}
				for _, name := range r.Apps {
					a.cats = append(a.cats, objects[name].WebCategories...)
				}
			}
			allows = append(allows, a)
			continue
		}
		// A deny or reject the resolver can enforce: web categories, and nothing that depends
		// on the user, the time, the service or the destination.
		if len(r.Apps) == 0 || len(r.Users) > 0 || r.Schedule != "" || len(r.Services) > 0 || len(r.Dst) > 0 {
			continue
		}
		var cats []string
		for _, name := range r.Apps {
			cats = append(cats, objects[name].WebCategories...)
		}
		slices.Sort(cats)
		cats = slices.Compact(cats)
		if len(cats) == 0 {
			continue
		}
		clients, ok := ruleClients(pol, zoneNets, served, r)
		if !ok || len(clients) == 0 {
			continue
		}
		// Shadowing: drop a category an earlier allow may let through for these clients.
		cats = slices.DeleteFunc(cats, func(c string) bool {
			for _, a := range allows {
				if !zonesOverlap(a.to, r.To) || !prefixesOverlap(a.clients, clients) {
					continue
				}
				if a.cats == nil || slices.Contains(a.cats, c) {
					return true
				}
			}
			return false
		})
		if len(cats) == 0 {
			continue
		}
		out = append(out, DNSCategoryRule{Tag: fmt.Sprintf("gc_r%d", len(out)+1), Clients: clients, Categories: cats})
	}
	return out
}

func anyDPI(objects map[string]policy.AppObject, names []string) bool {
	for _, n := range names {
		if o := objects[n]; len(o.Apps) > 0 || len(o.Categories) > 0 {
			return true
		}
	}
	return false
}

func zonesOverlap(a, b []string) bool {
	if slices.Contains(a, "any") || slices.Contains(b, "any") {
		return true
	}
	for _, z := range a {
		if slices.Contains(b, z) {
			return true
		}
	}
	return false
}

func prefixesOverlap(a, b []netip.Prefix) bool {
	for _, x := range a {
		for _, y := range b {
			if x.Overlaps(y) {
				return true
			}
		}
	}
	return false
}

// intersectPrefixes returns the networks both lists cover: of each overlapping pair, the
// narrower one.
func intersectPrefixes(a, b []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, x := range a {
		for _, y := range b {
			switch {
			case !x.Overlaps(y):
			case x.Bits() >= y.Bits():
				out = append(out, x)
			default:
				out = append(out, y)
			}
		}
	}
	return compactPrefixes(out)
}

// compactPrefixes sorts and removes duplicates and networks inside another of the list.
func compactPrefixes(in []netip.Prefix) []netip.Prefix {
	ps := slices.Clone(in)
	slices.SortFunc(ps, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	var out []netip.Prefix
	for _, p := range ps {
		inside := false
		for _, q := range out {
			if q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
				inside = true
				break
			}
		}
		if !inside {
			out = append(out, p)
		}
	}
	return out
}
