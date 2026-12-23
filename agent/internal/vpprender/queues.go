package vpprender

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Queues (ADR-0066 §1): bandwidth limits per client, network or user, whatever rule lets a
// connection through. Each enabled queue is a gdpi QoS class; gdpi finds a new flow's queue by
// longest-prefix match on the address that opened it, in a table of IPv4 prefixes the agent
// expands from the queues' targets:
//
//   - "any" with zones: the zones' address sets (connected subnets and routes, ADR-0027 §2);
//   - address objects: their prefixes (ranges split into prefixes);
//   - users and groups: the addresses they are logged in at, as host prefixes (ADR-0050).
//
//   - devices (MAC address objects, FW-13, ADR-0072): the addresses they hold now, as host
//     prefixes.
//
// The most specific prefix wins, so a single client's queue overrides its network's. Two
// queues that name the same prefix are refused: neither would be more specific. A device's
// address overrides an address object's host prefix for the same address, and a logged-in
// user's address overrides both (the user is the most specific identity); between two device
// queues, or two user queues, the earlier queue in the list wins. Device and user addresses
// change while the appliance runs, so they never make a commit fail.

// MaxQueueEntries is gdpi's queue table size (GDPI_QUEUE_MAX_ENTRIES).
const MaxQueueEntries = 65536

// QueueTarget is a queue's expansion, compile output for compileQoS and the API.
type QueueTarget struct {
	Name string
	// Static are the prefixes of its address targets; Users the host prefixes of its users'
	// logins. IPv4 only (gdpi is IPv4 only, ADR-0057 §6).
	Static  []netip.Prefix
	Devices []netip.Prefix
	Users   []netip.Prefix
	// Class, when set, is the queue's class (a PPPoE server profile's rates, ADR-0092 §6);
	// otherwise it is the policy queue Name's.
	Class *QoSClass
}

// pppoeProfileQueues are the PPPoE server profiles with rates, as queues over their pools: each
// subscriber address gets the profile's rates (per client). A policy queue on a narrower prefix
// (a subscriber's address) wins, by longest prefix. A subscriber moved to another profile
// (over quota, ADR-0093 §3) is a user entry of that profile's queue, which overrides the pool;
// so a profile users move to has a queue even without rates (then unlimited).
func pppoeProfileQueues(cfg *appconfig.Config, subscribers []PPPoEServerSession) []QueueTarget {
	s := cfg.Network.PPPoEServer
	if s == nil || s.Disabled {
		return nil
	}
	target := map[string]bool{}
	for _, p := range s.Profiles {
		if p.OverQuotaProfile != "" {
			target[p.OverQuotaProfile] = true
		}
	}
	var out []QueueTarget
	for _, p := range s.Profiles {
		pool, err := netip.ParsePrefix(p.Pool)
		if err != nil || (p.DownloadKbps == 0 && p.UploadKbps == 0 && !target[p.Name]) {
			continue
		}
		var moved []netip.Prefix
		for _, x := range subscribers {
			if x.Profile == p.Name && x.Address.Is4() && !pool.Contains(x.Address) {
				moved = append(moved, netip.PrefixFrom(x.Address, 32))
			}
		}
		c := QoSClass{Name: "pppoe " + p.Name, Per: QoSPerClient, DSCP: NoDSCP, Priority: NoPriority, Capture: NoCapture,
			UpKbps: p.UploadKbps, DownKbps: p.DownloadKbps}
		if len(c.Name) > 63 {
			c.Name = c.Name[:63]
		}
		out = append(out, QueueTarget{Name: "pppoe:" + p.Name, Static: []netip.Prefix{pool.Masked()}, Users: moved, Class: &c})
	}
	return out
}

// compileQueues expands the enabled queues' targets into st.QueueTargets (in policy order).
func (c *fwCompiler) compileQueues() {
	c.st.QueueTargets = nil
	for k, q := range c.pol.Queues {
		if !q.Enabled {
			continue
		}
		path := fmt.Sprintf("/policy/queues/%d", k)
		t := QueueTarget{Name: q.Name}
		var v6 bool
		add := func(dst *[]netip.Prefix, ps []netip.Prefix) {
			for _, p := range ps {
				if p.Addr().Is4() {
					*dst = append(*dst, p.Masked())
				} else {
					v6 = true
				}
			}
		}
		if slices.Contains(q.Addresses, policy.AnyClient) {
			for _, z := range q.Zones {
				var zone []netip.Prefix
				for _, table := range slices.Sorted(maps.Keys(c.sets)) {
					zone = append(zone, c.zoneSet(table, z)...)
				}
				if c.internet[z] {
					c.probs = append(c.probs, warning(path, "dataplane.queue_internet",
						"queue %q: zone %s holds the default route, so the queue covers every Internet host that opens a connection into it", q.Name, z))
				}
				if len(zone) == 0 {
					c.probs = append(c.probs, warning(path, "dataplane.queue_empty_zone",
						"queue %q: zone %s has no addresses yet (no interface address or route); the queue covers none of its clients", q.Name, z))
				}
				add(&t.Static, zone)
			}
		} else if len(q.Addresses) > 0 {
			add(&t.Static, c.resolve(q.Addresses, true))
			add(&t.Devices, c.devicePrefixes(q.Addresses))
		}
		if len(q.Users) > 0 {
			if !c.identity {
				c.probs = append(c.probs, warning(path, "dataplane.queue_no_identity",
					"queue %q targets users, but no identity source is configured (identity.radius_accounting): it covers no user", q.Name))
			}
			add(&t.Users, c.userPrefixes(q.Users))
		}
		t.Static, t.Devices, t.Users = normalise(t.Static), normalise(t.Devices), normalise(t.Users)
		if v6 {
			c.probs = append(c.probs, warning(path, "dataplane.qos_ipv4_only",
				"queue %q: queues limit IPv4 clients; its IPv6 addresses are not limited yet", q.Name))
		}
		c.st.QueueTargets = append(c.st.QueueTargets, t)
	}
}

// queueTable builds gdpi's queue table from the targets: prefix → index into targets.
// Static prefixes named by two queues are an error; devices' host prefixes override static
// ones and users' override both, the first queue winning between devices and between users.
func queueTable(cfg *appconfig.Config, targets []QueueTarget) (map[netip.Prefix]int, appconfig.Problems) {
	table := map[netip.Prefix]int{}
	var probs appconfig.Problems
	pathOf := map[string]string{}
	if cfg.Policy != nil {
		for k, q := range cfg.Policy.Queues {
			pathOf[q.Name] = fmt.Sprintf("/policy/queues/%d", k)
		}
	}
	if s := cfg.Network.PPPoEServer; s != nil {
		for k, p := range s.Profiles {
			pathOf["pppoe:"+p.Name] = fmt.Sprintf("/network/pppoe_server/profiles/%d", k)
		}
	}
	for i, t := range targets {
		for _, p := range t.Static {
			if j, ok := table[p]; ok && j != i {
				probs = append(probs, problem(pathOf[t.Name], "dataplane.queue_overlap",
					"queues %q and %q both cover %s; make one of them more specific", targets[j].Name, t.Name, p))
				continue
			}
			table[p] = i
		}
	}
	for _, dynamic := range []func(QueueTarget) []netip.Prefix{
		func(t QueueTarget) []netip.Prefix { return t.Devices },
		func(t QueueTarget) []netip.Prefix { return t.Users },
	} {
		taken := map[netip.Prefix]bool{}
		for i, t := range targets {
			for _, p := range dynamic(t) {
				if taken[p] {
					continue
				}
				table[p], taken[p] = i, true
			}
		}
	}
	if len(table) > MaxQueueEntries {
		probs = append(probs, problem("/policy/queues", "dataplane.too_many_queue_entries",
			"the queues expand to %d prefixes; the data plane supports %d", len(table), MaxQueueEntries))
	}
	return table, probs
}

// queueClass is a queue's QoS class.
func queueClass(q policy.Queue) QoSClass {
	c := QoSClass{Name: "queue " + q.Name, Per: QoSPerClient, DSCP: NoDSCP, Priority: NoPriority, Capture: NoCapture,
		UpKbps: q.UploadKbps, DownKbps: q.DownloadKbps}
	switch q.Per {
	case policy.QueuePerUser:
		c.Per = QoSPerUser
	case policy.QueueShared:
		c.Per = QoSPerRule
	}
	if len(c.Name) > 63 { // gdpi keeps 63 bytes
		c.Name = c.Name[:63]
	}
	return c
}

// QueueOf returns the queue a connection opened from a gets, as last applied: what gdpi looks
// up (longest prefix). "" when no queue covers it.
func (r *Renderer) QueueOf(a netip.Addr) string {
	ap := r.origins.Load()
	if ap == nil || len(ap.queues) == 0 || !a.Unmap().Is4() {
		return ""
	}
	a = a.Unmap()
	for _, l := range ap.queueLens {
		p, _ := a.Prefix(l)
		if c, ok := ap.queues[p]; ok {
			return ap.queueNames[c]
		}
	}
	return ""
}

// QueueClasses returns each queue class's queue name, as last applied.
func (r *Renderer) QueueClasses() map[uint16]string {
	ap := r.origins.Load()
	if ap == nil {
		return nil
	}
	return ap.queueNames
}
