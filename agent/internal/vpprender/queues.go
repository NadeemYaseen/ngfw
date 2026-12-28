package vpprender

import (
	"bytes"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Queues (ADR-0066 §1): bandwidth limits per client, network or user, whatever rule lets a
// connection through. Each enabled queue is a gdpi QoS class; gdpi finds a new flow's queue by
// longest-prefix match on the address that opened it, and by the MAC address of an on-link
// initiator (ADR-0170), in a table of IPv4 and IPv6 prefixes and MAC addresses the agent expands
// from the queues' targets:
//
//   - "any" with zones: the zones' address sets (connected subnets and routes, ADR-0027 §2);
//   - address objects: their prefixes (ranges split into prefixes);
//   - users and groups: the addresses they are logged in at, as host prefixes (ADR-0050).
//
//   - devices (MAC address objects, FW-13, ADR-0072): their MAC addresses, and the addresses
//     they hold now as host prefixes (for connections gdpi sees without the MAC).
//
// The most specific prefix wins, so a single client's queue overrides its network's. Two
// queues that name the same prefix are refused: neither would be more specific. A device's
// address overrides an address object's host prefix for the same address, and a logged-in
// user's address overrides both (the user is the most specific identity); between two device
// queues, or two user queues, the earlier queue in the list wins. Device and user addresses
// change while the appliance runs, so they never make a commit fail. The entries carry that
// precedence as a rank, so gdpi chooses the same way between a device's MAC entry and the
// prefix its address matches (ADR-0170 §2).

// MaxQueueEntries is gdpi's queue table size (GDPI_QUEUE_MAX_ENTRIES).
const MaxQueueEntries = 65536

// QueueTarget is a queue's expansion, compile output for compileQoS and the API.
type QueueTarget struct {
	Name string
	// Static are the prefixes of its address targets; Devices the host prefixes of its devices'
	// current addresses, and MACs their MAC addresses; Users the host prefixes of its users'
	// logins.
	Static  []netip.Prefix
	Devices []netip.Prefix
	MACs    [][6]byte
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
		add := func(dst *[]netip.Prefix, ps []netip.Prefix) {
			for _, p := range ps {
				*dst = append(*dst, p.Masked())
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
			t.MACs = c.deviceMACs(q.Addresses)
		}
		if len(q.Users) > 0 {
			if !c.identity {
				c.probs = append(c.probs, warning(path, "dataplane.queue_no_identity",
					"queue %q targets users, but no identity source is configured (identity.radius_accounting): it covers no user", q.Name))
			}
			add(&t.Users, c.userPrefixes(q.Users))
		}
		t.Static, t.Devices, t.Users = normalise(t.Static), normalise(t.Devices), normalise(t.Users)
		c.st.QueueTargets = append(c.st.QueueTargets, t)
	}
}

// queueTable builds gdpi's queue table from the targets: key → index into targets (as Class)
// and rank. Static prefixes named by two queues are an error; devices' host prefixes override
// static ones and users' override both, the first queue winning between devices and between
// users, and between devices for a MAC address.
func queueTable(cfg *appconfig.Config, targets []QueueTarget) (map[QueueKey]QueueEntry, appconfig.Problems) {
	table := map[QueueKey]QueueEntry{}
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
			if e, ok := table[prefixKey(p)]; ok && int(e.Class) != i {
				probs = append(probs, problem(pathOf[t.Name], "dataplane.queue_overlap",
					"queues %q and %q both cover %s; make one of them more specific", targets[e.Class].Name, t.Name, p))
				continue
			}
			table[prefixKey(p)] = QueueEntry{Class: uint16(i), Rank: QueueRankAddress}
		}
	}
	for _, dynamic := range []struct {
		prefixes func(QueueTarget) []netip.Prefix
		rank     uint8
	}{
		{func(t QueueTarget) []netip.Prefix { return t.Devices }, QueueRankDevice},
		{func(t QueueTarget) []netip.Prefix { return t.Users }, QueueRankUser},
	} {
		taken := map[netip.Prefix]bool{}
		for i, t := range targets {
			for _, p := range dynamic.prefixes(t) {
				if taken[p] {
					continue
				}
				table[prefixKey(p)], taken[p] = QueueEntry{Class: uint16(i), Rank: dynamic.rank}, true
			}
		}
	}
	for i, t := range targets {
		for _, m := range t.MACs {
			if _, ok := table[macKey(m)]; !ok {
				table[macKey(m)] = QueueEntry{Class: uint16(i), Rank: QueueRankDevice}
			}
		}
	}
	if len(table) > MaxQueueEntries {
		probs = append(probs, problem("/policy/queues", "dataplane.too_many_queue_entries",
			"the queues expand to %d prefixes and devices; the data plane supports %d", len(table), MaxQueueEntries))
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
// up (the longest prefix, or the on-link device mac's entry by rank, ADR-0170 §2). mac is nil
// when gdpi did not see the client on-link. "" when no queue covers it.
func (r *Renderer) QueueOf(a netip.Addr, mac net.HardwareAddr) string {
	ap := r.origins.Load()
	if ap == nil || len(ap.queues) == 0 {
		return ""
	}
	e, ok := lookupQueue(ap.queues, ap.queueLens4, ap.queueLens6, a, mac)
	if !ok {
		return ""
	}
	return ap.queueNames[e.Class]
}

// lookupQueue looks a client up in a queue table as gdpi does.
func lookupQueue(table map[QueueKey]QueueEntry, lens4, lens6 []int, a netip.Addr, mac net.HardwareAddr) (QueueEntry, bool) {
	a = a.Unmap()
	lens := lens4
	if a.Is6() {
		lens = lens6
	}
	var found QueueEntry
	ok := false
	for _, l := range lens {
		p, _ := a.Prefix(l)
		if e, hit := table[prefixKey(p)]; hit {
			found, ok = e, true
			break
		}
	}
	if len(mac) == 6 {
		if e, hit := table[macKey([6]byte(mac))]; hit && (!ok || e.Rank >= found.Rank) {
			found, ok = e, true
		}
	}
	return found, ok
}

// queueLens returns the prefix lengths of a queue table's IPv4 and IPv6 keys, longest first.
func queueLens(table map[QueueKey]QueueEntry) (lens4, lens6 []int) {
	var used4 [33]bool
	var used6 [129]bool
	for k := range table {
		switch {
		case k.IsMAC():
		case k.Prefix.Addr().Is4():
			used4[k.Prefix.Bits()] = true
		default:
			used6[k.Prefix.Bits()] = true
		}
	}
	for l := 128; l >= 0; l-- {
		if l <= 32 && used4[l] {
			lens4 = append(lens4, l)
		}
		if used6[l] {
			lens6 = append(lens6, l)
		}
	}
	return lens4, lens6
}

// compareQueueKeys orders queue table keys: prefixes, then MAC addresses.
func compareQueueKeys(a, b QueueKey) int {
	if a.IsMAC() != b.IsMAC() {
		if a.IsMAC() {
			return 1
		}
		return -1
	}
	if a.IsMAC() {
		return bytes.Compare(a.MAC[:], b.MAC[:])
	}
	return a.Prefix.Compare(b.Prefix)
}

// QueueClasses returns each queue class's queue name, as last applied.
func (r *Renderer) QueueClasses() map[uint16]string {
	ap := r.origins.Load()
	if ap == nil {
		return nil
	}
	return ap.queueNames
}
