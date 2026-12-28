package vpprender

import (
	"fmt"
	"maps"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

// Bandwidth limits and DSCP marking (ADR-0057). gdpi gives each flow the QoS class of the rule
// it matched: from the entry of the interface ACL on the first packet (a "point"), and from
// the entry of the deciding app segment once an app walk decides it. So every interface and
// segment ACL whose entries have a class gets a class map.

// QoSNone marks an ACL entry without a QoS class; NoDSCP a class that does not mark.
const (
	QoSNone uint16 = 0xffff
	NoDSCP  uint8  = 0xff
)

// MaxQoSClasses is gdpi's limit (GDPI_QOS_MAX_CLASSES).
const MaxQoSClasses = 1024

// QoS scopes, as gdpi numbers them.
const (
	QoSPerRule uint8 = iota
	QoSPerUser
	QoSPerClient
)

// QoSClass is one set of limits and marking: a bandwidth profile (for a per-rule profile, of
// one rule) with a DSCP value. Up is the direction from the flow's initiator.
type QoSClass struct {
	Name     string
	Per      uint8
	DSCP     uint8
	UpKbps   uint32
	DownKbps uint32
	// Priority is the shaper tin of the class's packets (ADR-0059), NoPriority: none.
	Priority uint8
	// Capture is the capture profile of the class's flows (ADR-0060), NoCapture: none.
	Capture uint8
}

// QoS is gdpi's QoS state.
type QoS struct {
	Classes map[uint16]QoSClass
	// ACLs maps an ACL tag (interface or app segment ACL) to the class of each entry.
	ACLs map[string][]uint16
	// Points are the interface ACLs new flows are matched against, per DPI interface and
	// direction.
	Points map[AppPolicyKey]string
	// Users maps a logged-in IPv4 address to its user's index, for per-user classes.
	Users map[netip.Addr]uint32
	// Rules lists the policy rules of each class (compile output for the API, not read back).
	Rules map[uint16][]string
	// Queues is gdpi's queue table (ADR-0066 §1, ADR-0170 §2): an IPv4 or IPv6 prefix, or a
	// device's MAC address → the class of its queue and the entry's rank.
	Queues map[QueueKey]QueueEntry
	// QueueClass maps a queue's name to its class (compile output for the API, not read back).
	QueueClass map[string]uint16
}

// QueueKey is a key of gdpi's queue table: a prefix, or a device's MAC address (Prefix not
// valid).
type QueueKey struct {
	Prefix netip.Prefix
	MAC    [6]byte
}

// IsMAC reports whether the key is a MAC address.
func (k QueueKey) IsMAC() bool { return !k.Prefix.IsValid() }

func (k QueueKey) String() string {
	if k.IsMAC() {
		return net.HardwareAddr(k.MAC[:]).String()
	}
	return k.Prefix.String()
}

// prefixKey and macKey make queue table keys.
func prefixKey(p netip.Prefix) QueueKey { return QueueKey{Prefix: p} }
func macKey(m [6]byte) QueueKey         { return QueueKey{MAC: m} }

// QueueEntry is what a queue table key gets: its queue's class, and its rank. A flow's queue is
// the entry of the higher rank between its MAC's entry and its address's longest prefix
// (gdpi, ADR-0170 §2), the MAC's at equal rank.
type QueueEntry struct {
	Class uint16
	Rank  uint8
}

// The ranks of ADR-0072's precedence: a logged-in user over a device over an address.
const (
	QueueRankAddress uint8 = 1
	QueueRankDevice  uint8 = 2
	QueueRankUser    uint8 = 3
)

func newQoS() QoS {
	return QoS{Classes: map[uint16]QoSClass{}, ACLs: map[string][]uint16{}, Points: map[AppPolicyKey]string{},
		Users: map[netip.Addr]uint32{}, Rules: map[uint16][]string{}, Queues: map[QueueKey]QueueEntry{}, QueueClass: map[string]uint16{}}
}

func (q QoS) clone() QoS {
	c := QoS{Classes: maps.Clone(q.Classes), ACLs: make(map[string][]uint16, len(q.ACLs)), Points: maps.Clone(q.Points),
		Users: maps.Clone(q.Users), Rules: make(map[uint16][]string, len(q.Rules)), Queues: maps.Clone(q.Queues), QueueClass: maps.Clone(q.QueueClass)}
	for k, v := range q.ACLs {
		c.ACLs[k] = slices.Clone(v)
	}
	for k, v := range q.Rules {
		c.Rules[k] = slices.Clone(v)
	}
	if c.Classes == nil {
		c.Classes = map[uint16]QoSClass{}
	}
	if c.Points == nil {
		c.Points = map[AppPolicyKey]string{}
	}
	if c.Users == nil {
		c.Users = map[netip.Addr]uint32{}
	}
	if c.Queues == nil {
		c.Queues = map[QueueKey]QueueEntry{}
	}
	if c.QueueClass == nil {
		c.QueueClass = map[string]uint16{}
	}
	return c
}

func (q QoS) used() bool { return len(q.Classes) > 0 }

// qosOf returns the class a rule asks for and the key that identifies it: a per-rule profile
// is one budget per rule, so its key includes the rule; per-user and per-client profiles are
// shared by the rules that use them (a user has one budget per profile).
func qosOf(r policy.Rule, profiles map[string]policy.BandwidthProfile, captures map[string]uint8) (string, QoSClass, bool) {
	c := QoSClass{Per: QoSPerRule, DSCP: NoDSCP, Priority: NoPriority, Capture: NoCapture}
	key := ""
	switch {
	case r.BandwidthProfile != "":
		p, ok := profiles[r.BandwidthProfile]
		if !ok {
			return "", c, false
		}
		c.Name, c.UpKbps, c.DownKbps = p.Name, p.UploadKbps, p.DownloadKbps
		switch p.Per {
		case policy.BandwidthPerUser:
			c.Per = QoSPerUser
		case policy.BandwidthPerClient:
			c.Per = QoSPerClient
		}
		key = "profile:" + p.Name
		if c.Per == QoSPerRule {
			key += "@" + r.ID
		}
	case r.RateLimitKbps > 0:
		c.Name = fmt.Sprintf("%d kbit/s", r.RateLimitKbps)
		c.UpKbps, c.DownKbps = r.RateLimitKbps, r.RateLimitKbps
		key = fmt.Sprintf("rate:%d@%s", r.RateLimitKbps, r.ID)
	}
	if r.DSCP != nil {
		c.DSCP = *r.DSCP
		key += fmt.Sprintf("/dscp:%d", *r.DSCP)
		if c.Name == "" {
			c.Name = fmt.Sprintf("DSCP %d", *r.DSCP)
		}
	}
	if r.Priority != "" {
		c.Priority = priorityTin(r.Priority)
		key += "/priority:" + string(r.Priority)
		if c.Name == "" {
			c.Name = "priority " + string(r.Priority)
		}
	}
	if i, ok := captures[r.CaptureProfile]; ok && r.CaptureProfile != "" {
		c.Capture = i
		key += "/capture:" + r.CaptureProfile
		if c.Name == "" {
			c.Name = "capture " + r.CaptureProfile
		}
	}
	if len(c.Name) > 63 { // gdpi keeps 63 bytes (string[64]); names are ASCII
		c.Name = c.Name[:63]
	}
	return key, c, key != ""
}

// compileQoS fills st.QoS from the allow rules with a bandwidth limit or DSCP (ADR-0057). It
// runs after the firewall (ACLs, ACLOrigins, SegmentOrigins) and compileDPI. logins maps
// logged-in addresses to user names (ADR-0050), for per-user profiles.
func compileQoS(cfg *appconfig.Config, st *State, logins map[netip.Addr]string, subscribers []PPPoEServerSession) appconfig.Problems {
	st.QoS = newQoS()
	st.QueueTargets = append(st.QueueTargets, pppoeProfileQueues(cfg, subscribers)...)
	if cfg.Policy == nil && len(st.QueueTargets) == 0 {
		return nil
	}
	pol := cfg.Policy
	if pol == nil {
		pol = &policy.Policy{}
	}
	profiles := map[string]policy.BandwidthProfile{}
	for _, p := range pol.BandwidthProfiles {
		profiles[p.Name] = p
	}
	captures := CaptureProfileIndex(cfg)
	byKey := map[string]QoSClass{}
	ruleKey := map[string]string{}
	var probs appconfig.Problems
	var limited []int
	for k, r := range pol.Rules {
		if !r.Enabled || r.Action != policy.ActionAllow {
			continue
		}
		key, c, ok := qosOf(r, profiles, captures)
		if !ok {
			continue
		}
		byKey[key], ruleKey[r.ID] = c, key
		limited = append(limited, k)
	}
	if len(byKey) == 0 && len(st.QueueTargets) == 0 {
		return nil
	}
	if len(st.DPI) == 0 {
		for _, k := range limited {
			probs = append(probs, warning(fmt.Sprintf("/policy/rules/%d", k), "dataplane.not_enforced",
				"rule %q: bandwidth limits, DSCP marking, priority and capture need DPI (security.dpi), which is off: they have no effect", cfg.Policy.Rules[k].Name))
		}
		if len(st.QueueTargets) > 0 {
			probs = append(probs, warning("/policy/queues", "dataplane.not_enforced",
				"queues need DPI (security.dpi), which is off: they have no effect"))
		}
		return probs
	}
	keys := sortedKeys(byKey)
	if len(keys)+len(st.QueueTargets) > MaxQoSClasses {
		return append(probs, problem("/policy/rules", "dataplane.too_many_qos_classes",
			"%d combinations of bandwidth profile and DSCP and %d queues; the data plane supports %d classes", len(keys), len(st.QueueTargets), MaxQoSClasses))
	}
	index := map[string]uint16{}
	for i, k := range keys {
		index[k] = uint16(i)
		st.QoS.Classes[uint16(i)] = byKey[k]
	}
	// Queues take the classes after the rules' (ADR-0066 §1), in policy order.
	if len(st.QueueTargets) > 0 {
		queues := map[string]policy.Queue{}
		for _, q := range pol.Queues {
			queues[q.Name] = q
		}
		table, qprobs := queueTable(cfg, st.QueueTargets)
		probs = append(probs, qprobs...)
		if qprobs.HasErrors() {
			return probs
		}
		for k, t := range st.QueueTargets {
			i := uint16(len(keys) + k)
			if t.Class != nil {
				st.QoS.Classes[i] = *t.Class
			} else {
				st.QoS.Classes[i] = queueClass(queues[t.Name])
			}
			st.QoS.QueueClass[t.Name] = i
		}
		for p, e := range table {
			st.QoS.Queues[p] = QueueEntry{Class: uint16(len(keys)) + e.Class, Rank: e.Rank}
		}
	}
	classOf := map[string]uint16{}
	for _, k := range limited {
		r := cfg.Policy.Rules[k]
		i := index[ruleKey[r.ID]]
		classOf[r.ID] = i
		st.QoS.Rules[i] = append(st.QoS.Rules[i], r.ID)
	}
	// A rule with applications is pending in the interface ACLs: its entries take every flow
	// that might be the application until gdpi decides. Their class would go to all of those
	// flows (another flow's first packets charged to the application's budget, or marked as
	// it), so they carry none; the app walk gives the deciding rule's class (its app segment,
	// or the plain segment of the rules after it). Found by TestLiveQoSApp.
	pending := map[string]bool{}
	for _, r := range cfg.Policy.Rules {
		if r.Enabled && len(r.Apps) > 0 {
			pending[r.ID] = true
		}
	}
	mapACL := func(tag string, origins []string, point, force bool) bool {
		classes := make([]uint16, len(st.ACLs[tag]))
		any := false
		for e := range classes {
			classes[e] = QoSNone
			if e < len(origins) && (!point || !pending[origins[e]]) {
				if i, ok := classOf[origins[e]]; ok && st.ACLs[tag][e].Action != ACLDeny {
					classes[e], any = i, true
				}
			}
		}
		if any || force {
			st.QoS.ACLs[tag] = classes
		}
		return any || force
	}
	for _, tag := range sortedKeys(st.SegmentOrigins) {
		mapACL(tag, st.SegmentOrigins[tag], false, false)
	}
	// gdpi applies QoS on an interface only through its point, so an interface whose app
	// segments carry classes gets one even when none of its own entries does (an app rule's
	// pending entries are classless).
	for _, n := range sortedKeys(st.DPI) {
		i := st.Interfaces[n]
		for _, out := range []bool{false, true} {
			tag := i.InACL
			if out {
				tag = i.OutACL
			}
			key := AppPolicyKey{Interface: n, Output: out}
			segs := slices.ContainsFunc(st.AppPolicy[key], func(s AppSegment) bool {
				_, ok := st.QoS.ACLs[s.ACL]
				return ok
			})
			if tag != "" && mapACL(tag, st.ACLOrigins[tag], true, segs) {
				st.QoS.Points[key] = tag
			}
		}
	}
	// Per-user budgets follow the logins: users numbered by name.
	perUser := false
	for _, c := range st.QoS.Classes {
		perUser = perUser || c.Per == QoSPerUser
	}
	if perUser {
		names := map[string]bool{}
		for a, u := range logins {
			if a.Is4() && u != "" {
				names[strings.ToLower(u)] = true
			}
		}
		number := map[string]uint32{}
		for k, n := range sortedKeys(names) {
			number[n] = uint32(k)
		}
		for a, u := range logins {
			if a.Is4() && u != "" {
				st.QoS.Users[a] = number[strings.ToLower(u)]
			}
		}
	}
	probs = append(probs, qosIPv6Warnings(cfg, st, limited, byKey, ruleKey)...)
	return probs
}

// qosIPv6Warnings says, per rule with a per-user limit, that its IPv6 connections are limited
// per address when its zones have IPv6 addresses: the logins that map addresses to users are
// IPv4 (ADR-0098 §2). Limits, marking and priority otherwise apply to both families.
func qosIPv6Warnings(cfg *appconfig.Config, st *State, limited []int, byKey map[string]QoSClass, ruleKey map[string]string) appconfig.Problems {
	limited = slices.DeleteFunc(slices.Clone(limited), func(k int) bool {
		return byKey[ruleKey[cfg.Policy.Rules[k].ID]].Per != QoSPerUser
	})
	if len(limited) == 0 {
		return nil
	}
	zoneOf := map[string]string{}
	for _, z := range cfg.Policy.Zones {
		for _, n := range z.Interfaces {
			zoneOf[n] = z.Name
		}
	}
	v6 := map[string]bool{}
	for n, i := range st.Interfaces {
		for _, a := range i.Addresses {
			if a.Addr().Is6() && !a.Addr().IsLinkLocalUnicast() {
				v6[zoneOf[n]] = true
			}
		}
	}
	var probs appconfig.Problems
	for _, k := range limited {
		r := cfg.Policy.Rules[k]
		for _, z := range append(slices.Clone(r.From), r.To...) {
			if v6[z] || (z == policy.AnyZone && len(v6) > 0) {
				probs = append(probs, warning(fmt.Sprintf("/policy/rules/%d", k), "dataplane.qos_ipv4_only",
					"rule %q: a per-user limit shares a user's IPv4 connections; their IPv6 connections are limited per address", r.Name))
				break
			}
		}
	}
	return probs
}

// lowerQoS drops QoS when VPP's gdpi cannot do it: no gdpi, or a gdpi without the QoS messages.
// Enforcement of the policy is unchanged; only limits and marking are missing.
func lowerQoS(want *State, noQoS bool) bool {
	if !noQoS || !want.QoS.used() {
		return false
	}
	want.QoS = newQoS()
	return true
}

// lowerQueues drops the queues when VPP's gdpi predates them (ADR-0066 §1): their classes and
// table. Rules' limits are unchanged.
func lowerQueues(want *State, noQueues bool) bool {
	if !noQueues || len(want.QoS.QueueClass) == 0 {
		return false
	}
	for _, i := range want.QoS.QueueClass {
		delete(want.QoS.Classes, i)
	}
	want.QoS.Queues, want.QoS.QueueClass = map[QueueKey]QueueEntry{}, map[string]uint16{}
	return true
}

func sortedQoSClasses(m map[uint16]QoSClass) []uint16 {
	out := make([]uint16, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// QoSRule names a policy rule of a QoS class.
type QoSRule struct {
	ID   string
	Name string
}

// QoSClasses returns the QoS classes of the last applied configuration and the rules that use
// each, in policy order.
func (r *Renderer) QoSClasses() (map[uint16]QoSClass, map[uint16][]QoSRule) {
	a := r.origins.Load()
	if a == nil {
		return nil, nil
	}
	rules := make(map[uint16][]QoSRule, len(a.qosRules))
	for i, ids := range a.qosRules {
		for _, id := range ids {
			rules[i] = append(rules[i], QoSRule{ID: id, Name: a.names[id]})
		}
	}
	return a.qos, rules
}
