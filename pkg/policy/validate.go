package policy

import (
	"bytes"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// ValidationError collects every problem found in a Policy.
type ValidationError struct {
	Problems []string
}

func (e *ValidationError) Error() string {
	return fmt.Sprintf("policy invalid: %d problem(s):\n  - %s", len(e.Problems), strings.Join(e.Problems, "\n  - "))
}

// Unwrap exposes each problem as a separate error for errors.Is/As users.
func (e *ValidationError) Unwrap() []error {
	out := make([]error, len(e.Problems))
	for i, p := range e.Problems {
		out[i] = errors.New(p)
	}
	return out
}

var (
	nameRe     = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)
	zoneNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	hhmmRe     = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	countryRe  = regexp.MustCompile(`^[A-Z]{2}$`)
	feedNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)
	// webCategoryRe is a URL category name (ADR-0089), as UT1 names its lists; pkg/urlcat.NameRe.
	webCategoryRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,30}$`)
	fqdnRe        = regexp.MustCompile(`^(\*\.)?([a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$`)
	weekdays      = map[Weekday]bool{"mon": true, "tue": true, "wed": true, "thu": true, "fri": true, "sat": true, "sun": true}
)

type validator struct {
	p        *Policy
	problems []string
	zones    map[string]bool
	addrs    map[string]*AddressObject
	svcs     map[string]*ServiceObject
	apps     map[string]bool
	webCats  map[string]bool
	scheds   map[string]bool
	bw       map[string]bool
}

func (v *validator) errf(format string, args ...any) {
	v.problems = append(v.problems, fmt.Sprintf(format, args...))
}

// Validate checks referential integrity, syntax of all values and semantic
// consistency. It returns nil or a *ValidationError listing every problem.
func Validate(p *Policy) error {
	if p == nil {
		return &ValidationError{Problems: []string{"policy is nil"}}
	}
	v := &validator{
		p:       p,
		zones:   map[string]bool{},
		addrs:   map[string]*AddressObject{},
		svcs:    map[string]*ServiceObject{},
		apps:    map[string]bool{},
		webCats: map[string]bool{},
		scheds:  map[string]bool{},
		bw:      map[string]bool{},
	}
	v.header()
	v.collectZones()
	v.collectAddresses()
	v.collectServices()
	v.collectApps()
	if len(v.webCats) > MaxWebCategories {
		v.errf("app objects name %d web categories; at most %d can be used", len(v.webCats), MaxWebCategories)
	}
	v.collectSchedules()
	v.collectBandwidth()
	v.checkAddressGroups()
	v.checkServiceGroups()
	v.checkRules()
	v.checkNATRules()
	v.checkWANRules()
	v.checkQueues()
	v.checkDefaults()
	if len(v.problems) == 0 {
		return nil
	}
	return &ValidationError{Problems: v.problems}
}

func (v *validator) header() {
	if v.p.SchemaVersion != SchemaVersion {
		v.errf("schema_version %d is not supported (expected %d)", v.p.SchemaVersion, SchemaVersion)
	}
	if len(v.p.Zones) == 0 {
		v.errf("at least one zone is required")
	}
}

func (v *validator) collectZones() {
	ifaces := map[string]string{}
	for i, z := range v.p.Zones {
		where := fmt.Sprintf("zones[%d]", i)
		if !zoneNameRe.MatchString(z.Name) {
			v.errf("%s: invalid zone name %q", where, z.Name)
		}
		if z.Name == AnyZone {
			v.errf("%s: zone name %q is reserved", where, AnyZone)
		}
		if v.zones[z.Name] {
			v.errf("%s: duplicate zone name %q", where, z.Name)
		}
		v.zones[z.Name] = true
		if p := z.Protection; p != nil && p.AntiSpoofing != "" && p.AntiSpoofing != "strict" && p.AntiSpoofing != "loose" {
			v.errf("zone %q: anti_spoofing must be strict or loose", z.Name)
		}
		if p := z.Protection; p != nil && p.Flood != nil {
			f := p.Flood
			for _, c := range []struct {
				name string
				t    *FloodThreshold
			}{{"syn", f.SYN}, {"udp", f.UDP}, {"icmp", f.ICMP}} {
				if c.t == nil {
					continue
				}
				if c.t.Maximum == 0 || c.t.Maximum > 100_000_000 {
					v.errf("zone %q: flood.%s.maximum must be 1 to 100000000 connections per second", z.Name, c.name)
				}
				if c.t.Activate > c.t.Maximum {
					v.errf("zone %q: flood.%s.activate must not exceed maximum", z.Name, c.name)
				}
				if c.t.Alarm > 100_000_000 {
					v.errf("zone %q: flood.%s.alarm must be at most 100000000", z.Name, c.name)
				}
			}
			if f.MaxSessionsPerSource > 1_000_000 {
				v.errf("zone %q: flood.max_sessions_per_source must be at most 1000000", z.Name)
			}
		}
		if z.IntraZoneAction != "" && !validAction(z.IntraZoneAction) {
			v.errf("zone %q: invalid intra_zone_action %q", z.Name, z.IntraZoneAction)
		}
		for _, ifn := range z.Interfaces {
			if ifn == "" {
				v.errf("zone %q: empty interface name", z.Name)
				continue
			}
			if other, dup := ifaces[ifn]; dup {
				v.errf("zone %q: interface %q already belongs to zone %q", z.Name, ifn, other)
			}
			ifaces[ifn] = z.Name
		}
	}
}

func (v *validator) collectAddresses() {
	for i := range v.p.AddressObjects {
		a := &v.p.AddressObjects[i]
		where := fmt.Sprintf("address_objects[%d]", i)
		if !nameRe.MatchString(a.Name) {
			v.errf("%s: invalid address object name %q", where, a.Name)
		}
		if _, dup := v.addrs[a.Name]; dup {
			v.errf("%s: duplicate address object name %q", where, a.Name)
		}
		v.addrs[a.Name] = a
		switch a.Type {
		case AddressPrefix:
			v.requireValues(a, where)
			for _, s := range a.Values {
				if _, err := netip.ParsePrefix(s); err != nil {
					v.errf("address object %q: invalid prefix %q", a.Name, s)
				}
			}
		case AddressRange:
			v.requireValues(a, where)
			for _, s := range a.Values {
				if err := checkRange(s); err != nil {
					v.errf("address object %q: %v", a.Name, err)
				}
			}
		case AddressFQDN:
			v.requireValues(a, where)
			for _, s := range a.Values {
				if !fqdnRe.MatchString(s) {
					v.errf("address object %q: invalid FQDN %q", a.Name, s)
				}
			}
		case AddressGeo:
			v.requireValues(a, where)
			for _, s := range a.Values {
				if !countryRe.MatchString(s) {
					v.errf("address object %q: invalid ISO 3166-1 alpha-2 country code %q", a.Name, s)
				}
			}
		case AddressMAC:
			v.requireValues(a, where)
			for _, s := range a.Values {
				if hw, err := net.ParseMAC(s); err != nil || len(hw) != 6 || hw[0]&1 == 1 || bytes.Equal(hw, make(net.HardwareAddr, 6)) {
					v.errf("address object %q: %q is not a device's MAC address (six bytes, unicast, for example 3c:22:fb:12:34:56)", a.Name, s)
				}
			}
		case AddressFeed:
			// The feeds themselves are in the appliance configuration (security.feeds), which
			// checks the names (pkg/appconfig).
			v.requireValues(a, where)
			for _, s := range a.Values {
				if !feedNameRe.MatchString(s) {
					v.errf("address object %q: invalid feed name %q", a.Name, s)
				}
			}
		case AddressGroup:
			if len(a.Members) == 0 {
				v.errf("address object %q: group has no members", a.Name)
			}
			if len(a.Values) != 0 {
				v.errf("address object %q: group must not have values", a.Name)
			}
		default:
			v.errf("%s (%q): invalid type %q", where, a.Name, a.Type)
		}
		if a.Type != AddressGroup && len(a.Members) != 0 {
			v.errf("address object %q: members only allowed for type group", a.Name)
		}
	}
}

func (v *validator) requireValues(a *AddressObject, where string) {
	if len(a.Values) == 0 {
		v.errf("%s (%q): type %s requires at least one value", where, a.Name, a.Type)
	}
}

func checkRange(s string) error {
	parts := strings.Split(s, "-")
	if len(parts) != 2 {
		return fmt.Errorf("invalid range %q (expected start-end)", s)
	}
	lo, err1 := netip.ParseAddr(strings.TrimSpace(parts[0]))
	hi, err2 := netip.ParseAddr(strings.TrimSpace(parts[1]))
	if err1 != nil || err2 != nil {
		return fmt.Errorf("invalid range %q: addresses do not parse", s)
	}
	if lo.Is4() != hi.Is4() {
		return fmt.Errorf("invalid range %q: mixed address families", s)
	}
	if hi.Less(lo) {
		return fmt.Errorf("invalid range %q: end is before start", s)
	}
	return nil
}

func (v *validator) collectServices() {
	for i := range v.p.ServiceObjects {
		s := &v.p.ServiceObjects[i]
		where := fmt.Sprintf("service_objects[%d]", i)
		if !nameRe.MatchString(s.Name) {
			v.errf("%s: invalid service object name %q", where, s.Name)
		}
		if _, dup := v.svcs[s.Name]; dup {
			v.errf("%s: duplicate service object name %q", where, s.Name)
		}
		v.svcs[s.Name] = s
		switch s.Protocol {
		case ProtoTCP, ProtoUDP, ProtoSCTP:
			if s.Ports != "" {
				if _, err := ParsePorts(s.Ports); err != nil {
					v.errf("service object %q: ports: %v", s.Name, err)
				}
			}
			if s.SourcePorts != "" {
				if _, err := ParsePorts(s.SourcePorts); err != nil {
					v.errf("service object %q: source_ports: %v", s.Name, err)
				}
			}
			if s.ICMPType != nil || s.ICMPCode != nil {
				v.errf("service object %q: icmp_type/icmp_code not allowed for %s", s.Name, s.Protocol)
			}
		case ProtoICMP, ProtoICMP6:
			if s.Ports != "" || s.SourcePorts != "" {
				v.errf("service object %q: ports not allowed for %s", s.Name, s.Protocol)
			}
			if s.ICMPCode != nil && s.ICMPType == nil {
				v.errf("service object %q: icmp_code requires icmp_type", s.Name)
			}
		case ProtoAny:
			if s.Ports != "" || s.SourcePorts != "" || s.ICMPType != nil || s.ICMPCode != nil {
				v.errf("service object %q: protocol any must not specify ports or icmp fields", s.Name)
			}
		case ProtoGroup:
			if len(s.Members) == 0 {
				v.errf("service object %q: group has no members", s.Name)
			}
			if s.Ports != "" || s.SourcePorts != "" || s.ICMPType != nil || s.ICMPCode != nil {
				v.errf("service object %q: group must not specify ports or icmp fields", s.Name)
			}
		default:
			v.errf("%s (%q): invalid protocol %q", where, s.Name, s.Protocol)
		}
		if s.Protocol != ProtoGroup && len(s.Members) != 0 {
			v.errf("service object %q: members only allowed for protocol group", s.Name)
		}
	}
}

func (v *validator) collectApps() {
	for i, a := range v.p.AppObjects {
		where := fmt.Sprintf("app_objects[%d]", i)
		if !nameRe.MatchString(a.Name) {
			v.errf("%s: invalid app object name %q", where, a.Name)
		}
		if v.apps[a.Name] {
			v.errf("%s: duplicate app object name %q", where, a.Name)
		}
		v.apps[a.Name] = true
		if len(a.Apps) == 0 && len(a.Categories) == 0 && len(a.WebCategories) == 0 {
			v.errf("app object %q: must list at least one app, category or web category", a.Name)
		}
		for _, w := range a.WebCategories {
			if !webCategoryRe.MatchString(w) {
				v.errf("app object %q: invalid web category %q", a.Name, w)
			}
			v.webCats[w] = true
		}
	}
}

func (v *validator) collectBandwidth() {
	for i, b := range v.p.BandwidthProfiles {
		where := fmt.Sprintf("bandwidth_profiles[%d]", i)
		if !nameRe.MatchString(b.Name) {
			v.errf("%s: invalid bandwidth profile name %q", where, b.Name)
		}
		if v.bw[b.Name] {
			v.errf("%s: duplicate bandwidth profile name %q", where, b.Name)
		}
		v.bw[b.Name] = true
		switch b.Per {
		case "", BandwidthPerRule, BandwidthPerUser, BandwidthPerClient:
		default:
			v.errf("bandwidth profile %q: per must be rule, user or client, not %q", b.Name, b.Per)
		}
		if b.DownloadKbps > MaxBandwidthKbps || b.UploadKbps > MaxBandwidthKbps {
			v.errf("bandwidth profile %q: rates are at most %d kbit/s", b.Name, MaxBandwidthKbps)
		}
		if b.DownloadKbps == 0 && b.UploadKbps == 0 {
			v.errf("bandwidth profile %q: set a download or an upload limit", b.Name)
		}
	}
}

func (v *validator) collectSchedules() {
	for i, s := range v.p.Schedules {
		where := fmt.Sprintf("schedules[%d]", i)
		if !nameRe.MatchString(s.Name) {
			v.errf("%s: invalid schedule name %q", where, s.Name)
		}
		if v.scheds[s.Name] {
			v.errf("%s: duplicate schedule name %q", where, s.Name)
		}
		v.scheds[s.Name] = true
		switch {
		case s.Recurring != nil && s.Absolute != nil:
			v.errf("schedule %q: exactly one of recurring or absolute must be set, got both", s.Name)
		case s.Recurring == nil && s.Absolute == nil:
			v.errf("schedule %q: exactly one of recurring or absolute must be set, got none", s.Name)
		case s.Recurring != nil:
			r := s.Recurring
			if len(r.Days) == 0 {
				v.errf("schedule %q: recurring.days is empty", s.Name)
			}
			seen := map[Weekday]bool{}
			for _, d := range r.Days {
				if !weekdays[d] {
					v.errf("schedule %q: invalid weekday %q", s.Name, d)
				}
				if seen[d] {
					v.errf("schedule %q: duplicate weekday %q", s.Name, d)
				}
				seen[d] = true
			}
			if !hhmmRe.MatchString(r.Start) {
				v.errf("schedule %q: recurring.start %q is not HH:MM", s.Name, r.Start)
			}
			if !hhmmRe.MatchString(r.End) {
				v.errf("schedule %q: recurring.end %q is not HH:MM", s.Name, r.End)
			}
			if r.Start == r.End && hhmmRe.MatchString(r.Start) {
				v.errf("schedule %q: recurring.start equals recurring.end (empty window)", s.Name)
			}
		case s.Absolute != nil:
			a := s.Absolute
			st, err1 := time.Parse(time.RFC3339, a.Start)
			en, err2 := time.Parse(time.RFC3339, a.End)
			if err1 != nil {
				v.errf("schedule %q: absolute.start %q is not RFC 3339", s.Name, a.Start)
			}
			if err2 != nil {
				v.errf("schedule %q: absolute.end %q is not RFC 3339", s.Name, a.End)
			}
			if err1 == nil && err2 == nil && !en.After(st) {
				v.errf("schedule %q: absolute.end must be after absolute.start", s.Name)
			}
		}
	}
}

// checkAddressGroups verifies member references and detects cycles.
func (v *validator) checkAddressGroups() {
	for _, a := range v.p.AddressObjects {
		if a.Type != AddressGroup {
			continue
		}
		for _, m := range a.Members {
			if _, ok := v.addrs[m]; !ok {
				v.errf("address object %q: unknown member %q", a.Name, m)
			}
		}
	}
	for _, cyc := range findCycles(addressGroupNames(v.p), func(n string) []string {
		if a, ok := v.addrs[n]; ok && a.Type == AddressGroup {
			return a.Members
		}
		return nil
	}) {
		v.errf("address object group cycle: %s", strings.Join(cyc, " -> "))
	}
}

func (v *validator) checkServiceGroups() {
	for _, s := range v.p.ServiceObjects {
		if s.Protocol != ProtoGroup {
			continue
		}
		for _, m := range s.Members {
			if _, ok := v.svcs[m]; !ok {
				v.errf("service object %q: unknown member %q", s.Name, m)
			}
		}
	}
	for _, cyc := range findCycles(serviceGroupNames(v.p), func(n string) []string {
		if s, ok := v.svcs[n]; ok && s.Protocol == ProtoGroup {
			return s.Members
		}
		return nil
	}) {
		v.errf("service object group cycle: %s", strings.Join(cyc, " -> "))
	}
}

func addressGroupNames(p *Policy) []string {
	var out []string
	for _, a := range p.AddressObjects {
		if a.Type == AddressGroup {
			out = append(out, a.Name)
		}
	}
	return out
}

func serviceGroupNames(p *Policy) []string {
	var out []string
	for _, s := range p.ServiceObjects {
		if s.Protocol == ProtoGroup {
			out = append(out, s.Name)
		}
	}
	return out
}

// findCycles runs a DFS over the group graph and returns each cycle once, as the
// path of names that closes the loop.
func findCycles(roots []string, children func(string) []string) [][]string {
	const (
		white = 0
		grey  = 1
		black = 2
	)
	color := map[string]int{}
	var cycles [][]string
	reported := map[string]bool{}
	var stack []string
	var visit func(n string)
	visit = func(n string) {
		color[n] = grey
		stack = append(stack, n)
		for _, c := range children(n) {
			switch color[c] {
			case white:
				visit(c)
			case grey:
				// cycle: from c's position in stack to end, then back to c
				idx := 0
				for i, s := range stack {
					if s == c {
						idx = i
						break
					}
				}
				cyc := append(append([]string{}, stack[idx:]...), c)
				key := canonicalCycle(cyc[:len(cyc)-1])
				if !reported[key] {
					reported[key] = true
					cycles = append(cycles, cyc)
				}
			}
		}
		stack = stack[:len(stack)-1]
		color[n] = black
	}
	sort.Strings(roots)
	for _, r := range roots {
		if color[r] == white {
			visit(r)
		}
	}
	return cycles
}

func canonicalCycle(nodes []string) string {
	if len(nodes) == 0 {
		return ""
	}
	// rotate so the lexicographically smallest node is first
	min := 0
	for i, n := range nodes {
		if n < nodes[min] {
			min = i
		}
	}
	rot := append(append([]string{}, nodes[min:]...), nodes[:min]...)
	return strings.Join(rot, "\x00")
}

func (v *validator) checkRules() {
	ids := map[string]string{}
	for i, r := range v.p.Rules {
		where := fmt.Sprintf("rules[%d] (%q)", i, r.Name)
		if !uuidRe.MatchString(r.ID) {
			v.errf("%s: id %q is not a UUID", where, r.ID)
		} else if other, dup := ids[strings.ToLower(r.ID)]; dup {
			v.errf("%s: duplicate rule id %q (also used by %q)", where, r.ID, other)
		} else {
			ids[strings.ToLower(r.ID)] = r.Name
		}
		if r.Name == "" {
			v.errf("rules[%d]: name is required", i)
		} else if len(r.Name) > 128 {
			v.errf("%s: name longer than 128 characters", where)
		}
		v.checkZoneList(where, "from", r.From)
		v.checkZoneList(where, "to", r.To)
		for _, n := range r.Src {
			if _, ok := v.addrs[n]; !ok {
				v.errf("%s: unknown src address object %q", where, n)
			}
		}
		for _, n := range r.Dst {
			if _, ok := v.addrs[n]; !ok {
				v.errf("%s: unknown dst address object %q", where, n)
			}
		}
		for _, n := range r.Services {
			if _, ok := v.svcs[n]; !ok {
				v.errf("%s: unknown service object %q", where, n)
			}
		}
		for _, n := range r.Apps {
			if !v.apps[n] {
				v.errf("%s: unknown app object %q", where, n)
			}
		}
		if r.Schedule != "" && !v.scheds[r.Schedule] {
			v.errf("%s: unknown schedule %q", where, r.Schedule)
		}
		if !validAction(r.Action) {
			v.errf("%s: invalid action %q", where, r.Action)
		}
		if r.Log != "" && !validLog(r.Log) {
			v.errf("%s: invalid log mode %q", where, r.Log)
		}
		if r.BandwidthProfile != "" && !v.bw[r.BandwidthProfile] {
			v.errf("%s: unknown bandwidth profile %q", where, r.BandwidthProfile)
		}
		if r.BandwidthProfile != "" && r.RateLimitKbps != 0 {
			v.errf("%s: set either bandwidth_profile or rate_limit_kbps, not both", where)
		}
		if r.RateLimitKbps > MaxBandwidthKbps {
			v.errf("%s: rate_limit_kbps is at most %d", where, MaxBandwidthKbps)
		}
		if r.DSCP != nil && *r.DSCP > 63 {
			v.errf("%s: dscp %d out of range 0-63", where, *r.DSCP)
		}
		if r.Priority != "" && !slices.Contains(Priorities, r.Priority) {
			v.errf("%s: invalid priority %q (voice, video, best_effort or bulk)", where, r.Priority)
		}
		if r.Action != ActionAllow {
			if r.IPSProfile != "" {
				v.errf("%s: ips_profile only applies to action allow", where)
			}
			if r.RateLimitKbps != 0 || r.BandwidthProfile != "" || r.DSCP != nil || r.Priority != "" {
				v.errf("%s: bandwidth limits, dscp and priority only apply to action allow", where)
			}
		}
	}
}

// checkWANRules validates the policy routes (ADR-0073 §3). Their links are the appliance
// configuration's: whether a rule's link exists is checked where both documents meet.
func (v *validator) checkWANRules() {
	ids := map[string]string{}
	for i, r := range v.p.WANRules {
		where := fmt.Sprintf("wan_rules[%d] (%q)", i, r.Name)
		if !uuidRe.MatchString(r.ID) {
			v.errf("%s: id %q is not a UUID", where, r.ID)
		} else if other, dup := ids[strings.ToLower(r.ID)]; dup {
			v.errf("%s: duplicate wan rule id %q (also used by %q)", where, r.ID, other)
		} else {
			ids[strings.ToLower(r.ID)] = r.Name
		}
		if r.Name == "" {
			v.errf("wan_rules[%d]: name is required", i)
		} else if len(r.Name) > 128 {
			v.errf("%s: name longer than 128 characters", where)
		}
		for _, n := range r.Src {
			if _, ok := v.addrs[n]; !ok {
				v.errf("%s: unknown src address object %q", where, n)
			}
		}
		for _, n := range r.Dst {
			if _, ok := v.addrs[n]; !ok {
				v.errf("%s: unknown dst address object %q", where, n)
			}
		}
		for _, n := range r.Services {
			if _, ok := v.svcs[n]; !ok {
				v.errf("%s: unknown service object %q", where, n)
			}
		}
		if r.Link == "" {
			v.errf("%s: link is required", where)
		}
		if r.Fallback != "" && r.Fallback != WANFallbackOtherLinks && r.Fallback != WANFallbackNone {
			v.errf("%s: invalid fallback %q (other_links or none)", where, r.Fallback)
		}
	}
}

// checkQueues validates the queues (ADR-0066 §1). Address targets must be addresses a client
// can have: prefixes, ranges and groups of them, not countries or FQDNs.
func (v *validator) checkQueues() {
	if len(v.p.Queues) > MaxQueues {
		v.errf("queues: at most %d", MaxQueues)
	}
	names := map[string]bool{}
	for i, q := range v.p.Queues {
		where := fmt.Sprintf("queues[%d] (%q)", i, q.Name)
		if !nameRe.MatchString(q.Name) {
			v.errf("queues[%d]: invalid queue name %q", i, q.Name)
		}
		if names[q.Name] {
			v.errf("%s: duplicate queue name", where)
		}
		names[q.Name] = true
		if len(q.Addresses) == 0 && len(q.Users) == 0 {
			v.errf("%s: set addresses or users", where)
		}
		anyClient := slices.Contains(q.Addresses, AnyClient)
		if anyClient && len(q.Addresses) > 1 {
			v.errf("%s: addresses cannot combine %q with address objects", where, AnyClient)
		}
		seen := map[string]bool{}
		for _, n := range q.Addresses {
			if n == AnyClient {
				continue
			}
			if seen[n] {
				v.errf("%s: duplicate address object %q", where, n)
			}
			seen[n] = true
			if t := v.clientAddrKind(n, 0); t != "" {
				v.errf("%s: address object %q %s", where, n, t)
			}
		}
		switch {
		case anyClient && len(q.Zones) == 0:
			v.errf("%s: addresses %q needs the zones it covers", where, AnyClient)
		case !anyClient && len(q.Zones) > 0:
			v.errf("%s: zones only apply with addresses %q", where, AnyClient)
		}
		zs := map[string]bool{}
		for _, z := range q.Zones {
			if zs[z] {
				v.errf("%s: duplicate zone %q", where, z)
			}
			zs[z] = true
			if z == AnyZone {
				v.errf("%s: list the zones (zone %q would include the Internet)", where, AnyZone)
			} else if !v.zones[z] {
				v.errf("%s: unknown zone %q", where, z)
			}
		}
		us := map[string]bool{}
		for _, u := range q.Users {
			k := strings.ToLower(strings.TrimSpace(u))
			if k == "" {
				v.errf("%s: empty user", where)
			} else if us[k] {
				v.errf("%s: duplicate user %q", where, u)
			}
			us[k] = true
		}
		switch q.Per {
		case "", QueuePerClient, QueuePerUser, QueueShared:
		default:
			v.errf("%s: per must be client, user or shared, not %q", where, q.Per)
		}
		if q.DownloadKbps > MaxBandwidthKbps || q.UploadKbps > MaxBandwidthKbps {
			v.errf("%s: rates are at most %d kbit/s", where, MaxBandwidthKbps)
		}
		if q.DownloadKbps == 0 && q.UploadKbps == 0 {
			v.errf("%s: set a download or an upload limit", where)
		}
	}
}

// clientAddrKind says why an address object cannot name clients ("" when it can).
func (v *validator) clientAddrKind(name string, depth int) string {
	a, ok := v.addrs[name]
	if !ok {
		return "is unknown"
	}
	if depth > 16 {
		return "nests too deep"
	}
	switch a.Type {
	case AddressGeo:
		return "is a country; queues take client addresses"
	case AddressFQDN:
		return "is an FQDN; queues take client addresses"
	case AddressFeed:
		return "is a threat feed; queues take client addresses"
	case AddressGroup:
		for _, m := range a.Members {
			if t := v.clientAddrKind(m, depth+1); t != "" {
				return "has a member that " + t
			}
		}
	}
	return ""
}

func (v *validator) checkZoneList(where, field string, zones []string) {
	if len(zones) == 0 {
		v.errf("%s: %s must list at least one zone", where, field)
		return
	}
	seen := map[string]bool{}
	for _, z := range zones {
		if seen[z] {
			v.errf("%s: duplicate zone %q in %s", where, z, field)
		}
		seen[z] = true
		if z == AnyZone {
			if len(zones) > 1 {
				v.errf("%s: %s cannot combine %q with other zones", where, field, AnyZone)
			}
			continue
		}
		if !v.zones[z] {
			v.errf("%s: unknown zone %q in %s", where, z, field)
		}
	}
}

func (v *validator) checkNATRules() {
	ids := map[string]string{}
	for i, n := range v.p.NATRules {
		where := fmt.Sprintf("nat_rules[%d] (%q)", i, n.Name)
		if !uuidRe.MatchString(n.ID) {
			v.errf("%s: id %q is not a UUID", where, n.ID)
		} else if other, dup := ids[strings.ToLower(n.ID)]; dup {
			v.errf("%s: duplicate nat rule id %q (also used by %q)", where, n.ID, other)
		} else {
			ids[strings.ToLower(n.ID)] = n.Name
		}
		if n.Name == "" {
			v.errf("nat_rules[%d]: name is required", i)
		}
		v.checkOptZone(where, "match.from_zone", n.Match.FromZone)
		v.checkOptZone(where, "match.to_zone", n.Match.ToZone)
		v.checkOptAddr(where, "match.src", n.Match.Src)
		v.checkOptAddr(where, "match.dst", n.Match.Dst)
		if n.Match.Service != "" {
			if _, ok := v.svcs[n.Match.Service]; !ok {
				v.errf("%s: unknown service object %q in match.service", where, n.Match.Service)
			}
		}
		t := n.Translate
		if t.Address != "" {
			if _, err := netip.ParseAddr(t.Address); err != nil {
				v.errf("%s: translate.address %q is not an IP address", where, t.Address)
			}
		}
		if t.Pool != "" {
			if a, ok := v.addrs[t.Pool]; !ok {
				v.errf("%s: unknown address object %q in translate.pool", where, t.Pool)
			} else if a.Type != AddressPrefix && a.Type != AddressRange {
				v.errf("%s: translate.pool %q must be a prefix or range object (got %s)", where, t.Pool, a.Type)
			}
		}
		if t.PortRange != nil && (t.PortRange.Start == 0 || t.PortRange.End < t.PortRange.Start) {
			v.errf("%s: translate.port_range invalid (%d-%d)", where, t.PortRange.Start, t.PortRange.End)
		}
		switch n.Type {
		case NATSource:
			set := countSet(t.Address != "", t.Pool != "", t.Interface != "")
			if set == 0 {
				v.errf("%s: snat requires exactly one of translate.address, translate.pool or translate.interface", where)
			} else if set > 1 {
				v.errf("%s: snat allows only one of translate.address, translate.pool or translate.interface", where)
			}
			if t.Port != 0 {
				v.errf("%s: snat must not set translate.port (use port_range)", where)
			}
		case NATDest:
			if t.Address == "" {
				v.errf("%s: dnat requires translate.address", where)
			}
			if n.Match.Dst == "" {
				v.errf("%s: dnat requires match.dst (the public address)", where)
			}
			if t.Pool != "" || t.Interface != "" || t.PortRange != nil {
				v.errf("%s: dnat must not set translate.pool, translate.interface or translate.port_range", where)
			}
			if n.Match.Service != "" {
				if s, ok := v.svcs[n.Match.Service]; ok && (s.Protocol != ProtoTCP && s.Protocol != ProtoUDP && s.Protocol != ProtoSCTP) {
					v.errf("%s: dnat match.service must be tcp/udp/sctp", where)
				}
			} else if t.Port != 0 {
				v.errf("%s: dnat translate.port requires match.service", where)
			}
		case NATStatic:
			if t.Address == "" {
				v.errf("%s: static nat requires translate.address", where)
			}
			if n.Match.Src == "" && n.Match.Dst == "" {
				v.errf("%s: static nat requires match.src (inside host) or match.dst (outside address)", where)
			}
			if t.Pool != "" || t.Interface != "" || t.Port != 0 || t.PortRange != nil {
				v.errf("%s: static nat only uses translate.address", where)
			}
		case NAT64:
			if t.Pool == "" && t.Interface == "" {
				v.errf("%s: nat64 requires translate.pool (IPv4 pool) or translate.interface", where)
			}
			if t.Address != "" || t.Port != 0 {
				v.errf("%s: nat64 must not set translate.address or translate.port", where)
			}
			if t.Pool != "" {
				if a, ok := v.addrs[t.Pool]; ok && !allIPv4(a) {
					v.errf("%s: nat64 translate.pool %q must contain only IPv4 addresses", where, t.Pool)
				}
			}
		case NATCGNAT:
			v.checkCGNAT(where, n)
		default:
			v.errf("%s: invalid nat type %q", where, n.Type)
		}
		if n.CGNAT != nil && n.Type != NATCGNAT {
			v.errf("%s: cgnat options are only for cgnat rules", where)
		}
	}
	v.checkCGNATOverlaps()
}

// onePrefix4 is the single IPv4 prefix of a prefix object; ok is false otherwise.
func (v *validator) onePrefix4(name string) (netip.Prefix, bool) {
	a, ok := v.addrs[name]
	if !ok || a.Type != AddressPrefix || len(a.Values) != 1 {
		return netip.Prefix{}, false
	}
	p, err := netip.ParsePrefix(strings.TrimSpace(a.Values[0]))
	if err != nil || !p.Addr().Is4() {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

// checkCGNAT checks a cgnat rule (FW-11, ADR-0140): subscriber zone and prefix, outside zone and
// pool, each prefix a single IPv4 prefix, and a block size det44 can give.
func (v *validator) checkCGNAT(where string, n NATRule) {
	m, t := n.Match, n.Translate
	for _, z := range []struct{ field, zone string }{{"match.from_zone", m.FromZone}, {"match.to_zone", m.ToZone}} {
		if z.zone == "" || z.zone == AnyZone {
			v.errf("%s: cgnat requires %s (subscriber zone and outside zone)", where, z.field)
		}
	}
	if m.FromZone != "" && m.FromZone == m.ToZone {
		v.errf("%s: cgnat subscriber and outside zones must differ", where)
	}
	if m.Dst != "" || m.Service != "" {
		v.errf("%s: cgnat translates every destination and service: match.dst and match.service are not used", where)
	}
	if t.Address != "" || t.Interface != "" || t.Port != 0 || t.PortRange != nil {
		v.errf("%s: cgnat only uses translate.pool (the block size follows from the prefixes)", where)
	}
	in, inOK := v.onePrefix4(m.Src)
	if m.Src == "" || (!inOK && v.addrs[m.Src] != nil) {
		v.errf("%s: cgnat requires match.src, a prefix object holding one IPv4 prefix (the subscribers)", where)
	}
	out, outOK := v.onePrefix4(t.Pool)
	if t.Pool == "" || (!outOK && v.addrs[t.Pool] != nil) {
		v.errf("%s: cgnat requires translate.pool, a prefix object holding one IPv4 prefix (the outside pool)", where)
	}
	o := n.CGNAT
	if o != nil && o.SessionLimit > CGNATMaxSessions {
		v.errf("%s: cgnat.session_limit %d is above %d", where, o.SessionLimit, CGNATMaxSessions)
	}
	if !inOK || !outOK {
		return
	}
	cm, err := NewCGNATMapping(in, out)
	if err != nil {
		v.errf("%s: cgnat: %v", where, err)
		return
	}
	if cm.Subscribers() > CGNATMaxSubscribers {
		v.errf("%s: cgnat subscriber prefix %s holds %d subscribers; at most %d (/%d)", where, in, cm.Subscribers(), CGNATMaxSubscribers, 32-14)
	}
	if o != nil && o.PortsPerSubscriber != 0 && int(o.PortsPerSubscriber) != cm.Ports() {
		v.errf("%s: cgnat gives %d ports per subscriber with pool %s, not ports_per_subscriber %d%s", where, cm.Ports(), out, o.PortsPerSubscriber, poolHint(in, int(o.PortsPerSubscriber)))
	}
}

// poolHint names the pool size that gives a wanted block size, when one does.
func poolHint(in netip.Prefix, ports int) string {
	for bits := in.Bits(); bits <= 32 && bits <= in.Bits()+10; bits++ {
		if CGNATPorts>>(bits-in.Bits()) == ports {
			return fmt.Sprintf(" (that needs a /%d pool)", bits)
		}
	}
	return fmt.Sprintf(" (possible: 64512 divided by a power of two up to %d, e.g. 1008 or 2016)", CGNATMaxRatio)
}

// checkCGNATOverlaps refuses cgnat rules whose subscriber prefixes or pools overlap each other,
// and a total above the data plane's subscriber budget.
func (v *validator) checkCGNATOverlaps() {
	type seen struct {
		name string
		p    netip.Prefix
	}
	var ins, outs []seen
	total := 0
	for i, n := range v.p.NATRules {
		if n.Type != NATCGNAT || !n.Enabled {
			continue
		}
		in, ok1 := v.onePrefix4(n.Match.Src)
		out, ok2 := v.onePrefix4(n.Translate.Pool)
		if !ok1 || !ok2 {
			continue
		}
		where := fmt.Sprintf("nat_rules[%d] (%q)", i, n.Name)
		for _, s := range ins {
			if s.p.Overlaps(in) {
				v.errf("%s: cgnat subscriber prefix %s overlaps that of rule %q", where, in, s.name)
			}
		}
		for _, s := range append(slices.Clone(outs), ins...) {
			if s.p.Overlaps(out) {
				v.errf("%s: cgnat pool %s overlaps a prefix of rule %q", where, out, s.name)
			}
		}
		for _, s := range outs {
			if s.p.Overlaps(in) {
				v.errf("%s: cgnat subscriber prefix %s overlaps the pool of rule %q", where, in, s.name)
			}
		}
		if in.Overlaps(out) {
			v.errf("%s: cgnat pool %s overlaps the subscriber prefix %s", where, out, in)
		}
		ins, outs = append(ins, seen{n.Name, in}), append(outs, seen{n.Name, out})
		total += 1 << (32 - in.Bits())
	}
	if len(ins) > 1 && total > CGNATMaxSubscribers {
		v.errf("nat_rules: cgnat rules hold %d subscribers; the data plane holds at most %d", total, CGNATMaxSubscribers)
	}
}

func allIPv4(a *AddressObject) bool {
	for _, s := range a.Values {
		switch a.Type {
		case AddressPrefix:
			p, err := netip.ParsePrefix(s)
			if err != nil || !p.Addr().Is4() {
				return false
			}
		case AddressRange:
			lo, err := netip.ParseAddr(strings.TrimSpace(strings.Split(s, "-")[0]))
			if err != nil || !lo.Is4() {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func (v *validator) checkOptZone(where, field, z string) {
	if z == "" || z == AnyZone {
		return
	}
	if !v.zones[z] {
		v.errf("%s: unknown zone %q in %s", where, z, field)
	}
}

func (v *validator) checkOptAddr(where, field, n string) {
	if n == "" {
		return
	}
	if _, ok := v.addrs[n]; !ok {
		v.errf("%s: unknown address object %q in %s", where, n, field)
	}
}

func (v *validator) checkDefaults() {
	seenALG := map[string]bool{}
	for _, a := range v.p.Defaults.DisabledALGs {
		if a != ALGFTP && a != ALGTFTP {
			v.errf("defaults.disabled_algs: unknown ALG %q (ftp|tftp)", a)
		}
		if seenALG[a] {
			v.errf("defaults.disabled_algs: %q listed twice", a)
		}
		seenALG[a] = true
	}
	if !validAction(v.p.Defaults.InterZoneAction) {
		v.errf("defaults.inter_zone_action %q is invalid (allow|deny|reject)", v.p.Defaults.InterZoneAction)
	}
	if v.p.Defaults.Log != "" && !validLog(v.p.Defaults.Log) {
		v.errf("defaults.log %q is invalid", v.p.Defaults.Log)
	}
	if t := v.p.Defaults.SessionTimeouts; t != nil {
		for _, f := range []struct {
			name     string
			v        uint32
			min, max uint32
		}{
			{"tcp_established", t.TCPEstablished, 60, 86400},
			{"tcp_closing", t.TCPClosing, 10, 3600},
			{"udp", t.UDP, 10, 3600},
			{"icmp", t.ICMP, 5, 600},
		} {
			if f.v != 0 && (f.v < f.min || f.v > f.max) {
				v.errf("defaults.session_timeouts.%s %d is out of range (%d to %d seconds)", f.name, f.v, f.min, f.max)
			}
		}
	}
	if l := v.p.Defaults.NATSessionLimit; l != 0 && (l < MinNATSessions || l > MaxNATSessions) {
		v.errf("defaults.nat_session_limit %d is out of range (%d to %d)", l, MinNATSessions, MaxNATSessions)
	}
}

func validAction(a Action) bool {
	return a == ActionAllow || a == ActionDeny || a == ActionReject
}

func validLog(l LogMode) bool {
	return l == LogNone || l == LogStart || l == LogEnd || l == LogBoth
}

func countSet(bs ...bool) int {
	n := 0
	for _, b := range bs {
		if b {
			n++
		}
	}
	return n
}

// ParsePorts parses a port specification such as "80,443,1000-2000" into sorted,
// merged, non-overlapping inclusive ranges. Whitespace around items is ignored.
func ParsePorts(spec string) ([]PortRange, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, errors.New("empty port spec")
	}
	var out []PortRange
	for _, item := range strings.Split(spec, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			return nil, fmt.Errorf("empty item in port spec %q", spec)
		}
		var pr PortRange
		if lo, hi, ok := strings.Cut(item, "-"); ok {
			a, err := parsePort(lo)
			if err != nil {
				return nil, err
			}
			b, err := parsePort(hi)
			if err != nil {
				return nil, err
			}
			if b < a {
				return nil, fmt.Errorf("port range %q: end before start", item)
			}
			pr = PortRange{Start: a, End: b}
		} else {
			p, err := parsePort(item)
			if err != nil {
				return nil, err
			}
			pr = PortRange{Start: p, End: p}
		}
		out = append(out, pr)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Start < out[j].Start })
	merged := out[:1]
	for _, r := range out[1:] {
		last := &merged[len(merged)-1]
		if uint32(r.Start) <= uint32(last.End)+1 {
			if r.End > last.End {
				last.End = r.End
			}
			continue
		}
		merged = append(merged, r)
	}
	return merged, nil
}

func parsePort(s string) (uint16, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	if n == 0 {
		return 0, fmt.Errorf("invalid port %q: must be 1-65535", s)
	}
	return uint16(n), nil
}

// ValidWebCategory reports whether s is a web category name (a UT1 list or feed-<name>).
func ValidWebCategory(s string) bool { return webCategoryRe.MatchString(s) }
