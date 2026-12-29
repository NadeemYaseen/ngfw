package vpprender

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/policy"
)

const defaultMTU = 1500

func problem(path, code, format string, a ...any) appconfig.Problem {
	return appconfig.Problem{Path: path, Code: code, Message: fmt.Sprintf(format, a...), Severity: appconfig.SeverityError}
}

// FlowOptions configures flow export; a zero value disables it.
type FlowOptions struct {
	Enabled         bool
	Active, Passive uint32
}

// compileFlows observes every data-plane interface except NAT outside interfaces (ADR-0029 §2):
// each forwarded packet is then recorded once, with inside addresses on both sides of NAT.
func compileFlows(st *State, fo FlowOptions) {
	if !fo.Enabled {
		return
	}
	st.Flows = FlowExport{Enabled: true, Active: fo.Active, Passive: fo.Passive, Observe: map[string]bool{}}
	st.NAT.Logging = st.NAT.Enabled
	for n, i := range st.Interfaces {
		if !st.NAT.Outputs[n] && !i.l2() {
			st.Flows.Observe[n] = true
		}
	}
}

// Compile turns the configuration into the VPP state the agent should own (ADR-0026 §1–2).
// The appliance validator has already checked names, references and addresses; Compile adds the
// data-plane checks (ports, supported kinds) and reports them as problems.
func Compile(cfg *appconfig.Config, ports map[string]Port) (*State, appconfig.Problems) {
	return CompileWith(cfg, ports, CompileOptions{})
}

// CompileWithSecrets is Compile with a resolver for the secret:// references the data plane
// needs (WireGuard private keys, IPsec PSKs).
func CompileWithSecrets(cfg *appconfig.Config, ports map[string]Port, secret SecretFunc) (*State, appconfig.Problems) {
	return CompileWith(cfg, ports, CompileOptions{Secret: secret})
}

// CompileOptions are the outside inputs of a compile.
type CompileOptions struct {
	Secret SecretFunc
	// URLDB returns the URL category database to load (path, build id; id 0 = none yet),
	// ADR-0089.
	URLDB func() (path string, id uint64)
	// Now is the time schedules are evaluated at (time-based rules); zero means time.Now.
	Now time.Time
	// Users returns the addresses where any of the named users or groups is logged in (rules
	// with users, ADR-0050); nil: nobody is.
	Users func(names []string) []netip.Addr
	// Learned are the routes FRR learned (BGP, OSPF) in the default table: their prefixes join
	// the zone of their egress interface (ADR-0048).
	Learned []LearnedRoute
	// FQDN returns the current addresses of a host name (FQDN address objects, FW-04); nil
	// leaves such objects empty.
	FQDN func(name string) []netip.Addr
	// MAC returns the addresses a device holds now (MAC address objects, FW-13, ADR-0072); nil
	// leaves such objects empty.
	MAC func(mac string) []netip.Addr
	// Geo returns the prefixes of a country (ISO 3166-1 alpha-2) from the GeoIP data; nil means
	// no data, and country objects are refused.
	Geo func(cc string) []netip.Prefix
	// Feed returns the current networks of a threat-intelligence IP feed (feed address objects,
	// ADR-0088); nil or an empty result: no list yet.
	Feed func(name string) []netip.Prefix
	// PPPoE returns the session pppd holds for a PPPoE interface (ADR-0051); nil: none.
	PPPoE func(name string) (PPPoESession, bool)
	// PPPoEServer returns the PPPoE server's live sessions (ADR-0092); nil: none.
	PPPoEServer func() []PPPoEServerSession
	// Logins returns the logged-in addresses and their users (ADR-0050), for per-user
	// bandwidth limits (ADR-0057); nil: nobody is logged in.
	Logins func() map[netip.Addr]string
	// WANHealth reports whether a multi-WAN link is healthy (ADR-0073 §2); nil: every link is.
	WANHealth func(link string) bool
	// TLSProxyUp reports whether the TLS inspection proxy runs (ADR-0181); nil: it does.
	TLSProxyUp func() bool
	// V6Dynamic are the IPv6 addresses VPP learned on interfaces with IPv6 from the ISP or a
	// delegated prefix (ADR-0079), from the last readback; nil: none yet.
	V6Dynamic map[string][]netip.Prefix
	// Authorized returns the addresses of the devices approved or logged in at the captive
	// portal (network access control, ADR-0112); nil: none is.
	Authorized func() []netip.Addr
	// HAHold reports the HA preempt hold (ADR-0147): the VRs run without preempt until this node
	// has the peer's connections. nil: no hold.
	HAHold func() bool
}

// CompileWith compiles with the given outside inputs.
func CompileWith(cfg *appconfig.Config, ports map[string]Port, o CompileOptions) (*State, appconfig.Problems) {
	secret := o.Secret
	if o.Now.IsZero() {
		o.Now = time.Now()
	}
	cfg = withSchedules(cfg, o.Now)
	st := NewState()
	var probs appconfig.Problems
	if cfg == nil {
		return st, nil
	}
	tables := map[string]uint32{}
	for _, v := range cfg.Network.VRFs {
		tables[v.Name] = v.TableID
		st.Tables[v.TableID] = v.Name
	}
	management := map[string]bool{}
	base := func(name string, ip appconfig.IPConfig, path string) Interface {
		i := Interface{Name: name, MTU: defaultMTU, Up: !ip.Disabled, DHCP: ip.DHCPClient, LCP: true}
		if c := ip.IPv6Client; c != nil {
			i.V6Auto, i.V6Address, i.V6PD = true, c.DHCPv6Address, c.PrefixDelegation
		}
		if d := ip.IPv6Delegated; d != nil {
			i.V6From, i.V6Suffix = d.From, DelegatedSuffix(d.SubnetID)
		}
		if ip.MTU > 0 {
			i.MTU = uint32(ip.MTU)
		}
		if ip.VRF != "" {
			id, ok := tables[ip.VRF]
			if !ok {
				probs = append(probs, problem(path+"/vrf", "dataplane.unknown_vrf", "VRF %q is not defined", ip.VRF))
			}
			i.Table = id
		}
		if !ip.DHCPClient {
			for k, a := range ip.Addresses {
				p, err := netip.ParsePrefix(a)
				if err != nil {
					probs = append(probs, problem(fmt.Sprintf("%s/addresses/%d", path, k), "dataplane.bad_address", "%q is not a CIDR address", a))
					continue
				}
				i.Addresses = append(i.Addresses, p)
			}
			sortPrefixes(i.Addresses)
			i.Addresses = slices.Compact(i.Addresses)
		}
		return i
	}

	members := bondMembers(cfg)
	for k, ifc := range cfg.Network.Interfaces {
		path := fmt.Sprintf("/network/interfaces/%d", k)
		if ifc.Management {
			management[ifc.Name] = true
			continue
		}
		if members[ifc.Name] != "" {
			continue // a bond member is part of its bond (compileBonds)
		}
		port, ok := ports[ifc.Name]
		if !ok {
			probs = append(probs, problem(path, "dataplane.no_port", "interface %s has no port in agent.json dataplane.ports, so it cannot be bound to a NIC", ifc.Name))
			continue
		}
		i := base(ifc.Name, ifc.IPConfig, path)
		i.MAC = strings.ToLower(ifc.MAC)
		switch {
		case port.Host != "" && port.Device != "":
			probs = append(probs, problem(path, "dataplane.bad_port", "port for %s sets both device and host", ifc.Name))
			continue
		case port.Host != "" && port.XDP:
			i.Kind, i.Port = KindAFXDP, port.Host
			// One VPP buffer per frame (data-size 2048, ADR-0172): no jumbo frames.
			if i.MTU > maxXDPMTU {
				probs = append(probs, problem(path+"/mtu", "dataplane.xdp_mtu", "interface %s is an AF_XDP port (a machine without an IOMMU): its MTU can be at most %d", ifc.Name, maxXDPMTU))
				continue
			}
		case port.Host != "":
			i.Kind, i.Port = KindAFPacket, port.Host
		default:
			i.Kind, i.Port = KindDevice, port.Device
			if i.Port == "" {
				i.Port = ifc.Name
			}
		}
		st.Interfaces[i.Name] = i
	}
	probs = append(probs, compileBonds(cfg, ports, management, st, base)...)
	for k, v := range cfg.Network.VLANs {
		path := fmt.Sprintf("/network/vlans/%d", k)
		if management[v.Parent] || v.Management {
			continue // VLANs of the management port stay in the host stack
		}
		parent, ok := st.Interfaces[v.Parent]
		if !ok || parent.Kind == KindVLAN {
			probs = append(probs, problem(path+"/parent", "dataplane.bad_parent", "VLAN %s: parent %s is not a data-plane interface", v.Name, v.Parent))
			continue
		}
		i := base(v.Name, v.IPConfig, path)
		i.Kind, i.Parent, i.VLAN = KindVLAN, v.Parent, uint16(v.ID)
		// A VLAN without its own MTU takes its parent's: the kernel holds a VLAN device to its
		// parent's MTU, and linux-nl copies the clamped MTU back into VPP.
		if v.MTU == 0 {
			i.MTU = parent.MTU
		}
		// VPP refuses admin-up on a sub-interface whose parent is down.
		i.Up = i.Up && parent.Up
		st.Interfaces[i.Name] = i
	}
	probs = append(probs, compileBridges(cfg, st, base)...)
	probs = append(probs, compilePPPoE(cfg, st, o.PPPoE)...)
	probs = append(probs, compilePPPoEServer(cfg, st)...)
	probs = append(probs, compileWireGuard(cfg, st, secret)...)
	probs = append(probs, compileIPsec(cfg, st, secret)...)
	probs = append(probs, compileOpenVPN(cfg, st)...)
	for n, i := range st.Interfaces {
		if i.Kind == KindWireGuard || i.Kind == KindIPsec {
			i.MSS = uint16(i.MTU) - 40 // IPv4 and TCP headers
			st.Interfaces[n] = i
		}
	}

	for k, r := range cfg.Network.StaticRoutes {
		path := fmt.Sprintf("/network/static_routes/%d", k)
		if r.Interface != "" && management[r.Interface] {
			continue // routes out of the management port belong to the host stack
		}
		p, err := netip.ParsePrefix(r.Prefix)
		if err != nil {
			probs = append(probs, problem(path+"/prefix", "dataplane.bad_route", "%q is not a CIDR prefix", r.Prefix))
			continue
		}
		key := RouteKey{Prefix: p.Masked(), Blackhole: r.Blackhole, Interface: r.Interface}
		if r.VRF != "" {
			id, ok := tables[r.VRF]
			if !ok {
				probs = append(probs, problem(path+"/vrf", "dataplane.unknown_vrf", "VRF %q is not defined", r.VRF))
				continue
			}
			key.Table = id
		}
		if r.NextHop != "" {
			nh, err := netip.ParseAddr(r.NextHop)
			if err != nil {
				probs = append(probs, problem(path+"/next_hop", "dataplane.bad_route", "%q is not an IP address", r.NextHop))
				continue
			}
			key.NextHop = nh
		}
		if r.Interface != "" {
			if st.Down[r.Interface] {
				continue // withdrawn while the interface has no session, like a route on a down link
			}
			if _, ok := st.Interfaces[r.Interface]; !ok {
				probs = append(probs, problem(path+"/interface", "dataplane.bad_route", "route egress %s is not a data-plane interface", r.Interface))
				continue
			}
		}
		pref := uint8(1)
		if r.Metric > 0 {
			pref = uint8(r.Metric)
		}
		st.Routes[key] = Route{RouteKey: key, Preference: pref}
	}
	compileWAN(cfg, st, o.WANHealth)
	compileTLSSteer(cfg, st, o.TLSProxyUp)
	for n, a := range o.V6Dynamic {
		if i, ok := st.Interfaces[n]; ok && (i.V6Auto || i.V6From != "") && len(a) > 0 {
			st.V6Dynamic[n] = slices.Clone(a)
		}
	}
	compileRA(cfg, st)
	compileLLDP(cfg, st)
	compileVRRP(cfg, st, o.HAHold != nil && o.HAHold())
	probs = append(probs, compileDHCPRelay(cfg, st)...)
	if !probs.HasErrors() {
		probs = append(probs, compileFirewall(cfg, st, o)...)
		compileWANNAT(st)
	}
	if cp := cfg.Security.ControlPlane; !cp.Disabled {
		st.CoPP = appconfig.DefaultControlPlanePPS
		if cp.RatePPS > 0 {
			st.CoPP = uint32(cp.RatePPS)
		}
	}
	compileDPI(cfg, st)
	compileIDS(cfg, st)
	compileZeek(cfg, st)
	compileIPSPolicy(cfg, st)
	compileDenyLog(cfg, st)
	var logins map[netip.Addr]string
	if o.Logins != nil {
		logins = o.Logins()
	}
	var subscribers []PPPoEServerSession
	if o.PPPoEServer != nil {
		subscribers = o.PPPoEServer()
	}
	probs = append(probs, compileQoS(cfg, st, logins, subscribers)...)
	compileCapture(cfg, st)
	compileCustomApps(cfg, st)
	probs = append(probs, compileURLDB(st, o.URLDB)...)
	compileBypass(cfg, st)
	probs = append(probs, compileShapers(cfg, st)...)
	probs = append(probs, priorityWarnings(cfg, st)...)
	compilePPPoEServerSessions(cfg, st, subscribers)
	return st, probs
}

// compileIDS selects the interfaces Suricata inspects: those of the zones that enabled allow
// rules with an IPS profile connect, in copy mode for ids-mode profiles and inline for ips mode
// (inline wins). Stage 1 inspects whole interfaces, not single rules, and skips NAT outside
// interfaces so Suricata sees each connection once, with inside addresses (ADR-0033, ADR-0035).
// The result is gsteer's (IPS.Steer); lowerInspection turns copy mode into the SPAN mirror when
// VPP has no gsteer.
func compileIDS(cfg *appconfig.Config, st *State) {
	if cfg.Policy == nil {
		return
	}
	mode := map[string]SteerMode{}
	for _, p := range cfg.Security.IPSProfiles {
		switch p.Mode {
		case "ids":
			mode[p.Name] = SteerCopy
		case "ips":
			mode[p.Name] = SteerInline
		}
	}
	zones := map[string]SteerMode{}
	for _, r := range cfg.Policy.Rules {
		m := mode[r.IPSProfile]
		if !r.Enabled || m == SteerOff || r.Action != policy.ActionAllow {
			continue
		}
		for _, z := range append(slices.Clone(r.From), r.To...) {
			zones[z] = max(zones[z], m)
		}
	}
	if len(zones) == 0 {
		return
	}
	for n, i := range st.Interfaces {
		if st.NAT.Outputs[n] || i.l2() {
			continue
		}
		if m := max(zones[policy.AnyZone], zones[st.Zones[n]]); m != SteerOff {
			st.IPS.Steer[n] = m
		}
	}
	st.IPS.Enabled = len(st.IPS.Steer) > 0
	st.IPS.FailClosed = st.IPS.Enabled && cfg.Security.IPSFailClosed
	st.IPS.BusyFailOpen = st.IPS.Enabled && cfg.Security.IPSFailOpenBusy
}

// compileZeek selects the interfaces mirrored to the Zeek sensor (IDS-10, ADR-0126): those of
// security.zeek.zones, or of every zone when none are listed. NAT outside interfaces and bridge
// members are left out, as for the IDS mirror, so Zeek sees each connection once with inside
// addresses.
func compileZeek(cfg *appconfig.Config, st *State) {
	z := cfg.Security.Zeek
	if !z.Enabled {
		return
	}
	for n, i := range st.Interfaces {
		if st.NAT.Outputs[n] || i.l2() || st.Zones[n] == "" {
			continue
		}
		if len(z.Zones) == 0 || slices.Contains(z.Zones, st.Zones[n]) {
			st.Zeek.Mirror[n] = true
		}
	}
	st.Zeek.Enabled = len(st.Zeek.Mirror) > 0
}

// lowerInspection fits the inspection to the data plane: gsteer if VPP has it, else the SPAN
// mirror of ADR-0033 for copy mode. Inline mode needs gsteer: an error then.
func lowerInspection(want *State, noSteer bool) appconfig.Problems {
	if !noSteer {
		return nil
	}
	want.IPSPolicy = map[AppPolicyKey]IPSPolicy{}
	for _, n := range sortedKeys(want.IPS.Steer) {
		if zoneLevel(want.IPS.Steer[n]) == SteerInline {
			return appconfig.Problems{problem("/security/ips_profiles", "dataplane.ips_needs_gsteer",
				"inline IPS on %s needs VPP's gsteer plugin (gencore-vpp-plugin-gsteer), which is not loaded; use an ids-mode profile or install the plugin", n)}
		}
		want.IDS.Mirror[n] = true
	}
	want.IDS.Enabled = len(want.IDS.Mirror) > 0
	want.IPS = IPSSteer{Steer: map[string]SteerMode{}}
	return nil
}

// compileDPI enables gdpi where flowprobe observes: every data-plane interface except NAT
// outside interfaces, so both directions are inspected with inside addresses (ADR-0032). gdpi
// skips a packet at egress that it already inspected at ingress.
func compileDPI(cfg *appconfig.Config, st *State) {
	if cfg.Security.DPI.Disabled {
		return
	}
	for n, i := range st.Interfaces {
		if dpiInterface(cfg, st, n) && !i.l2() {
			st.DPI[n] = true
		}
	}
}

// DelegatedSuffix is the address an interface takes in a delegated prefix: subnet id in bits
// 48–63, host ::1, a /64 (ADR-0079).
func DelegatedSuffix(subnet int) netip.Prefix {
	var b [16]byte
	b[6], b[7], b[15] = byte(subnet>>8), byte(subnet), 1
	return netip.PrefixFrom(netip.AddrFrom16(b), 64)
}

// V6DynamicOf returns the IPv6 addresses cur holds on want's interfaces with IPv6 from the ISP
// or a delegated prefix that want does not configure: what VPP learned (ADR-0079).
func V6DynamicOf(cur, want *State) map[string][]netip.Prefix {
	out := map[string][]netip.Prefix{}
	for n, w := range want.Interfaces {
		if !w.V6Auto && w.V6From == "" {
			continue
		}
		c, ok := cur.Interfaces[n]
		if !ok {
			continue
		}
		for _, a := range c.Addresses {
			if a.Addr().Is6() && !a.Addr().IsLinkLocalUnicast() && !slices.Contains(w.Addresses, a) {
				out[n] = append(out[n], a)
			}
		}
	}
	return out
}
